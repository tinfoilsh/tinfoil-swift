import XCTest
import Foundation
@testable import Tinfoil

#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

/// Stands in for a gateway on a local socket. It reads each request whole,
/// and answers one that is sealed to `stale` with a 412 that names
/// `selected`, and any other with 503, as a gateway whose replicas are
/// unavailable does.
final class ReroutingGateway: @unchecked Sendable {
    /// One request that the gateway received
    struct Exchange: Sendable {
        /// The request's headers, by lowercased name
        let headers: [String: String]
        let bodyBytes: Int

        var seal: String { headers[GatewayRequest.sealHeader.lowercased()] ?? "" }
        var contentLength: Int { headers["content-length"].flatMap { Int($0) } ?? 0 }
    }

    private static let readBufferBytes = 64 << 10
    private static let headerEnd = Data("\r\n\r\n".utf8)

    private let stale: String
    private let selected: String
    private let lock = NSLock()
    private var listener: Int32 = -1
    private var port: UInt16 = 0
    private var _exchanges: [Exchange] = []

    init(stale: String, selected: String) {
        self.stale = stale
        self.selected = selected
    }

    var baseURL: URL { URL(string: "http://127.0.0.1:\(port)/")! }
    var exchanges: [Exchange] { lock.withLock { _exchanges } }

    func start() throws {
        #if canImport(Darwin)
        let stream = SOCK_STREAM
        #else
        let stream = Int32(SOCK_STREAM.rawValue)
        #endif
        let descriptor = socket(AF_INET, stream, 0)
        guard descriptor >= 0 else {
            throw TinfoilError.network("cannot create the gateway's socket")
        }
        var address = sockaddr_in()
        address.sin_family = sa_family_t(AF_INET)
        address.sin_addr.s_addr = inet_addr("127.0.0.1")
        var length = socklen_t(MemoryLayout<sockaddr_in>.size)
        let bound = withUnsafeMutablePointer(to: &address) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) { generic in
                bind(descriptor, generic, length) == 0 && getsockname(descriptor, generic, &length) == 0
            }
        }
        guard bound, listen(descriptor, 4) == 0 else {
            close(descriptor)
            throw TinfoilError.network("cannot listen on the gateway's socket")
        }
        port = UInt16(bigEndian: address.sin_port)
        listener = descriptor
        Thread.detachNewThread { [self] in
            while true {
                let connection = accept(descriptor, nil, nil)
                guard connection >= 0 else {
                    return
                }
                Thread.detachNewThread { self.serve(connection) }
            }
        }
    }

    func stop() {
        if listener >= 0 {
            shutdown(listener, Int32(SHUT_RDWR))
            close(listener)
            listener = -1
        }
    }

    private func serve(_ connection: Int32) {
        defer { close(connection) }
        #if canImport(Darwin)
        // A write to a connection that the client closed fails, rather than
        // ending the test process.
        var noSignal: Int32 = 1
        setsockopt(connection, SOL_SOCKET, SO_NOSIGPIPE, &noSignal, socklen_t(MemoryLayout<Int32>.size))
        #endif
        var received = Data()
        var buffer = [UInt8](repeating: 0, count: Self.readBufferBytes)
        var found = received.range(of: Self.headerEnd)
        while found == nil {
            let count = recv(connection, &buffer, buffer.count, 0)
            guard count > 0 else {
                return
            }
            received.append(contentsOf: buffer[0..<count])
            found = received.range(of: Self.headerEnd)
        }
        guard let head = found else {
            return
        }
        var headers: [String: String] = [:]
        for line in String(decoding: received[..<head.lowerBound], as: UTF8.self).components(separatedBy: "\r\n").dropFirst() {
            guard let colon = line.firstIndex(of: ":") else {
                continue
            }
            headers[line[..<colon].lowercased()] = line[line.index(after: colon)...].trimmingCharacters(in: .whitespaces)
        }
        var bodyBytes = received.count - head.upperBound
        let contentLength = headers["content-length"].flatMap { Int($0) } ?? 0
        while bodyBytes < contentLength {
            let count = recv(connection, &buffer, buffer.count, 0)
            guard count > 0 else {
                break
            }
            bodyBytes += count
        }
        let exchange = Exchange(headers: headers, bodyBytes: bodyBytes)
        lock.withLock { _exchanges.append(exchange) }
        if exchange.seal == stale {
            answer(connection, "HTTP/1.1 412 Precondition Failed\r\n\(GatewayRequest.sealHeader): \(selected)\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
        } else {
            answer(connection, "HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
        }
    }

    private func answer(_ connection: Int32, _ response: String) {
        #if canImport(Darwin)
        let flags: Int32 = 0
        #else
        let flags = Int32(MSG_NOSIGNAL)
        #endif
        let bytes = Array(response.utf8)
        _ = send(connection, bytes, bytes.count, flags)
    }
}

final class GatewaySealRedirectTests: XCTestCase {
    private static let bodyBytes = 64 << 10
    private static let requestTimeout: TimeInterval = 30

    /// A request that the gateway routes to another replica is sealed again
    /// to that replica and sent whole to the same URL, over real connections:
    /// each request names the replica that it is sealed to and the SDK that
    /// sent it, and none asks for leave to send its body.
    func testAReroutedRequestIsSealedAgainAndSentWhole() async throws {
        let gateway = ReroutingGateway(stale: "first.example", selected: "next.example")
        try gateway.start()
        defer { gateway.stop() }
        let base = gateway.baseURL
        let attestor = Attestor(
            verifier: FakeVerifier(),
            fetch: { url in Data(FakeNetwork.document("ok", for: url).utf8) },
            retryDelay: 0
        )
        let router = GatewayRouter(
            baseURL: base,
            policy: try GatewayPolicy(pins: ["m": ("tinfoilsh/model-repo", nil)], attestor: attestor),
            source: .catalog({ ["m": CatalogEntry(repo: "tinfoilsh/model-repo", hosts: ["first.example"])] }),
            forward: noModelList,
            secret: "",
            makeReplica: { replica, attestor in
                try EnclaveConnection(
                    handle: EnclaveHandle(
                        enclave: replica.host,
                        pin: GatewayCatalog.pin(replica.reference),
                        attestationRelay: nil,
                        attestor: attestor,
                        requiresHPKEKey: true
                    ),
                    transportMode: .ehbp,
                    baseURL: base,
                    userCacheSecret: ""
                )
            }
        )
        var request = URLRequest(url: URL(string: "v1/audio/transcriptions", relativeTo: base)!)
        request.httpMethod = "POST"
        request.httpBody = Data(count: Self.bodyBytes)
        request.timeoutInterval = Self.requestTimeout
        request.setValue("application/octet-stream", forHTTPHeaderField: "Content-Type")
        request.setValue("m", forHTTPHeaderField: GatewayRequest.modelHeader)

        let response = try await router.open(request)

        XCTAssertEqual(response.response.statusCode, 503, "The answer is the one to the request that was sealed again.")
        let exchanges = gateway.exchanges
        XCTAssertEqual(exchanges.map(\.seal), ["first.example", "next.example"])
        XCTAssertEqual(
            exchanges.map { $0.headers[URLHelpers.enclaveURLHeaderName.lowercased()] },
            ["https://first.example", "https://next.example"],
            "Each request names the enclave whose key sealed it."
        )
        for exchange in exchanges {
            XCTAssertGreaterThanOrEqual(exchange.contentLength, Self.bodyBytes)
            XCTAssertEqual(exchange.bodyBytes, exchange.contentLength, "The body is sent whole.")
            XCTAssertNil(exchange.headers["expect"], "The client asks for no leave to send its body.")
            XCTAssertEqual(exchange.headers[DocumentFetcher.sdkNameHeader.lowercased()], TinfoilConstants.sdkName)
            XCTAssertEqual(exchange.headers[DocumentFetcher.sdkVersionHeader.lowercased()], TinfoilConstants.sdkVersion)
        }
        await router.close()
    }
}
