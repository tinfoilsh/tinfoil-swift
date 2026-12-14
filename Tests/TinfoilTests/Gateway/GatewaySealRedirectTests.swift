import XCTest
import Foundation
@testable import Tinfoil

#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

/// Stands in for a gateway on a local socket. It answers a request that is
/// sealed to `stale` from the request's headers alone, with a 412 that names
/// `selected`, and gives the connection up without reading the body, as
/// Tinfoil's gateway does. It reads any other request whole and answers 503,
/// as a gateway whose replicas are unavailable does. It serves its
/// connections at the same time.
final class EarlyRedirectGateway: @unchecked Sendable {
    /// One request that the gateway received
    struct Exchange: Sendable {
        /// The request's headers, by lowercased name
        let headers: [String: String]
        /// The body bytes that the gateway had read when it answered
        let bodyBytesRead: Int
        /// When the request's headers had arrived, and when the gateway
        /// answered, in seconds of system uptime
        let arrived: TimeInterval
        let answered: TimeInterval

        var seal: String { headers[GatewayRequest.sealHeader.lowercased()] ?? "" }
        var contentLength: Int { headers["content-length"].flatMap { Int($0) } ?? 0 }
    }

    /// How long the gateway keeps a connection that it gave up before it
    /// closes it, so that its answer reaches the client first
    static let lingerSeconds = 0.5
    private static let readBufferBytes = 64 << 10
    private static let headerEnd = Data("\r\n\r\n".utf8)

    private let stale: String
    private let selected: String
    private let lock = NSLock()
    private var listener: Int32 = -1
    private var port: UInt16 = 0
    private var _exchanges: [Exchange] = []
    private var _connections = 0
    private var _events: [String] = []
    private let started = ProcessInfo.processInfo.systemUptime

    init(stale: String, selected: String) {
        self.stale = stale
        self.selected = selected
    }

    var baseURL: URL { URL(string: "http://127.0.0.1:\(port)/")! }
    var exchanges: [Exchange] { lock.withLock { _exchanges } }
    /// What happened on each connection, in order, with the seconds since
    /// the gateway was created, for a failed test's message
    var events: String { lock.withLock { _events.joined(separator: "; ") } }

    private func note(_ connection: Int, _ event: String) {
        let elapsed = String(format: "%.3f", ProcessInfo.processInfo.systemUptime - started)
        lock.withLock { _events.append("\(elapsed)s #\(connection) \(event)") }
    }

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
                let number = lock.withLock { () -> Int in
                    _connections += 1
                    return _connections
                }
                note(number, "accepted")
                Thread.detachNewThread { self.serve(connection, number) }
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

    private func serve(_ connection: Int32, _ number: Int) {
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
                break
            }
            received.append(contentsOf: buffer[0..<count])
            found = received.range(of: Self.headerEnd)
        }
        guard let head = found else {
            note(number, "closed by the client after \(received.count) bytes, before its headers ended")
            close(connection)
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
        let arrived = ProcessInfo.processInfo.systemUptime

        let seal = headers[GatewayRequest.sealHeader.lowercased()] ?? ""
        note(number, "headers sealed to \(seal), \(bodyBytes) of \(contentLength) body bytes read")
        if seal == stale {
            record(headers, bodyBytes, arrived)
            answer(connection, "HTTP/1.1 412 Precondition Failed\r\n\(GatewayRequest.sealHeader): \(selected)\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
            shutdown(connection, Int32(SHUT_WR))
            note(number, "answered 412 and gave the connection up")
            Thread.sleep(forTimeInterval: Self.lingerSeconds)
            close(connection)
            note(number, "closed")
            return
        }
        while bodyBytes < contentLength {
            let count = recv(connection, &buffer, buffer.count, 0)
            guard count > 0 else {
                break
            }
            bodyBytes += count
        }
        record(headers, bodyBytes, arrived)
        answer(connection, "HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
        close(connection)
        note(number, "answered 503 after \(bodyBytes) body bytes and closed")
    }

    private func record(_ headers: [String: String], _ bodyBytesRead: Int, _ arrived: TimeInterval) {
        let exchange = Exchange(headers: headers, bodyBytesRead: bodyBytesRead, arrived: arrived, answered: ProcessInfo.processInfo.systemUptime)
        lock.withLock { _exchanges.append(exchange) }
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

final class GatewayEarlyRedirectTests: XCTestCase {
    /// More than a connection's buffers hold, so that the client is still
    /// sending the body when the gateway's answer arrives
    private static let bodyBytes = 32 << 20
    private static let requestTimeout: TimeInterval = 30

    /// A gateway decides a seal mismatch from the request's headers, answers
    /// at once and gives the connection up, so the 412 reaches the client
    /// while it still sends the body. The client stops sending, and follows
    /// the redirect as it follows one that arrives after the body: the
    /// request is sealed again to the replica that the gateway named, and
    /// sent whole.
    func testASealRedirectThatArrivesWhileTheBodyIsSentIsFollowed() async throws {
        let gateway = EarlyRedirectGateway(stale: "first.example", selected: "next.example")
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
            forward: { _ in throw TinfoilError.network("no model list in this test") },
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

        let response: RecoverableResponse
        do {
            response = try await router.open(request)
        } catch {
            return XCTFail("the request failed with \(error) after the gateway saw: \(gateway.events)")
        }

        XCTAssertEqual(response.response.statusCode, 503, "The answer is the one to the request that was sealed again.")
        let exchanges = gateway.exchanges
        XCTAssertEqual(exchanges.map(\.seal), ["first.example", "next.example"], gateway.events)
        guard exchanges.count == 2 else {
            return
        }
        XCTAssertLessThan(exchanges[0].bodyBytesRead, exchanges[0].contentLength, "The gateway answered before the body arrived.")
        XCTAssertLessThan(
            exchanges[1].arrived - exchanges[0].answered,
            EarlyRedirectGateway.lingerSeconds,
            "The first body is given up when the redirect arrives: the request is sent again while the gateway still holds the connection that it gave up. The gateway saw: \(gateway.events)"
        )
        XCTAssertGreaterThanOrEqual(exchanges[1].contentLength, Self.bodyBytes)
        XCTAssertEqual(exchanges[1].bodyBytesRead, exchanges[1].contentLength, "The replica that the gateway named is sent the whole body.")
        XCTAssertTrue(exchanges.allSatisfy { $0.headers["expect"] == nil }, "The client asks for no leave to send its body.")
        await router.close()
    }
}
