import XCTest
import Foundation
import Security
@testable import Tinfoil

/// The TLS versions of pinned connections, which accept only TLS 1.3, and of
/// the connections that the SDK doesn't pin, which keep the system's settings.
final class PinnedTLSConfigurationTests: XCTestCase {
    func testPinnedSessionsAcceptOnlyTLS13() {
        let restricted = PinnedTLS.restricted(.ephemeral)
        XCTAssertEqual(restricted.tlsMinimumSupportedProtocolVersion, .TLSv13)
        XCTAssertEqual(restricted.tlsMaximumSupportedProtocolVersion, .TLSv13)
    }

    func testAWeakerConfigurationIsOverriddenAndLeftAsItWas() {
        let weaker = URLSessionConfiguration.ephemeral
        weaker.tlsMinimumSupportedProtocolVersion = .TLSv10
        weaker.tlsMaximumSupportedProtocolVersion = .TLSv12

        let restricted = PinnedTLS.restricted(weaker)

        XCTAssertEqual(restricted.tlsMinimumSupportedProtocolVersion, .TLSv13)
        XCTAssertEqual(restricted.tlsMaximumSupportedProtocolVersion, .TLSv13)
        XCTAssertEqual(weaker.tlsMinimumSupportedProtocolVersion, .TLSv10)
        XCTAssertEqual(weaker.tlsMaximumSupportedProtocolVersion, .TLSv12)
    }

    func testAFailedHandshakeIsANetworkErrorThatCarriesTheURLError() throws {
        let failed = URLError(.secureConnectionFailed)
        guard case .networkError(let details) = try XCTUnwrap(PinnedTLS.classified(failed, host: "enclave.example") as? TinfoilError) else {
            return XCTFail("expected a network error")
        }
        XCTAssertEqual(details.urlError, failed)
        XCTAssertTrue(details.message.contains("enclave.example"))
        XCTAssertTrue(details.message.contains("TLS 1.3"))
    }

    func testOtherTransportFailuresAreUnchanged() {
        let offline = URLError(.notConnectedToInternet)
        XCTAssertEqual(PinnedTLS.classified(offline, host: "enclave.example") as? URLError, offline)
    }
}

#if os(macOS)
/// Pinned and unpinned requests to local OpenSSL servers that accept only
/// some TLS versions and key exchange groups. They need OpenSSL 3.5 or later,
/// for ML-KEM, and are skipped without it.
///
/// A server that accepts TLS 1.3 with only classical groups isn't refused by
/// a pinned connection: URLSession has no setting for the groups that it
/// offers, so that case can't be expressed on Apple platforms.
final class PinnedTLSHandshakeTests: XCTestCase {
    func testAPinnedRequestNegotiatesTLS13AndX25519MLKEM768() async throws {
        try requireHybridKeyExchange()
        let server = try LocalTLSServer(["-tls1_3", "-groups", "X25519MLKEM768"])
        defer { server.stop() }

        let (data, response) = try await PinnedTLS.send(
            server.request, expecting: server.fingerprint, anchors: [server.certificate]
        )

        XCTAssertEqual(response.statusCode, 200)
        let page = String(decoding: data, as: UTF8.self)
        XCTAssertTrue(page.contains("New, TLSv1.3,"), page)
        // The server offers only X25519MLKEM768, so it is the group that the
        // handshake used.
        XCTAssertTrue(page.contains("Shared groups: X25519MLKEM768\n"), page)
    }

    func testACallerConfigurationCannotLowerTheVersion() async throws {
        try requireHybridKeyExchange()
        let server = try LocalTLSServer(["-tls1_3", "-groups", "X25519MLKEM768"])
        defer { server.stop() }
        let weaker = URLSessionConfiguration.ephemeral
        weaker.tlsMinimumSupportedProtocolVersion = .TLSv10
        weaker.tlsMaximumSupportedProtocolVersion = .TLSv12

        let (data, _) = try await PinnedTLS.send(
            server.request, expecting: server.fingerprint, configuration: weaker, anchors: [server.certificate]
        )

        XCTAssertTrue(String(decoding: data, as: UTF8.self).contains("New, TLSv1.3,"))
    }

    func testAPinnedRequestRefusesTLS12() async throws {
        let server = try LocalTLSServer(["-tls1_2"])
        defer { server.stop() }
        let weaker = URLSessionConfiguration.ephemeral
        weaker.tlsMinimumSupportedProtocolVersion = .TLSv12

        for configuration in [URLSessionConfiguration.ephemeral, weaker] {
            do {
                _ = try await PinnedTLS.send(
                    server.request, expecting: server.fingerprint, configuration: configuration, anchors: [server.certificate]
                )
                XCTFail("a TLS 1.2 server was accepted")
            } catch {
                // The handshake failed, so no request went out.
                try assertRefusedHandshake(error)
            }
        }
    }

    func testAStreamedPinnedRequestRefusesTLS12() async throws {
        let server = try LocalTLSServer(["-tls1_2"])
        defer { server.stop() }

        do {
            _ = try await PinnedTLS.stream(server.request, expecting: server.fingerprint, anchors: [server.certificate])
            XCTFail("a TLS 1.2 server was accepted")
        } catch {
            try assertRefusedHandshake(error)
        }
    }

    /// The attestation fetch keeps the system's settings, so its handshake
    /// with a TLS 1.2 or a classical-only server completes. The server's
    /// certificate, which the system doesn't trust, then fails it, after the
    /// version and group were agreed.
    func testTheAttestationFetchIsNotRestricted() async throws {
        for arguments in [["-tls1_2"], ["-tls1_3", "-groups", "X25519:P-256"]] {
            let server = try LocalTLSServer(arguments)
            defer { server.stop() }
            do {
                _ = try await DocumentFetcher().fetch(server.request.url!)
                XCTFail("an untrusted certificate was accepted")
            } catch let TinfoilError.networkError(details) {
                XCTAssertEqual(details.urlError?.code, .serverCertificateUntrusted, "\(arguments): \(details.message)")
            }
        }
    }

    private func assertRefusedHandshake(_ error: Error, file: StaticString = #filePath, line: UInt = #line) throws {
        guard case .networkError(let details) = try XCTUnwrap(error as? TinfoilError, "\(error)", file: file, line: line) else {
            return XCTFail("expected a network error, got \(error)", file: file, line: line)
        }
        XCTAssertEqual(details.urlError?.code, .secureConnectionFailed, file: file, line: line)
        XCTAssertNil(details.status, file: file, line: line)
    }

    /// URLSession offers X25519MLKEM768 from macOS 26.
    private func requireHybridKeyExchange() throws {
        guard ProcessInfo.processInfo.isOperatingSystemAtLeast(OperatingSystemVersion(majorVersion: 26, minorVersion: 0, patchVersion: 0)) else {
            throw XCTSkip("URLSession offers X25519MLKEM768 only from macOS 26")
        }
    }
}

/// An `openssl s_server` on a loopback port with a new self-signed P-256
/// certificate, answering `GET /` with a page that describes the connection.
private final class LocalTLSServer {
    let certificate: SecCertificate
    let fingerprint: String
    let request: URLRequest
    private let process: Process
    private let directory: URL

    init(_ arguments: [String]) throws {
        let openssl = try Self.openSSL()
        directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        let key = directory.appendingPathComponent("key.pem").path
        let pem = directory.appendingPathComponent("cert.pem").path
        let der = directory.appendingPathComponent("cert.der").path
        try Self.run(openssl, [
            "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
            "-keyout", key, "-out", pem, "-days", "1", "-subj", "/CN=localhost",
            "-addext", "subjectAltName=DNS:localhost", "-addext", "extendedKeyUsage=serverAuth",
        ])
        try Self.run(openssl, ["x509", "-in", pem, "-outform", "DER", "-out", der])
        let certificateDER = try Data(contentsOf: URL(fileURLWithPath: der))
        certificate = try XCTUnwrap(SecCertificateCreateWithData(nil, certificateDER as CFData))
        fingerprint = try CertificateFingerprint.spkiSHA256(certificateDER: certificateDER)

        process = Process()
        process.executableURL = openssl
        process.arguments = ["s_server", "-accept", "0", "-cert", pem, "-key", key, "-www"] + arguments
        let output = Pipe()
        process.standardOutput = output
        process.standardError = FileHandle.nullDevice
        try process.run()

        // s_server prints "ACCEPT [::]:<port>" once it listens.
        var printed = ""
        while !(printed.components(separatedBy: "ACCEPT").last.map { printed.contains("ACCEPT") && $0.contains("\n") } ?? false) {
            let chunk = output.fileHandleForReading.availableData
            guard !chunk.isEmpty else { break }
            printed += String(decoding: chunk, as: UTF8.self)
        }
        guard let line = printed.split(separator: "\n").first(where: { $0.hasPrefix("ACCEPT") }),
              let port = line.split(separator: ":").last.flatMap({ Int($0.trimmingCharacters(in: .whitespaces)) })
        else {
            process.terminate()
            throw XCTSkip("openssl s_server didn't start: \(printed)")
        }
        request = URLRequest(url: URL(string: "https://localhost:\(port)/")!)
    }

    func stop() {
        process.terminate()
        Self.wait(for: process)
        try? FileManager.default.removeItem(at: directory)
    }

    /// An OpenSSL 3.5 or later, which has ML-KEM: the one that
    /// TINFOIL_TEST_OPENSSL names, or Homebrew's
    private static func openSSL() throws -> URL {
        let candidates = [ProcessInfo.processInfo.environment["TINFOIL_TEST_OPENSSL"]].compactMap { $0 } + [
            "/opt/homebrew/opt/openssl@3/bin/openssl",
            "/usr/local/opt/openssl@3/bin/openssl",
            "/opt/homebrew/bin/openssl",
            "/usr/local/bin/openssl",
        ]
        for path in candidates where FileManager.default.isExecutableFile(atPath: path) {
            let url = URL(fileURLWithPath: path)
            guard let version = try? run(url, ["version"]) else { continue }
            // "OpenSSL 3.5.0 8 Apr 2025 ..."
            let parts = version.split(separator: " ")
            guard parts.count > 1, parts[0] == "OpenSSL" else { continue }
            let numbers = parts[1].split(separator: ".").compactMap { Int($0) }
            if numbers.count >= 2, (numbers[0], numbers[1]) >= (3, 5) {
                return url
            }
        }
        throw XCTSkip("these tests need OpenSSL 3.5 or later; set TINFOIL_TEST_OPENSSL to its path")
    }

    /// Waits for process to exit. `waitUntilExit()` waits on the run loop,
    /// which a test's async task doesn't run, so it can wait forever.
    private static func wait(for process: Process) {
        while process.isRunning {
            usleep(10_000)
        }
    }

    @discardableResult
    private static func run(_ executable: URL, _ arguments: [String]) throws -> String {
        let process = Process()
        process.executableURL = executable
        process.arguments = arguments
        let output = Pipe()
        process.standardOutput = output
        process.standardError = FileHandle.nullDevice
        try process.run()
        let data = output.fileHandleForReading.readDataToEndOfFile()
        wait(for: process)
        guard process.terminationStatus == 0 else {
            throw XCTSkip("\(executable.path) \(arguments.joined(separator: " ")) failed")
        }
        return String(decoding: data, as: UTF8.self)
    }
}
#endif
