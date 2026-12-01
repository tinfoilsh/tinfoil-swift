import XCTest
import Foundation
@testable import Tinfoil

/// The caller's choice of how attestation documents and candidate routers are
/// fetched: the relay protocol, URL checks before any I/O, where each
/// fetcher is used, and how its errors are reported.
final class FetcherTests: XCTestCase {
    private let nonce = Data((0..<32).map { UInt8($0) })
    private var nonceHex: String { nonce.map { String(format: "%02x", $0) }.joined() }

    /// Records the hosts that a fetcher was asked for, and answers with a
    /// document of `verdict` for each one's nonce.
    private final class Recorder: @unchecked Sendable {
        private let lock = NSLock()
        private var _hosts: [String] = []
        let verdict: @Sendable (String) -> String

        init(verdict: @escaping @Sendable (String) -> String = { _ in "ok" }) {
            self.verdict = verdict
        }

        var hosts: [String] {
            lock.lock()
            defer { lock.unlock() }
            return _hosts
        }

        var fetcher: AttestationFetcher {
            AttestationFetcher { host, nonce in
                self.lock.lock()
                self._hosts.append(host)
                self.lock.unlock()
                return Data("\(self.verdict(host)):\(nonce.hexString)".utf8)
            }
        }
    }

    /// A direct fetch, which these tests must not make
    private let noDirectFetch: Attestor.Fetch = { url in
        XCTFail("fetched \(url) directly")
        throw TinfoilError.network("no direct fetch in this test")
    }

    // MARK: - Relay protocol

    func testTheAttestationRelayURLJoinsUnderTheRelaysPath() throws {
        let url = { (relay: String, host: String) in
            try AttestationFetcher.relayAttestationURL(URL(string: relay)!, host: host, nonce: self.nonce).absoluteString
        }
        let suffix = "/.well-known/tinfoil-attestation?nonce=\(nonceHex)&enclave=enclave.example"
        XCTAssertEqual(try url("https://app.example/tinfoil", "enclave.example"), "https://app.example/tinfoil" + suffix)
        XCTAssertEqual(try url("https://app.example/tinfoil/", "enclave.example"), "https://app.example/tinfoil" + suffix)
        XCTAssertEqual(try url("https://app.example", "enclave.example"), "https://app.example" + suffix)
        XCTAssertEqual(try url("https://app.example/", "enclave.example"), "https://app.example" + suffix)
        XCTAssertEqual(try url("http://localhost:8080/tinfoil", "enclave.example"), "http://localhost:8080/tinfoil" + suffix)
        XCTAssertEqual(
            try url("https://app.example/tinfoil", "enclave.example:8443"),
            "https://app.example/tinfoil/.well-known/tinfoil-attestation?nonce=\(nonceHex)&enclave=enclave.example%3A8443"
        )
        XCTAssertEqual(nonceHex, nonceHex.lowercased())
    }

    func testTheRelaysGoThroughTheirGETs() async throws {
        let asked = Box<[URL]>(value: [])
        let attestation = AttestationFetcher.relay(URL(string: "https://app.example/tinfoil/")!) { url in
            asked.value.append(url)
            return Data("document".utf8)
        }
        let document = try await attestation(host: "enclave.example", nonce: nonce)
        XCTAssertEqual(document, Data("document".utf8), "The body is the document, unchanged.")

        for relay in ["https://app.example/tinfoil", "https://app.example/tinfoil/", "https://app.example"] {
            let routers = RouterAttestationFetcher.relay(URL(string: relay)!) { url in
                asked.value.append(url)
                return (Data("router document".utf8), Self.routerResponse(url, host: "router-a.example:8443"))
            }
            let candidate = try await routers(nonce: nonce, exclude: [])
            XCTAssertEqual(candidate.host, "router-a.example:8443", "The host is the Tinfoil-Router-Host header.")
            XCTAssertEqual(candidate.document, Data("router document".utf8), "The body is the document, unchanged.")
        }
        let excluding = RouterAttestationFetcher.relay(URL(string: "https://app.example/tinfoil")!) { url in
            asked.value.append(url)
            return (Data(), Self.routerResponse(url, host: "router-c.example"))
        }
        _ = try await excluding(nonce: nonce, exclude: ["a.example", "b.example:8443"])
        XCTAssertEqual(asked.value.map(\.absoluteString), [
            "https://app.example/tinfoil/.well-known/tinfoil-attestation?nonce=\(nonceHex)&enclave=enclave.example",
            "https://app.example/tinfoil/router-attestation?nonce=\(nonceHex)",
            "https://app.example/tinfoil/router-attestation?nonce=\(nonceHex)",
            "https://app.example/router-attestation?nonce=\(nonceHex)",
            "https://app.example/tinfoil/router-attestation?nonce=\(nonceHex)&exclude=a.example,b.example%3A8443",
        ])
    }

    /// A successful router attestation response that names host
    private static func routerResponse(_ url: URL, host: String?) -> HTTPURLResponse {
        HTTPURLResponse(url: url, statusCode: 200, httpVersion: "HTTP/1.1", headerFields: host.map { [TinfoilConstants.routerHostHeader: $0] } ?? [:])!
    }

    func testARelayedRouterResponseMustNameAValidRouterHost() async {
        for host in [nil, "", "https://router-a.example", "router-a.example/path", "user@router-a.example", "router-a.example?x"] as [String?] {
            let routers = RouterAttestationFetcher.relay(URL(string: "https://app.example")!) { url in
                (Data("document".utf8), Self.routerResponse(url, host: host))
            }
            do {
                _ = try await routers(nonce: nonce, exclude: [])
                XCTFail("\(String(describing: host)) is not a router host")
            } catch TinfoilError.networkError {
            } catch {
                XCTFail("expected a network error for \(String(describing: host)), got \(error)")
            }
        }
    }

    /// The router source sets the host, so an error message that names an
    /// invalid one quotes only its start.
    func testAnInvalidRouterHostIsQuotedOnlyInPart() async {
        let host = String(repeating: "a/", count: 512 * 1024)
        let relayed = RouterAttestationFetcher.relay(URL(string: "https://app.example")!) { url in
            (Data("document".utf8), Self.routerResponse(url, host: host))
        }
        let returned = RouterAttestationFetcher { _, _ in (host, Data("document".utf8)) }
        for (name, routers) in [("relayed", relayed), ("returned", returned)] {
            do {
                _ = try await routers(nonce: nonce, exclude: [])
                XCTFail("\(name): a host with a path is not a router host")
            } catch TinfoilError.networkError(let details) {
                XCTAssertLessThan(details.message.utf8.count, 1024, name)
                XCTAssertTrue(details.message.contains(String(host.prefix(256)) + "…"), name)
            } catch {
                XCTFail("\(name): expected a network error, got \(error)")
            }
        }
        XCTAssertEqual(quotedRouterHost("router-a.example/path"), "router-a.example/path", "A short host is quoted whole.")
    }

    private func stubbedFetcher() -> DocumentFetcher {
        DocumentFetcher {
            let configuration = URLSessionConfiguration.ephemeral
            configuration.protocolClasses = [StubURLProtocol.self]
            return configuration
        }
    }

    /// The router attestation relay sends the SDK identity headers of a
    /// direct fetch and never the API key, and reads the response with the
    /// limits of a direct fetch.
    func testTheRouterAttestationRelayFetchesAsADirectFetchDoes() async throws {
        let fetcher = stubbedFetcher()
        let routers = RouterAttestationFetcher.relay(URL(string: "https://app.example/tinfoil")!) {
            try await fetcher.fetchResponse($0, allowingLoopbackHTTP: true)
        }
        StubURLProtocol.serve { _ in
            .headed(status: 200, headers: [TinfoilConstants.routerHostHeader: "router-a.example"], body: Data("document".utf8))
        }

        let candidate = try await routers(nonce: nonce, exclude: [])

        XCTAssertEqual(candidate.host, "router-a.example")
        XCTAssertEqual(candidate.document, Data("document".utf8))
        let request = try XCTUnwrap(StubURLProtocol.requests.first)
        XCTAssertEqual(request.url?.absoluteString, "https://app.example/tinfoil/router-attestation?nonce=\(nonceHex)")
        XCTAssertEqual(request.value(forHTTPHeaderField: "Tinfoil-SDK"), TinfoilConstants.sdkName)
        XCTAssertEqual(request.value(forHTTPHeaderField: "Tinfoil-SDK-Version"), TinfoilConstants.sdkVersion)
        XCTAssertNil(request.value(forHTTPHeaderField: "Authorization"), "The relay request carries no API key.")

        let failures: [(StubURLProtocol.Reply, String)] = [
            (.headed(status: 503, headers: [TinfoilConstants.routerHostHeader: "router-a.example"], body: Data()), "503"),
            (.headed(status: 200, headers: [TinfoilConstants.routerHostHeader: "router-a.example"], body: Data(count: TinfoilConstants.maximumDocumentBytes + 1)), "oversized"),
            (.redirect(to: URL(string: "http://app.example/tinfoil/router-attestation")!), "redirect to HTTP"),
        ]
        for (reply, name) in failures {
            StubURLProtocol.serve { _ in reply }
            do {
                _ = try await routers(nonce: nonce, exclude: [])
                XCTFail("\(name) must fail")
            } catch TinfoilError.networkError {
            } catch {
                XCTFail("expected a network error for \(name), got \(error)")
            }
        }
    }

    func testACallerWhoCancelsTheRouterAttestationRelayGetsTheCancellation() async {
        let fetcher = stubbedFetcher()
        let routers = RouterAttestationFetcher.relay(URL(string: "https://app.example/tinfoil")!) {
            try await fetcher.fetchResponse($0, allowingLoopbackHTTP: true)
        }
        StubURLProtocol.serve { _ in .hang }
        let task = Task { try await routers(nonce: self.nonce, exclude: []) }
        try? await Task.sleep(nanoseconds: 200_000_000)
        task.cancel()
        do {
            _ = try await task.value
            XCTFail("expected the cancellation")
        } catch is CancellationError {
        } catch {
            XCTFail("expected a CancellationError, got \(error)")
        }
    }

    /// A relay fetch is a direct fetch with its limits: HTTPS, or HTTP only to
    /// a loopback relay.
    func testARelayFetchIsHTTPSOrLoopbackHTTP() async {
        do {
            _ = try await DocumentFetcher().fetch(URL(string: "http://relay.example/router-attestation")!, allowingLoopbackHTTP: true)
            XCTFail("plaintext to another host must be refused")
        } catch TinfoilError.configurationError {
        } catch {
            XCTFail("expected a configuration error, got \(error)")
        }
        do {
            // Nothing listens on port 9, so the fetch is made and fails.
            _ = try await DocumentFetcher(timeout: 2).fetch(URL(string: "http://127.0.0.1:9/router-attestation")!, allowingLoopbackHTTP: true)
            XCTFail("nothing listens on port 9")
        } catch TinfoilError.networkError {
        } catch {
            XCTFail("expected a network error, got \(error)")
        }
    }

    // MARK: - URL checks before any I/O

    private static let refusedRelayURLs = [
        "http://relay.example/tinfoil",
        "http://app.localhost/tinfoil",
        "http://0.0.0.0:8080/tinfoil",
        "/tinfoil",
        "ftp://relay.example/tinfoil",
        "https://user:secret@relay.example/tinfoil",
        "https://relay.example/tinfoil?",
        "https://relay.example/tinfoil?x=1",
        "https://relay.example/tinfoil#",
    ]

    func testRelayURLsAreCheckedBeforeAnyNetworkIO() async {
        for url in Self.refusedRelayURLs {
            let relay = URL(string: url)!
            do {
                _ = try await EnclaveHTTPClient(enclave: "127.0.0.1:9", trust: .repo("org/repo"), options: .init(fetchAttestation: .relay(relay)))
                XCTFail("\(url) must be refused")
            } catch TinfoilError.configurationError(let failure) {
                XCTAssertTrue(failure.message.contains("invalid relay URL"), failure.message)
            } catch {
                XCTFail("expected a configuration error for \(url), got \(error)")
            }
            do {
                _ = try await RouterHTTPClient(options: .init(fetchAttestation: .relay(relay)))
                XCTFail("\(url) must be refused")
            } catch TinfoilError.configurationError {
            } catch {
                XCTFail("expected a configuration error for \(url), got \(error)")
            }
            do {
                _ = try await RouterHTTPClient(options: .init(
                    fetchAttestation: AttestationFetcher { _, _ in throw TinfoilError.network("no network in this test") },
                    fetchRouterAttestation: .relay(relay)
                ))
                XCTFail("\(url) must be refused")
            } catch TinfoilError.configurationError {
            } catch {
                XCTFail("expected a configuration error for \(url), got \(error)")
            }
        }
        XCTAssertNoThrow(try EnclaveConnection.validateRelayURL(URL(string: "http://localhost:8080/tinfoil")!))
        XCTAssertNoThrow(try EnclaveConnection.validateRelayURL(URL(string: "https://app.example/tinfoil/")!))
    }

    // MARK: - Where the fetchers are used

    func testACallersAttestationFetcherServesEveryVerification() async throws {
        let recorder = Recorder()
        let attestor = Attestor(verifier: FakeVerifier(), fetch: noDirectFetch, retryDelay: 0, fetchAttestation: recorder.fetcher)
        let handle = EnclaveHandle(enclave: "enclave.example", pin: Pin(repo: "org/repo"), attestationRelay: nil, attestor: attestor)

        _ = try await handle.ensureVerified()
        _ = try await handle.reverify()

        XCTAssertEqual(recorder.hosts, ["enclave.example", "enclave.example"])
    }

    /// A router source that proposes each of hosts that discovery hasn't
    /// excluded, in order, with a document of `verdict` for the nonce, and
    /// fails once none is left. It records each call's exclusions.
    private func proposing(
        _ hosts: [String],
        verdict: String = "ok",
        calls: Box<[[String]]>
    ) -> RouterAttestationFetcher {
        RouterAttestationFetcher { nonce, exclude in
            calls.value.append(exclude)
            guard let host = hosts.first(where: { !exclude.contains($0) }) else {
                throw URLError(.resourceUnavailable)
            }
            return (host, Data("\(verdict):\(nonce.hexString)".utf8))
        }
    }

    /// Candidates' documents come from the router source, and the
    /// fallback's from the attestation fetcher; nothing is fetched directly.
    func testDiscoveryUsesBothFetchersAndTheFallback() async throws {
        let recorder = Recorder()
        let calls = Box<[[String]]>(value: [])
        let attestor = Attestor(
            verifier: FakeVerifier(),
            fetch: noDirectFetch,
            retryDelay: 0,
            fetchAttestation: recorder.fetcher,
            fetchRouterAttestation: proposing(["router-a.example", "router-b.example"], verdict: "reject", calls: calls)
        )

        let connection = try await EnclaveConnection.router(
            attestor: attestor,
            transportMode: .tls,
            baseURL: nil,
            userCacheSecret: "secret",
            onVerificationAttempt: nil
        )
        _ = try await connection.ensureVerified()

        XCTAssertEqual(connection.enclave, TinfoilConstants.fallbackEnclave)
        XCTAssertEqual(calls.value, [[], ["router-a.example"], ["router-a.example", "router-b.example"]])
        XCTAssertEqual(recorder.hosts, [TinfoilConstants.fallbackEnclave], "Candidates are not fetched through the attestation fetcher.")
    }

    /// The chosen router keeps discovery's verification, and later
    /// verifications go through the attestation fetcher, never the router
    /// source.
    func testTheChosenRouterIsVerifiedAgainThroughTheAttestationFetcher() async throws {
        let recorder = Recorder()
        let calls = Box<[[String]]>(value: [])
        let attestor = Attestor(
            verifier: FakeVerifier(),
            fetch: noDirectFetch,
            retryDelay: 0,
            fetchAttestation: recorder.fetcher,
            fetchRouterAttestation: proposing(["router-a.example"], calls: calls)
        )

        let connection = try await EnclaveConnection.router(
            attestor: attestor,
            transportMode: .tls,
            baseURL: nil,
            userCacheSecret: "secret",
            onVerificationAttempt: nil
        )
        _ = try await connection.ensureVerified()
        XCTAssertEqual(recorder.hosts, [], "Discovery's verification is reused.")
        _ = try await connection.reverify()

        XCTAssertEqual(connection.enclave, "router-a.example")
        XCTAssertEqual(calls.value.count, 1, "Discovery doesn't run again.")
        XCTAssertEqual(recorder.hosts, ["router-a.example"])
    }

    /// Discovery runs with an EHBP proxy and both relays: requests go to the
    /// proxy, and fetches to the relays.
    func testDiscoveryRunsWithAProxyAndBothRelays() async throws {
        let asked = Box<[URL]>(value: [])
        let relay = URL(string: "https://app.example/tinfoil")!
        let attestor = Attestor(
            verifier: FakeVerifier(),
            fetch: noDirectFetch,
            retryDelay: 0,
            fetchAttestation: .relay(relay) { url in
                asked.value.append(url)
                return Data(FakeNetwork.document("ok", for: url).utf8)
            },
            fetchRouterAttestation: .relay(relay) { url in
                asked.value.append(url)
                return (Data(FakeNetwork.document("ok", for: url).utf8), Self.routerResponse(url, host: "router-a.example"))
            }
        )

        let connection = try await EnclaveConnection.router(
            attestor: attestor,
            transportMode: .ehbp,
            baseURL: URL(string: "https://app.example/tinfoil/proxy")!,
            userCacheSecret: "secret",
            onVerificationAttempt: nil
        )
        _ = try await connection.reverify()

        XCTAssertEqual(connection.enclave, "router-a.example")
        XCTAssertEqual(connection.baseURL.absoluteString, "https://app.example/tinfoil/proxy")
        XCTAssertEqual(asked.value.map(\.path), ["/tinfoil/router-attestation", "/tinfoil/.well-known/tinfoil-attestation"])
    }

    func testAFailedRouterFetcherFallsBack() async throws {
        let recorder = Recorder()
        let attestor = Attestor(
            verifier: FakeVerifier(),
            fetch: noDirectFetch,
            retryDelay: 0,
            fetchAttestation: recorder.fetcher,
            fetchRouterAttestation: RouterAttestationFetcher { _, _ in throw URLError(.notConnectedToInternet) }
        )

        let connection = try await EnclaveConnection.router(
            attestor: attestor,
            transportMode: .tls,
            baseURL: nil,
            userCacheSecret: "secret",
            onVerificationAttempt: nil
        )
        _ = try await connection.ensureVerified()

        XCTAssertEqual(connection.enclave, TinfoilConstants.fallbackEnclave)
        XCTAssertEqual(recorder.hosts, [TinfoilConstants.fallbackEnclave], "Only the fallback is verified.")
    }

    func testTinfoilsEndpointIsTheDefaultRouterSource() throws {
        XCTAssertNil(RouterAttestationFetcher.tinfoil.relayURL, "Tinfoil's endpoint is not a relay that a client checks.")
        XCTAssertEqual(
            try RouterAttestationFetcher.routerAttestationURL(TinfoilConstants.routerAttestationBaseURL, nonce: nonce, exclude: []).absoluteString,
            "https://atc.tinfoil.sh/router-attestation?nonce=\(nonceHex)"
        )
    }

    // MARK: - Errors

    func testAFetcherErrorIsANetworkErrorUnlessItHasACategory() async {
        let plain = AttestationFetcher { _, _ in throw URLError(.cannotConnectToHost) }
        do {
            _ = try await plain(host: "enclave.example", nonce: nonce)
            XCTFail("expected an error")
        } catch TinfoilError.networkError(let failure) {
            XCTAssertTrue(failure.message.contains("enclave.example"), failure.message)
        } catch {
            XCTFail("expected a network error, got \(error)")
        }

        let configured = AttestationFetcher { _, _ in throw TinfoilError.configuration("not allowed") }
        let attestor = Attestor(verifier: FakeVerifier(), fetch: noDirectFetch, retryDelay: 0, fetchAttestation: configured)
        do {
            _ = try await attestor.attest(host: "enclave.example", relay: nil, pin: Pin(repo: "org/repo"))
            XCTFail("expected an error")
        } catch TinfoilError.configurationError(let failure) {
            XCTAssertEqual(failure.message, "not allowed", "An SDK error keeps its category.")
        } catch {
            XCTFail("expected a configuration error, got \(error)")
        }
    }

    func testAFetcherIsBoundedByItsTimeout() async {
        let hanging = AttestationFetcher { _, _ in
            try await Task.sleep(nanoseconds: 60_000_000_000)
            return Data()
        }
        do {
            _ = try await hanging(host: "enclave.example", nonce: nonce, timeout: 0.05)
            XCTFail("expected a timeout")
        } catch TinfoilError.networkError(let failure) {
            XCTAssertTrue(failure.message.contains("timed out"), failure.message)
        } catch {
            XCTFail("expected a network error, got \(error)")
        }
    }

    /// A flag that a test sets while a stubborn closure reads it
    private final class Release: @unchecked Sendable {
        private let lock = NSLock()
        private var released = false

        var value: Bool {
            lock.lock()
            defer { lock.unlock() }
            return released
        }

        func release() {
            lock.lock()
            released = true
            lock.unlock()
        }
    }

    /// A closure that ignores cancellation until the test releases it
    private func stubborn<T>(_ released: Release, _ value: T) async -> T {
        while !released.value {
            try? await Task.sleep(nanoseconds: 10_000_000)
        }
        return value
    }

    func testAFetcherThatIgnoresCancellationIsStillBounded() async {
        let released = Release()
        defer { released.release() }
        let stuck = AttestationFetcher { _, _ in await self.stubborn(released, Data()) }
        let start = ContinuousClock.now
        do {
            _ = try await stuck(host: "enclave.example", nonce: nonce, timeout: 0.1)
            XCTFail("expected a timeout")
        } catch TinfoilError.networkError {
        } catch {
            XCTFail("expected a network error, got \(error)")
        }
        XCTAssertLessThan(ContinuousClock.now - start, .seconds(5))
    }

    func testDiscoveryFallsBackAtTheDeadlineDespiteAStuckRouterFetcher() async throws {
        let released = Release()
        defer { released.release() }
        let attestor = Attestor(
            verifier: FakeVerifier(),
            fetch: noDirectFetch,
            retryDelay: 0,
            discoveryTimeout: 0.1,
            fetchAttestation: Recorder().fetcher,
            fetchRouterAttestation: RouterAttestationFetcher { nonce, _ in
                await self.stubborn(released, ("router-a.example", Data("ok:\(nonce.hexString)".utf8)))
            }
        )
        let start = ContinuousClock.now
        let discovered = try await attestor.discoverRouter()
        XCTAssertNil(discovered, "The deadline passed with no router verified.")
        XCTAssertLessThan(ContinuousClock.now - start, .seconds(5))
    }

    func testTheCallersCancellationPassesThrough() async {
        let started = expectation(description: "the fetch started")
        let hanging = AttestationFetcher { _, _ in
            started.fulfill()
            try await Task.sleep(nanoseconds: 60_000_000_000)
            return Data()
        }
        let task = Task { try await hanging(host: "enclave.example", nonce: self.nonce) }
        await fulfillment(of: [started], timeout: 5)
        task.cancel()
        do {
            _ = try await task.value
            XCTFail("expected the cancellation")
        } catch is CancellationError {
        } catch {
            XCTFail("expected a CancellationError, got \(error)")
        }
    }

    func testADocumentForAnotherNonceIsAnAttestationError() async {
        let stale = AttestationFetcher { _, _ in Data("ok:\(String(repeating: "ee", count: 31))".utf8) }
        let attestor = Attestor(verifier: FakeVerifier(), fetch: noDirectFetch, retryDelay: 0, fetchAttestation: stale)
        do {
            _ = try await attestor.attest(host: "enclave.example", relay: nil, pin: Pin(repo: "org/repo"))
            XCTFail("expected an error")
        } catch TinfoilError.attestationError {
        } catch {
            XCTFail("expected an attestation error, got \(error)")
        }
    }
}
