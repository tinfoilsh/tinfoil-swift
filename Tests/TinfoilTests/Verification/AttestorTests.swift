import XCTest
import Foundation
@testable import Tinfoil

final class AttestorTests: XCTestCase {
    /// - Parameter fetchRouterAttestation: Discovery's router source; one
    ///   that serves no router unless a test discovers.
    private func attestor(
        _ verifier: FakeVerifier,
        _ network: FakeNetwork,
        retryDelay: TimeInterval = 0,
        discoveryTimeout: TimeInterval = 30,
        now: @escaping @Sendable () -> ContinuousClock.Instant = { .now },
        verificationCheck: VerificationCheck? = nil,
        fetchAttestation: AttestationFetcher? = nil,
        fetchRouterAttestation: RouterAttestationFetcher? = nil
    ) -> Attestor {
        Attestor(
            verifier: verifier,
            fetch: { try network.fetch($0) },
            retryDelay: retryDelay,
            discoveryTimeout: discoveryTimeout,
            now: now,
            verificationCheck: verificationCheck,
            fetchAttestation: fetchAttestation,
            fetchRouterAttestation: fetchRouterAttestation ?? FakeRouterEndpoint(routers: [], network: network).fetcher
        )
    }

    private func assertThrows<T>(
        _ body: () async throws -> T,
        _ check: (Error) -> Bool,
        file: StaticString = #filePath,
        line: UInt = #line
    ) async {
        do {
            _ = try await body()
            XCTFail("expected an error", file: file, line: line)
        } catch {
            XCTAssertTrue(check(error), "unexpected error \(error)", file: file, line: line)
        }
    }

    func testAttestsHost() async throws {
        let network = FakeNetwork { url, _ in FakeNetwork.document("ok", for: url) }

        _ = try await attestor(FakeVerifier(), network)
            .attest(host: "enclave.example", relay: nil, pin: Pin(repo: "org/repo"))

        XCTAssertEqual(network.urls.map(\.host), ["enclave.example"])
    }

    func testFetchesThroughRelay() async throws {
        let network = FakeNetwork { url, _ in FakeNetwork.document("ok", for: url) }

        _ = try await attestor(FakeVerifier(), network)
            .attest(host: "enclave.example", relay: "relay.example", pin: Pin(repo: "org/repo"))

        let url = try XCTUnwrap(network.urls.first)
        XCTAssertEqual(url.host, "relay.example")
        XCTAssertTrue(url.query?.contains("enclave=enclave.example") ?? false)
    }

    func testRetriesOnceWithAFreshNonce() async throws {
        let network = FakeNetwork { url, previous in
            if previous == 0 { throw TinfoilError.network("unavailable") }
            return FakeNetwork.document("ok", for: url)
        }

        _ = try await attestor(FakeVerifier(), network).attest(host: "enclave.example", relay: nil, pin: Pin(repo: "org/repo"))

        XCTAssertEqual(network.urls.count, 2)
        XCTAssertNotEqual(network.urls[0], network.urls[1], "Each attempt fetches with its own nonce.")
    }

    func testGivesUpAfterTheRetry() async {
        let network = FakeNetwork { url, _ in FakeNetwork.document("reject", for: url) }

        await assertThrows(
            { try await self.attestor(FakeVerifier(), network).attest(host: "enclave.example", relay: nil, pin: Pin(repo: "org/repo")) },
            { ($0 as? TinfoilError)?.verificationError?.layer == .policy }
        )
        XCTAssertEqual(network.urls.count, 2)
    }

    func testDoesNotRetryAConfigurationError() async {
        let network = FakeNetwork { url, _ in FakeNetwork.document("config", for: url) }

        await assertThrows(
            { try await self.attestor(FakeVerifier(), network).attest(host: "enclave.example", relay: nil, pin: Pin(repo: "org/repo")) },
            { $0 as? TinfoilError == .configuration("bad repo") }
        )
        XCTAssertEqual(network.urls.count, 1)
    }

    func testCancellationDuringTheRetryDelay() async {
        let network = FakeNetwork { _, _ in throw TinfoilError.network("unavailable") }
        let attestor = attestor(FakeVerifier(), network, retryDelay: 60)
        let attempt = Task { try await attestor.attest(host: "enclave.example", relay: nil, pin: Pin(repo: "org/repo")) }
        try? await Task.sleep(nanoseconds: 100_000_000)
        attempt.cancel()

        await assertThrows({ try await attempt.value }, { $0 is CancellationError })
        XCTAssertEqual(network.urls.count, 1)
    }

    func testTheVerificationCheckSeesEachVerifiedEnclaveOnce() async throws {
        let verified = Recorder<String>()
        let network = FakeNetwork { url, previous in
            FakeNetwork.document(previous == 0 ? "reject" : "ok", for: url)
        }

        _ = try await attestor(FakeVerifier(), network, verificationCheck: { verified.record($0.configRepo) })
            .attest(host: "enclave.example", relay: nil, pin: Pin(repo: "org/repo"))

        XCTAssertEqual(verified.values, ["org/repo"], "A failed attempt is never passed to the callback.")
    }

    func testARejectedEnclaveIsNotRetried() async {
        let network = FakeNetwork { url, _ in FakeNetwork.document("ok", for: url) }

        await assertThrows(
            {
                try await self.attestor(FakeVerifier(), network, verificationCheck: { _ in throw Refusal() })
                    .attest(host: "enclave.example", relay: nil, pin: Pin(repo: "org/repo"))
            },
            { error in
                guard case TinfoilError.attestationError(let failure) = error else { return false }
                return failure.message.contains("enclave.example") && failure.message.contains("refused by the test")
            }
        )
        XCTAssertEqual(network.urls.count, 1)
    }

    // MARK: - Router discovery

    private typealias Attempt = (host: String, result: Result<VerificationReport, TinfoilError>)

    /// A network whose routers verify unless `rejected` names them
    private func routers(rejecting rejected: Set<String> = []) -> FakeNetwork {
        FakeNetwork { url, _ in
            FakeNetwork.document(rejected.contains(url.host ?? "") ? "reject" : "ok", for: url)
        }
    }

    func testDiscoveryExcludesARejectedRouterAndFetchesAgain() async throws {
        let verifier = FakeVerifier()
        let network = routers(rejecting: ["router-a.example"])
        let endpoint = FakeRouterEndpoint(routers: ["router-a.example", "router-b.example"], network: network)

        let discovered = try await attestor(verifier, network, fetchRouterAttestation: endpoint.fetcher).discoverRouter()

        XCTAssertEqual(discovered?.host, "router-b.example")
        XCTAssertEqual(discovered?.report.metadata.host, "router-b.example")
        XCTAssertEqual(endpoint.exclusions, [[], ["router-a.example"]], "The rejected router is excluded from the next fetch.")
        XCTAssertNotEqual(endpoint.nonces[0], endpoint.nonces[1], "Each candidate is fetched with a fresh nonce.")
        XCTAssertEqual(network.urls.map(\.host), ["router-a.example", "router-b.example"], "Each router is tried once, without a retry.")
        XCTAssertEqual(Set(verifier.pins), [TinfoilConstants.routerPin])
    }

    func testTheRouterRequestCarriesTheNonceAndTheExclusions() async throws {
        let network = routers(rejecting: ["a.example", "b.example"])
        let endpoint = FakeRouterEndpoint(routers: ["a.example", "b.example:8443", "c.example"], network: network)

        let discovered = try await attestor(FakeVerifier(), network, fetchRouterAttestation: endpoint.fetcher).discoverRouter()

        XCTAssertEqual(discovered?.host, "c.example")
        let requests = endpoint.requests.map(\.absoluteString)
        let nonces = endpoint.nonces
        XCTAssertEqual(requests, [
            "https://atc.tinfoil.sh/router-attestation?nonce=\(nonces[0])",
            "https://atc.tinfoil.sh/router-attestation?nonce=\(nonces[1])&exclude=a.example",
            "https://atc.tinfoil.sh/router-attestation?nonce=\(nonces[2])&exclude=a.example,b.example%3A8443",
        ])
        XCTAssertEqual(Set(nonces).count, 3)
        XCTAssertTrue(nonces.allSatisfy { $0.count == 64 && $0 == $0.lowercased() }, "\(nonces)")
    }

    func testDiscoveryFallsBackWhenNoRouterIsLeft() async throws {
        let network = routers(rejecting: ["router-a.example"])
        let endpoint = FakeRouterEndpoint(routers: ["router-a.example"], network: network)

        let discovered = try await attestor(FakeVerifier(), network, fetchRouterAttestation: endpoint.fetcher).discoverRouter()

        XCTAssertNil(discovered, "No router verified, so the caller uses the fallback.")
        XCTAssertEqual(endpoint.exclusions, [[], ["router-a.example"]], "The endpoint's 503 ends discovery.")
    }

    /// Any response that can't be used is a failed fetch, which ends
    /// discovery with the fallback rather than prompting another fetch.
    func testAFailedRouterFetchEndsDiscovery() async throws {
        let ok: @Sendable (URL) -> Data = { Data(FakeNetwork.document("ok", for: $0).utf8) }
        let respond: @Sendable (URL, [String: String]) -> HTTPURLResponse = {
            HTTPURLResponse(url: $0, statusCode: 200, httpVersion: "HTTP/1.1", headerFields: $1)!
        }
        var replies: [(String, RouterAttestationFetcher.Get)] = [
            ("502", { url in throw TinfoilError.network("HTTP GET \(url): 502 Bad Gateway", status: 502) }),
            ("400", { url in throw TinfoilError.network("HTTP GET \(url): 400 Bad Request", status: 400) }),
            ("unreachable", { _ in throw URLError(.notConnectedToInternet) }),
            ("no host header", { url in (ok(url), respond(url, [:])) }),
            ("oversized", { url in
                (ok(url) + Data(count: TinfoilConstants.maximumDocumentBytes), respond(url, [TinfoilConstants.routerHostHeader: "router-a.example"]))
            }),
        ]
        for host in ["", "https://router-a.example", "router-a.example/", "router-a.example/path", "user@router-a.example",
                     "router-a.example?x=1", "router-a.example#f", "router a.example", "router-a.example:port", ":443", "router-a.example,", "router-%61.example", "router-a.example%3A443"] {
            replies.append(("host \"\(host)\"", { url in (ok(url), respond(url, [TinfoilConstants.routerHostHeader: host])) }))
        }
        for (name, get) in replies {
            let requests = Recorder<URL>()
            let attestor = attestor(FakeVerifier(), routers(), fetchRouterAttestation: .tinfoil { url in
                requests.record(url)
                return try await get(url)
            })

            let discovered = try await attestor.discoverRouter()

            XCTAssertNil(discovered, "\(name): the fallback serves.")
            XCTAssertEqual(requests.values.count, 1, "\(name): a failed fetch is not followed by another.")
        }
    }

    /// Foundation folds a repeated `Tinfoil-Router-Host` header into one
    /// comma-separated value, which names no single router, so the response
    /// is a failed fetch.
    func testARepeatedRouterHostHeaderIsAFailedFetch() async throws {
        for folded in ["router-a.example, router-b.example", "router-a.example, router-a.example", "router-a.example,router-b.example"] {
            let requests = Recorder<URL>()
            let attestor = attestor(FakeVerifier(), routers(), fetchRouterAttestation: .tinfoil { url in
                requests.record(url)
                let response = HTTPURLResponse(url: url, statusCode: 200, httpVersion: "HTTP/1.1", headerFields: [TinfoilConstants.routerHostHeader: folded])!
                return (Data(FakeNetwork.document("ok", for: url).utf8), response)
            })
            let attempts = Recorder<String>()

            let discovered = try await attestor.discoverRouter(onVerificationAttempt: { host, _ in attempts.record(host) })

            XCTAssertNil(discovered, "\(folded): the fallback serves.")
            XCTAssertEqual(requests.values.count, 1, "\(folded): a failed fetch is not followed by another.")
            XCTAssertTrue(attempts.values.isEmpty, "\(folded): no candidate is verified.")
        }
    }

    /// Each router has one spelling, so that an excluded router can't come
    /// back under another.
    func testOnlyOneSpellingOfARouterHostIsAccepted() {
        for host in ["router.example", "ROUTER.example", "router.example:8443", "a", "192.0.2.1", "192.0.2.1:8443",
                     "[2001:db8::1]", "[2001:DB8::1]:8443", "[::1]", "[2001:db8:0:1:1:1:1:1]", "a.example:444", "a.example:4430",
                     String(repeating: "a", count: 63) + ".example", "router.example:65535", "router.example:1",
                     "0.0.0.0", "255.255.255.255", "1x.example", "a.0b"] {
            XCTAssertTrue(isRouterHost(host), "\(host) should be accepted")
        }
        let longName = Array(repeating: String(repeating: "a", count: 63), count: 4).joined(separator: ".")
        XCTAssertEqual(longName.count, 255)
        for host in ["", "router-%61.example", "a.example%3A443", "a.example,b.example", "a.example, b.example", "a.example.",
                     "a..example", ".a.example", "a_b.example", "router .example", "https://a.example", "a.example/path",
                     "user@a.example", "a.example?q", "a.example#f", "[fe80::1%25en0]", "[fe80::1%en0]", "[2001:0db8::1]",
                     "[2001:db8:0:0:0:0:0:1]", "[192.0.2.1]", "[::1", "[::1]x", "[::1]:0", "a.example:", "a.example:0",
                     "a.example:0443", "a.example:65536", "a.example:+443", "a:b:c", String(repeating: "a", count: 64) + ".example",
                     longName, "[2001:db8::0:1]", "[2001:db8:0::1:1:1:1:1]", "routér.example",
                     "a.example:443", "[::1]:443", "192.0.2.1:443", "[::ffff:192.0.2.1]", "[::ffff:c000:201]", "[::FFFF:192.0.2.1]:8443",
                     "127.1", "127.000.0.1", "256.0.0.1", "1.2.3.4.5", "0x7f.0.0.1", "a.0x7f", "a.0X7F", "a.123", "01.2.3.4"] {
            XCTAssertFalse(isRouterHost(host), "\(host) should be refused")
        }
    }

    func testAHostWithAPortIsAValidCandidate() async throws {
        for host in ["router-a.example:8443", "127.0.0.1:8443", "[::1]:8443", "[2001:DB8::1]:8443", "ROUTER-A.example"] {
            let network = routers()
            let attestor = attestor(FakeVerifier(), network, fetchRouterAttestation: RouterAttestationFetcher { nonce, _ in
                (host, Data("ok:\(nonce.hexString)".utf8))
            })

            let discovered = try await attestor.discoverRouter()

            XCTAssertEqual(discovered?.host, host)
        }
    }

    func testAnExcludedHostIsAFailedFetch() async throws {
        let calls = Recorder<[String]>()
        let attestor = attestor(FakeVerifier(), routers(), fetchRouterAttestation: RouterAttestationFetcher { nonce, exclude in
            // The first answer is rejected, and the second names the same
            // router in another case.
            calls.record(exclude)
            return (exclude.isEmpty ? "router-a.example" : "ROUTER-A.EXAMPLE", Data("\(exclude.isEmpty ? "reject" : "ok"):\(nonce.hexString)".utf8))
        })

        let discovered = try await attestor.discoverRouter()

        XCTAssertNil(discovered, "An excluded host ends discovery with the fallback.")
        XCTAssertEqual(calls.values, [[], ["router-a.example"]])
    }

    func testACandidateForAnotherNonceIsExcluded() async throws {
        let attempts = Recorder<Attempt>()
        let attestor = attestor(FakeVerifier(), routers(), fetchRouterAttestation: RouterAttestationFetcher { nonce, exclude in
            exclude.isEmpty
                ? ("router-a.example", Data("ok:\(String(repeating: "ee", count: 32))".utf8))
                : ("router-b.example", Data("ok:\(nonce.hexString)".utf8))
        })

        let discovered = try await attestor.discoverRouter(onVerificationAttempt: { attempts.record(($0, $1)) })

        XCTAssertEqual(discovered?.host, "router-b.example")
        XCTAssertEqual(attempts.values.map(\.host), ["router-a.example", "router-b.example"])
        guard case .attestationError? = attempts.values.first?.result.error else {
            return XCTFail("expected router-a's attempt to fail attestation, got \(String(describing: attempts.values.first?.result))")
        }
    }

    func testACallbacksErrorIsAFailedFetch() async throws {
        for thrown in [URLError(.notConnectedToInternet), TinfoilError.configuration("not allowed"), CancellationError()] as [Error] {
            let attempts = Recorder<Attempt>()
            let attestor = attestor(FakeVerifier(), routers(), fetchRouterAttestation: RouterAttestationFetcher { _, _ in throw thrown })

            let discovered = try await attestor.discoverRouter(onVerificationAttempt: { attempts.record(($0, $1)) })

            XCTAssertNil(discovered, "\(thrown) ends discovery with the fallback.")
            XCTAssertTrue(attempts.values.isEmpty, "A failed fetch is not reported as an attempt.")
        }
    }

    func testACallbacksOversizedDocumentIsAFailedFetch() async throws {
        let calls = Recorder<[String]>()
        let attestor = attestor(FakeVerifier(), routers(), fetchRouterAttestation: RouterAttestationFetcher { nonce, exclude in
            calls.record(exclude)
            return ("router-\(calls.values.count).example", Data("ok:\(nonce.hexString)".utf8) + Data(count: TinfoilConstants.maximumDocumentBytes))
        })

        let discovered = try await attestor.discoverRouter()

        XCTAssertNil(discovered)
        XCTAssertEqual(calls.values, [[]], "An oversized document ends discovery rather than being rejected as a candidate.")
    }

    /// A router whose verified facts endorse no HPKE key is rejected, under
    /// EHBP and pinned TLS alike, as discovery rejects any other.
    func testACandidateWithoutTheTransportsKeyIsExcluded() async throws {
        let network = FakeNetwork { url, _ in
            FakeNetwork.document(url.host == "router-a.example" ? "tls-only" : "ok", for: url)
        }
        let endpoint = FakeRouterEndpoint(routers: ["router-a.example", "router-b.example"], network: network)
        let attempts = Recorder<Attempt>()

        let discovered = try await attestor(FakeVerifier(), network, fetchRouterAttestation: endpoint.fetcher)
            .discoverRouter(requiresHPKEKey: true, onVerificationAttempt: { attempts.record(($0, $1)) })

        XCTAssertEqual(discovered?.host, "router-b.example")
        XCTAssertEqual(endpoint.exclusions, [[], ["router-a.example"]])
        guard case .attestationError(let failure)? = attempts.values.first?.result.error else {
            return XCTFail("expected router-a's attempt to fail attestation")
        }
        XCTAssertTrue(failure.message.contains("HPKE"), failure.message)

        let pinned = try await attestor(FakeVerifier(), network, fetchRouterAttestation: endpoint.fetcher)
            .discoverRouter(requiresHPKEKey: false)
        XCTAssertEqual(pinned?.host, "router-b.example", "A document without an hpke item is rejected under pinned TLS too.")
    }

    func testDiscoveryFallsBackAtTheDeadline() async throws {
        let network = routers()
        let endpoint = FakeRouterEndpoint(routers: ["router-a.example"], network: network, hanging: true)
        let started = Date()

        let discovered = try await attestor(FakeVerifier(), network, discoveryTimeout: 0.2, fetchRouterAttestation: endpoint.fetcher)
            .discoverRouter()

        XCTAssertNil(discovered, "No router verified, so the caller uses the fallback.")
        XCTAssertEqual(endpoint.requests.count, 1, "The deadline ends the fetch in flight.")
        XCTAssertLessThan(Date().timeIntervalSince(started), 10)
    }

    func testARouterAbandonedAtTheDeadlineIsNotReported() async throws {
        let gate = AsyncGate()
        let finished = expectation(description: "the abandoned fetch finished")
        let reported = Recorder<String>()
        // Ignores cancellation, so the router's document arrives after
        // discovery has given up on it.
        let attestor = attestor(FakeVerifier(), routers(), discoveryTimeout: 0.2, fetchRouterAttestation: RouterAttestationFetcher { nonce, _ in
            await gate.wait()
            defer { finished.fulfill() }
            return ("router-a.example", Data("ok:\(nonce.hexString)".utf8))
        })

        let discovered = try await attestor.discoverRouter(onVerificationAttempt: { host, _ in reported.record(host) })
        XCTAssertNil(discovered)
        await gate.open()
        await fulfillment(of: [finished], timeout: 5)
        try await Task.sleep(nanoseconds: 100_000_000)

        XCTAssertTrue(reported.values.isEmpty, "A router that discovery abandoned is not reported: \(reported.values)")
    }

    /// Stands in for a verifier whose appraisal outlasts discovery's
    /// deadline, signalling when it returns
    private final class SlowVerifier: AttestationVerifier, @unchecked Sendable {
        let inner = FakeVerifier()
        let returned: XCTestExpectation

        init(returned: XCTestExpectation) {
            self.returned = returned
        }

        func newNonce() -> Data { inner.newNonce() }
        func attestationURL(host: String, relay: String?, nonce: Data) throws -> URL {
            try inner.attestationURL(host: host, relay: relay, nonce: nonce)
        }
        func checkPinVerifiability(_ pin: Pin) throws {}
        func verify(document: Data, nonce: Data, pin: Pin) throws -> VerificationReport {
            defer { returned.fulfill() }
            Thread.sleep(forTimeInterval: 0.5)
            return try inner.verify(document: document, nonce: nonce, pin: pin)
        }
    }

    func testARouterAbandonedDuringItsVerificationIsNotReported() async throws {
        let returned = expectation(description: "the verification returned")
        let reported = Recorder<String>()
        let network = routers()
        let attestor = Attestor(
            verifier: SlowVerifier(returned: returned),
            fetch: { try network.fetch($0) },
            retryDelay: 0,
            discoveryTimeout: 0.2,
            fetchRouterAttestation: FakeRouterEndpoint(routers: ["router-a.example"], network: network).fetcher
        )

        let discovered = try await attestor.discoverRouter(onVerificationAttempt: { host, _ in reported.record(host) })
        XCTAssertNil(discovered, "The deadline passed during the verification.")
        await fulfillment(of: [returned], timeout: 5)
        try await Task.sleep(nanoseconds: 100_000_000)

        XCTAssertTrue(reported.values.isEmpty, "A router that discovery abandoned is not reported: \(reported.values)")
    }

    func testDiscoveryStopsAtTheDeadlineBeforeTheTimerFires() async throws {
        let network = routers(rejecting: ["router-a.example"])
        let endpoint = FakeRouterEndpoint(routers: ["router-a.example", "router-b.example"], network: network)
        // The clock passes the deadline once router-a has been fetched, long
        // before the 30 second timer could cancel discovery.
        let started = ContinuousClock.now
        let now: @Sendable () -> ContinuousClock.Instant = {
            network.urls.contains { $0.host == "router-a.example" } ? started.advanced(by: .seconds(31)) : started
        }

        let discovered = try await attestor(FakeVerifier(), network, now: now, fetchRouterAttestation: endpoint.fetcher).discoverRouter()

        XCTAssertNil(discovered, "No router verified, so the caller uses the fallback.")
        XCTAssertEqual(endpoint.requests.count, 1, "No candidate is fetched past the deadline.")
    }

    func testCancellingDiscovery() async {
        let network = routers()
        let endpoint = FakeRouterEndpoint(routers: ["router-a.example"], network: network, hanging: true)
        let attestor = attestor(FakeVerifier(), network, fetchRouterAttestation: endpoint.fetcher)
        let discovery = Task { try await attestor.discoverRouter() }
        try? await Task.sleep(nanoseconds: 100_000_000)
        discovery.cancel()

        await assertThrows({ try await discovery.value }, { $0 is CancellationError })
        XCTAssertFalse(network.urls.contains { $0.host == TinfoilConstants.fallbackEnclave }, "A cancelled discovery does not fall back.")
    }

    /// The caller's cancellation reaches a callback's task, as the end of
    /// discovery's deadline does.
    func testTheCallerCancelsTheCallback() async {
        let started = expectation(description: "the callback started")
        let cancelled = expectation(description: "the callback saw the cancellation")
        let attestor = attestor(FakeVerifier(), routers(), fetchRouterAttestation: RouterAttestationFetcher { _, _ in
            started.fulfill()
            do {
                try await Task.sleep(nanoseconds: 60_000_000_000)
            } catch {
                cancelled.fulfill()
                throw error
            }
            return ("router-a.example", Data())
        })
        let discovery = Task { try await attestor.discoverRouter() }
        await fulfillment(of: [started], timeout: 5)
        discovery.cancel()

        await assertThrows({ try await discovery.value }, { $0 is CancellationError })
        await fulfillment(of: [cancelled], timeout: 5)
    }

    func testTheDeadlineCancelsTheCallback() async throws {
        let cancelled = expectation(description: "the callback saw the cancellation")
        let attestor = attestor(FakeVerifier(), routers(), discoveryTimeout: 0.2, fetchRouterAttestation: RouterAttestationFetcher { _, _ in
            do {
                try await Task.sleep(nanoseconds: 60_000_000_000)
            } catch {
                cancelled.fulfill()
                throw error
            }
            return ("router-a.example", Data())
        })

        let discovered = try await attestor.discoverRouter()

        XCTAssertNil(discovered)
        await fulfillment(of: [cancelled], timeout: 5)
    }

    func testDiscoveryPassesOverARouterThatTheCheckRejects() async throws {
        let network = routers()
        let endpoint = FakeRouterEndpoint(routers: ["router-a.example", "router-b.example"], network: network)
        // The first verification is router-a's.
        let verified = Recorder<String>()
        let verificationCheck: VerificationCheck = { verification in
            if verified.record(verification.codeDigest) == 1 {
                throw Refusal()
            }
        }

        let discovered = try await attestor(FakeVerifier(), network, verificationCheck: verificationCheck, fetchRouterAttestation: endpoint.fetcher)
            .discoverRouter()

        XCTAssertEqual(discovered?.host, "router-b.example")
        XCTAssertEqual(endpoint.exclusions, [[], ["router-a.example"]])
        XCTAssertEqual(network.urls.count, 2, "The rejected router is not retried.")
    }
}
