import XCTest
import Foundation
@testable import Tinfoil

/// Records each pinned send and answers from a script, in place of the network.
private final class SendLog: @unchecked Sendable {
    private let lock = NSLock()
    private var _sent: [(request: URLRequest, fingerprint: String)] = []
    private let respond: (Int) throws -> Void

    /// respond receives how many sends came before this one, and throws to
    /// fail it.
    init(respond: @escaping (Int) throws -> Void = { _ in }) {
        self.respond = respond
    }

    var sent: [(request: URLRequest, fingerprint: String)] {
        lock.lock()
        defer { lock.unlock() }
        return _sent
    }

    func send(_ request: URLRequest, _ fingerprint: String) throws -> (Data, HTTPURLResponse) {
        lock.lock()
        let previous = _sent.count
        _sent.append((request, fingerprint))
        lock.unlock()
        try respond(previous)
        let response = HTTPURLResponse(url: request.url!, statusCode: 200, httpVersion: nil, headerFields: nil)!
        return (Data("ok".utf8), response)
    }
}

/// Requests through an enclave connection in TLS mode, as EnclaveHTTPClient
/// and RouterHTTPClient send them, with pinned sends recorded in place of the
/// network. The connection verifies lazily, so these tests also see when it
/// verifies.
final class EnclaveHTTPClientRequestTests: XCTestCase {
    private let rejection = PinnedTLS.Rejection(host: "enclave.example", reason: "presented a certificate whose key does not match the attestation")

    /// - Parameters:
    ///   - evidenceClock: The clock new evidence's freshness counts from; the
    ///     client's own clock by default.
    ///   - fetch: Fetches attestation documents; network's by default.
    private func client(
        network: FakeNetwork,
        log: SendLog,
        fetch: Attestor.Fetch? = nil,
        clock: ManualClock = ManualClock(),
        evidenceClock: (@Sendable () -> Date)? = nil,
        baseURL: URL? = nil,
        userCacheSecret: String = ""
    ) throws -> EnclaveConnection {
        try EnclaveConnection(
            handle: EnclaveHandle(
                enclave: "enclave.example",
                pin: Pin(repo: "org/repo"),
                attestationRelay: nil,
                attestor: Attestor(
                    verifier: FakeVerifier(now: evidenceClock ?? { clock.now }),
                    fetch: fetch ?? { try network.fetch($0) },
                    retryDelay: 0
                ),
                now: { clock.now }
            ),
            transportMode: .tls,
            baseURL: baseURL,
            userCacheSecret: userCacheSecret,
            send: { try log.send($0, $1) }
        )
    }

    private func approving() -> FakeNetwork {
        FakeNetwork { url, _ in FakeNetwork.document("ok", for: url) }
    }

    func testRelativeURLResolvesAgainstTheBaseURL() async throws {
        let log = SendLog()
        let client = try client(network: approving(), log: log)
        XCTAssertEqual(client.baseURL.absoluteString, "https://enclave.example/")
        let before = await client.lastVerificationAttempt
        XCTAssertNil(before, "Creating a connection does no network I/O.")

        let (data, response) = try await client.data(from: URL(string: "/health?verbose=1")!)

        XCTAssertEqual(data, Data("ok".utf8))
        XCTAssertEqual(response.statusCode, 200)
        let sent = try XCTUnwrap(log.sent.first)
        XCTAssertEqual(sent.request.url?.absoluteString, "https://enclave.example/health?verbose=1")
        XCTAssertEqual(sent.fingerprint, "deadbeef", "Pinned to the verification's TLS key")
        let after = await client.lastVerificationAttempt
        XCTAssertNotNil(after?.report)
    }

    func testRelativeURLResolvesAgainstABaseURLPath() async throws {
        let log = SendLog()
        let client = try client(network: approving(), log: log, baseURL: URL(string: "https://enclave.example/api/")!)

        _ = try await client.data(from: URL(string: "v1/models")!)

        XCTAssertEqual(log.sent.first?.request.url?.absoluteString, "https://enclave.example/api/v1/models")
    }

    /// Over pinned TLS too, the body carries the secret and the salt that
    /// are derived from the client's secret, and not the secret.
    func testTheDerivedCacheSecretIsInjectedOverPinnedTLS() async throws {
        let log = SendLog()
        let client = try client(network: approving(), log: log, userCacheSecret: "client-level")
        var request = URLRequest(url: URL(string: "/v1/chat/completions")!)
        request.httpMethod = "POST"
        request.httpBody = Data(#"{"model":"m"}"#.utf8)

        _ = try await client.data(for: request)

        let body = try XCTUnwrap(log.sent.first?.request.httpBody)
        XCTAssertEqual(
            String(decoding: body, as: UTF8.self),
            #"{"model":"m","user_cache_secret":"XgDuBfDS57rbdc35Cm4dQ4tapfnikYuzJzrnC3HicuY","cache_salt":"9BWeOoH7k3hTgCuv22657rUFAXRW5QtKvoqh59iDSxQ"}"#
        )
    }

    func testRequestKeepsMethodHeadersAndBody() async throws {
        let log = SendLog()
        let client = try client(network: approving(), log: log)
        var request = URLRequest(url: URL(string: "/v1/thing")!)
        request.httpMethod = "POST"
        request.setValue("Bearer key", forHTTPHeaderField: "Authorization")
        request.httpBody = Data("{}".utf8)

        _ = try await client.data(for: request)

        let sent = try XCTUnwrap(log.sent.first).request
        XCTAssertEqual(sent.httpMethod, "POST")
        XCTAssertEqual(sent.value(forHTTPHeaderField: "Authorization"), "Bearer key")
        XCTAssertEqual(sent.httpBody, Data("{}".utf8))
    }

    func testPlainHTTPIsRefused() async throws {
        let log = SendLog()
        let client = try client(network: approving(), log: log)

        do {
            _ = try await client.data(from: URL(string: "http://enclave.example/health")!)
            XCTFail("a request with headers must not leave over plain HTTP")
        } catch TinfoilError.configurationError {
        }
        XCTAssertTrue(log.sent.isEmpty)
    }

    func testOtherHostsAreRefused() async throws {
        let network = approving()
        let log = SendLog()
        let client = try client(network: network, log: log)

        do {
            _ = try await client.data(from: URL(string: "https://elsewhere.example/health")!)
            XCTFail("credentials must not be sent to another host")
        } catch TinfoilError.configurationError(let failure) {
            XCTAssertTrue(failure.message.contains("elsewhere.example"), failure.message)
        }
        XCTAssertTrue(log.sent.isEmpty)
        XCTAssertTrue(network.urls.isEmpty, "A refused request is refused before verifying.")
    }

    func testCredentialsInARequestURLAreRefused() async throws {
        let network = approving()
        let log = SendLog()
        let client = try client(network: network, log: log)

        do {
            _ = try await client.data(from: URL(string: "https://user:secret@enclave.example/health")!)
            XCTFail("credentials in a request URL must not reach the enclave")
        } catch TinfoilError.configurationError(let failure) {
            XCTAssertFalse(failure.message.contains("secret"), "The credentials aren't echoed: \(failure.message)")
        }
        XCTAssertTrue(log.sent.isEmpty)
        XCTAssertTrue(network.urls.isEmpty, "A refused request is refused before verifying.")
    }

    func testASchemeWithoutAHostIsRefused() async throws {
        // URLSession would connect to elsewhere.example for this URL, though
        // Foundation reports no host for it.
        let network = approving()
        let log = SendLog()
        let client = try client(network: network, log: log)

        do {
            _ = try await client.data(from: URL(string: "https:elsewhere.example/collect")!)
            XCTFail("a URL naming another host without // must be refused")
        } catch TinfoilError.configurationError {
        }
        XCTAssertTrue(log.sent.isEmpty)
        XCTAssertTrue(network.urls.isEmpty, "A refused request is refused before verifying.")

        StubURLProtocol.serve { _ in .response(status: 200, body: Data()) }
        do {
            _ = try await PinnedTLS.send(
                URLRequest(url: URL(string: "https:elsewhere.example/collect")!),
                expecting: "unused",
                configuration: stubbed()
            )
            XCTFail("the pinned send must refuse it as well")
        } catch TinfoilError.configurationError {
        }
        XCTAssertTrue(StubURLProtocol.requests.isEmpty)
    }

    func testTheEnclavesOwnAbsoluteURLIsAllowed() async throws {
        let log = SendLog()
        let client = try client(network: approving(), log: log)

        _ = try await client.data(from: URL(string: "https://ENCLAVE.example:443/health")!)

        XCTAssertEqual(log.sent.count, 1)
    }

    private func stubbed() -> URLSessionConfiguration {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.protocolClasses = [StubURLProtocol.self]
        return configuration
    }

    /// A stubbed configuration with its own timeout. URLSession applies a
    /// timeout set on the request over the session's, longer or shorter,
    /// which is what lets a caller raise it for a pinned request.
    private func stubbed(timeout: TimeInterval) -> URLSessionConfiguration {
        let configuration = stubbed()
        configuration.timeoutIntervalForRequest = timeout
        return configuration
    }

    func testAPinnedRequestWaitsAsLongAsItsTimeout() async throws {
        StubURLProtocol.serve { _ in .delayed(0.6, body: Data("ok".utf8)) }
        var request = URLRequest(url: URL(string: "https://enclave.example/v1/convert/file")!)
        request.timeoutInterval = 3

        let (data, response) = try await PinnedTLS.send(request, expecting: "unused", configuration: stubbed(timeout: 0.3))

        XCTAssertEqual(response.statusCode, 200)
        XCTAssertEqual(data, Data("ok".utf8))
    }

    func testAPinnedRequestTimesOutAtItsTimeout() async throws {
        StubURLProtocol.serve { _ in .hang }
        var request = URLRequest(url: URL(string: "https://enclave.example/health")!)
        request.timeoutInterval = 0.3

        do {
            _ = try await PinnedTLS.send(request, expecting: "unused", configuration: stubbed(timeout: 60))
            XCTFail("a request with no data before its timeout must time out")
        } catch let error as URLError {
            XCTAssertEqual(error.code, .timedOut)
        }
    }

    // The stub answers without TLS, so these exercise the redirect policy and
    // not the certificate pin, which the live tests cover.
    func testARedirectToAnotherHostIsRefused() async throws {
        let elsewhere = URL(string: "https://elsewhere.example/collect")!
        StubURLProtocol.serve { request in
            request.url == elsewhere ? .response(status: 200, body: Data()) : .redirect(to: elsewhere)
        }

        do {
            _ = try await PinnedTLS.send(
                URLRequest(url: URL(string: "https://enclave.example/health")!),
                expecting: "unused",
                configuration: stubbed()
            )
            XCTFail("a redirect off the enclave must be refused")
        } catch TinfoilError.configurationError(let failure) {
            XCTAssertTrue(failure.message.contains("elsewhere.example"), failure.message)
        }
        XCTAssertFalse(StubURLProtocol.requests.contains { $0.url == elsewhere }, "The other host is never asked.")
    }

    func testARedirectWithinTheEnclaveIsFollowed() async throws {
        let moved = URL(string: "https://enclave.example/health/v2")!
        StubURLProtocol.serve { request in
            request.url == moved ? .response(status: 200, body: Data("ok".utf8)) : .redirect(to: moved)
        }

        let (data, response) = try await PinnedTLS.send(
            URLRequest(url: URL(string: "https://enclave.example/health")!),
            expecting: "unused",
            configuration: stubbed()
        )

        XCTAssertEqual(response.statusCode, 200)
        XCTAssertEqual(data, Data("ok".utf8))
    }

    func testARedirectToPlainHTTPIsRefused() async throws {
        let downgraded = URL(string: "http://enclave.example/health")!
        StubURLProtocol.serve { _ in .redirect(to: downgraded) }

        do {
            _ = try await PinnedTLS.send(
                URLRequest(url: URL(string: "https://enclave.example/health")!),
                expecting: "unused",
                configuration: stubbed()
            )
            XCTFail("a redirect to plain HTTP must be refused")
        } catch let error as URLError {
            XCTAssertEqual(error.code, .appTransportSecurityRequiresSecureConnection)
        }
        XCTAssertFalse(StubURLProtocol.requests.contains { $0.url == downgraded })
    }

    func testARejectedKeyIsVerifiedAgainAndRetriedOnce() async throws {
        let network = approving()
        let log = SendLog { previous in
            if previous == 0 { throw self.rejection }
        }
        let client = try client(network: network, log: log)

        _ = try await client.data(from: URL(string: "/health")!)

        XCTAssertEqual(log.sent.count, 2)
        XCTAssertEqual(network.urls.count, 2, "The enclave was verified again before the retry.")
    }

    func testCancellingDuringTheNewVerificationPreventsTheRetry() async throws {
        let network = approving()
        let log = SendLog { previous in
            if previous == 0 { throw self.rejection }
        }
        let gate = AsyncGate()
        let verifyingAgain = expectation(description: "verifying again after the rejection")
        let client = try client(network: network, log: log, fetch: { url in
            if network.urls.count == 1 {
                verifyingAgain.fulfill()
                await gate.wait()
            }
            return try network.fetch(url)
        })

        let request = Task { try await client.data(from: URL(string: "/health")!) }
        await fulfillment(of: [verifyingAgain], timeout: 1)
        // As when the user signs out while the request waits to be retried
        request.cancel()
        await gate.open()

        do {
            _ = try await request.value
            XCTFail("a cancelled request must not be retried")
        } catch is CancellationError {
        }
        XCTAssertEqual(log.sent.count, 1, "The request was not sent again.")
    }

    func testRecoverableBytesNeedsEHBP() async throws {
        let log = SendLog()
        let client = try client(network: approving(), log: log)

        do {
            _ = try await client.recoverableBytes(for: URLRequest(url: URL(string: "/v1/chat/completions")!))
            XCTFail("pinned TLS has no session recovery token")
        } catch TinfoilError.configurationError {
        }
        XCTAssertTrue(log.sent.isEmpty)
    }

    func testAKeyRejectedAfterVerifyingAgainFails() async throws {
        let network = approving()
        let log = SendLog { _ in throw self.rejection }
        let client = try client(network: network, log: log)

        do {
            _ = try await client.data(from: URL(string: "/health")!)
            XCTFail("a key the attestation does not endorse must not be used")
        } catch TinfoilError.attestationError(let failure) {
            XCTAssertTrue(failure.message.contains("does not match the attestation"), failure.message)
        }
        XCTAssertEqual(log.sent.count, 2)
        XCTAssertEqual(network.urls.count, 2)
    }

    /// Serves documents with verdict's current value, or fails as a network
    /// error does while it is "offline"
    private func scripted(_ verdict: Verdict) -> FakeNetwork {
        FakeNetwork { url, _ in
            if verdict.value == "offline" {
                throw TinfoilError.network("attestation source unreachable")
            }
            return FakeNetwork.document(verdict.value, for: url)
        }
    }

    func testAFailedReverifyStopsRequestsUntilTheEnclaveVerifiesAgain() async throws {
        let verdict = Verdict("ok")
        let network = scripted(verdict)
        let log = SendLog()
        let client = try client(network: network, log: log)
        _ = try await client.data(from: URL(string: "/health")!)
        let verified = await client.lastVerificationAttempt?.report
        let first = try XCTUnwrap(verified)

        verdict.value = "reject"
        do {
            _ = try await client.reverify()
            XCTFail("a rejected attestation must fail the re-verification")
        } catch TinfoilError.attestationError {
        }
        let last = await client.lastVerificationAttempt
        XCTAssertNotNil(last?.error, "lastVerificationAttempt returns the failure, not \(first).")
        let fetched = network.urls.count
        do {
            _ = try await client.data(from: URL(string: "/health")!)
            XCTFail("a request must not go out under the discarded verification")
        } catch TinfoilError.attestationError {
        }
        XCTAssertGreaterThan(network.urls.count, fetched, "The request verified the enclave again.")
        XCTAssertEqual(log.sent.count, 1, "Nothing is sent while the enclave fails verification.")

        verdict.value = "ok"
        _ = try await client.data(from: URL(string: "/health")!)
        XCTAssertEqual(log.sent.count, 2, "Once the enclave verifies again, requests go through.")
        let recovered = await client.lastVerificationAttempt?.report
        XCTAssertNotNil(recovered)
        XCTAssertNotEqual(recovered, first, "The request went out under the new verification.")
    }

    func testAReverifyThatCannotReachTheAttestationSourceKeepsTheVerification() async throws {
        let verdict = Verdict("ok")
        let network = scripted(verdict)
        let log = SendLog()
        let client = try client(network: network, log: log)
        let first = try await client.ensureVerified()

        verdict.value = "offline"
        do {
            _ = try await client.reverify()
            XCTFail("an unreachable attestation source must fail the re-verification")
        } catch TinfoilError.networkError {
        }
        let fetched = network.urls.count
        _ = try await client.data(from: URL(string: "/health")!)

        XCTAssertEqual(log.sent.count, 1, "The still-valid verification carries the request.")
        XCTAssertEqual(network.urls.count, fetched, "No new verification was needed.")
        let usable = await client.handle.usable
        XCTAssertEqual(usable, first)
        let last = await client.lastVerificationAttempt
        XCTAssertNotNil(last?.error, "lastVerificationAttempt still returns the failed attempt.")
    }

    func testAFailedRecoveryFromARejectedKeyStopsRequests() async throws {
        let verdict = Verdict("ok")
        let network = scripted(verdict)
        let log = SendLog { previous in
            if previous == 0 { throw self.rejection }
        }
        let client = try client(network: network, log: log)
        let first = try await client.ensureVerified()

        // The enclave presents another key, and its new evidence fails.
        verdict.value = "reject"
        do {
            _ = try await client.data(from: URL(string: "/health")!)
            XCTFail("a key that no verification endorses must not be used")
        } catch TinfoilError.attestationError {
        }
        let last = await client.lastVerificationAttempt
        XCTAssertNotNil(last?.error, "lastVerificationAttempt returns the failed recovery, not \(first).")
        do {
            _ = try await client.data(from: URL(string: "/health")!)
            XCTFail("a request must not go out under the discarded verification")
        } catch TinfoilError.attestationError {
        }
        XCTAssertEqual(log.sent.count, 1, "Only the rejected attempt was sent.")

        verdict.value = "ok"
        _ = try await client.data(from: URL(string: "/health")!)
        XCTAssertEqual(log.sent.count, 2)
    }

    /// A key rejection discards the verification before verifying again, so
    /// a re-verification that can't reach the attestation source leaves no
    /// current verification, and no request goes out under the rejected key.
    func testAKeyRejectionThenAnUnreachableAttestationSourceLeavesNoCurrentVerification() async throws {
        let verdict = Verdict("ok")
        let network = scripted(verdict)
        let log = SendLog { previous in
            if previous == 0 { throw self.rejection }
        }
        let client = try client(network: network, log: log)
        let first = try await client.ensureVerified()

        verdict.value = "offline"
        do {
            _ = try await client.data(from: URL(string: "/health")!)
            XCTFail("the request must fail while the enclave can't be verified again")
        } catch TinfoilError.networkError {
        }
        let current = await client.currentVerification
        XCTAssertNil(current, "The rejected verification \(first) is no longer in use.")
        let usable = await client.handle.usable
        XCTAssertNil(usable)

        do {
            _ = try await client.data(from: URL(string: "/health")!)
            XCTFail("a request must not go out under the rejected key")
        } catch TinfoilError.networkError {
        }
        XCTAssertEqual(log.sent.count, 1, "Only the rejected attempt was sent.")

        verdict.value = "ok"
        _ = try await client.data(from: URL(string: "/health")!)
        XCTAssertEqual(log.sent.count, 2)
        let recovered = await client.currentVerification
        XCTAssertNotNil(recovered)
        XCTAssertNotEqual(recovered, first)
    }

    func testAKeyRejectionThenASuccessfulReverificationReportsTheNewVerification() async throws {
        let network = approving()
        let log = SendLog { previous in
            if previous == 0 { throw self.rejection }
        }
        let client = try client(network: network, log: log)
        let first = try await client.ensureVerified()

        _ = try await client.data(from: URL(string: "/health")!)

        XCTAssertEqual(log.sent.count, 2, "The request was replayed once.")
        let current = await client.currentVerification
        let last = await client.lastVerificationAttempt?.report
        XCTAssertNotNil(current)
        XCTAssertNotEqual(current, first)
        XCTAssertEqual(current, last, "The new verification is the one in use.")
    }

    func testARejectionAfterTheRequestMayHaveBeenSentIsNotRetried() async throws {
        let network = approving()
        let afterRedirect = PinnedTLS.Rejection(
            host: rejection.host,
            reason: rejection.reason,
            requestMayHaveBeenSent: true
        )
        let log = SendLog { _ in throw afterRedirect }
        let client = try client(network: network, log: log)

        do {
            _ = try await client.data(for: URLRequest(url: URL(string: "/v1/thing")!))
            XCTFail("a request that may have reached the enclave must not be replayed")
        } catch TinfoilError.attestationError {
        }
        XCTAssertEqual(log.sent.count, 1)
        XCTAssertEqual(network.urls.count, 1, "Verifying again would only lead to a replay.")
    }

    func testAVerificationAlreadyPastItsDeadlineIsRefused() async throws {
        // The evidence is good for an hour of real time, but the client's clock
        // is two hours ahead, so the new verification arrives already expired.
        let clock = ManualClock()
        clock.advance(by: 2 * 3600)
        let log = SendLog()
        let client = try client(network: approving(), log: log, clock: clock, evidenceClock: { Date() })

        do {
            _ = try await client.data(from: URL(string: "/health")!)
            XCTFail("an expired verification must not authorize a request")
        } catch TinfoilError.attestationError(let failure) {
            XCTAssertTrue(failure.message.contains("freshness deadline"), failure.message)
        }
        XCTAssertTrue(log.sent.isEmpty)
    }

    func testOtherErrorsAreNeitherRetriedNorWrapped() async throws {
        let network = approving()
        let log = SendLog { _ in throw URLError(.timedOut) }
        let client = try client(network: network, log: log)

        do {
            _ = try await client.data(from: URL(string: "/health")!)
            XCTFail("the network error must surface")
        } catch let error as URLError {
            XCTAssertEqual(error.code, .timedOut)
        }
        XCTAssertEqual(log.sent.count, 1)
        XCTAssertEqual(network.urls.count, 1)
    }

    func testAnExpiredVerificationIsRenewedBeforeSending() async throws {
        let network = approving()
        let clock = ManualClock()
        let client = try client(network: network, log: SendLog(), clock: clock)

        _ = try await client.data(from: URL(string: "/health")!)
        _ = try await client.data(from: URL(string: "/health")!)
        XCTAssertEqual(network.urls.count, 1, "A current verification is reused.")

        clock.advance(by: 2 * 3600)
        _ = try await client.data(from: URL(string: "/health")!)
        XCTAssertEqual(network.urls.count, 2, "An expired verification is renewed first.")
    }

    func testLivePinnedRequest() async throws {
        try requireLiveIntegration()
        let client = try await EnclaveHTTPClient(enclave: TinfoilConstants.fallbackEnclave, trust: .either(repo: TinfoilConstants.defaultGithubRepo, project: TinfoilConstants.defaultGithubRepo))

        let (data, response) = try await client.data(from: URL(string: "/health")!)

        XCTAssertEqual(response.statusCode, 200)
        XCTAssertFalse(data.isEmpty)
    }

    /// A streamed response comes over a connection pinned to the attested key.
    func testLivePinnedStream() async throws {
        try requireLiveIntegration()
        let client = try await EnclaveHTTPClient(enclave: TinfoilConstants.fallbackEnclave, trust: .either(repo: TinfoilConstants.defaultGithubRepo, project: TinfoilConstants.defaultGithubRepo))
        let report = try await client.ensureVerified()
        let verification = try XCTUnwrap(report.verifiedFacts)
        let request = URLRequest(url: URL(string: "https://\(TinfoilConstants.fallbackEnclave)/health")!)

        let (body, response) = try await PinnedTLS.stream(request, expecting: verification.tlsPublicKeyFingerprint)
        var received = Data()
        for try await chunk in body {
            received.append(chunk)
        }

        XCTAssertEqual(response.statusCode, 200)
        XCTAssertFalse(received.isEmpty)
    }

    func testLiveStreamWithTheWrongKeyIsRefused() async throws {
        try requireLiveIntegration()
        let request = URLRequest(url: URL(string: "https://\(TinfoilConstants.fallbackEnclave)/health")!)

        do {
            _ = try await PinnedTLS.stream(request, expecting: String(repeating: "0", count: 64))
            XCTFail("a certificate whose key is not the expected one must be refused")
        } catch let rejection as PinnedTLS.Rejection {
            XCTAssertEqual(rejection.host, TinfoilConstants.fallbackEnclave)
            XCTAssertFalse(rejection.requestMayHaveBeenSent)
        }
    }

    func testLiveConnectionWithTheWrongKeyIsRefused() async throws {
        try requireLiveIntegration()
        let request = URLRequest(url: URL(string: "https://\(TinfoilConstants.fallbackEnclave)/health")!)

        do {
            _ = try await PinnedTLS.send(request, expecting: String(repeating: "0", count: 64))
            XCTFail("a certificate whose key is not the expected one must be refused")
        } catch let rejection as PinnedTLS.Rejection {
            XCTAssertEqual(rejection.host, TinfoilConstants.fallbackEnclave)
        }
    }
}
