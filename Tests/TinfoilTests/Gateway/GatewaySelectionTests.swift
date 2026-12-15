import XCTest
import Foundation
@testable import Tinfoil

/// The gateway router when the gateway selects replicas: what it asks the
/// gateway, which replicas it keeps for a caller, and what it does when one
/// stops verifying.
final class GatewaySelectionTests: XCTestCase {
    private static let base = URL(string: "https://gw.example/")!
    private static let model = "m"

    /// One request for a replica that a `SelectingGateway` received
    struct Asked: Equatable {
        let caller: GatewayCaller
        let prefix: String
        let exclude: [String]
    }

    /// A router over a stand-in for a gateway that selects replicas. The
    /// gateway answers the nth request for a replica with the nth of
    /// `answers`, and every later one with the last, unless `refuse` gives a
    /// refusal for it. Each replica verifies unless its label or its
    /// reference is in `broken`, and answers a request as `reply` says, or
    /// with 204.
    final class SelectingGateway: @unchecked Sendable {
        let clock = ManualClock()
        private let lock = NSLock()
        private var _answers: [String]
        private var _broken: Set<String> = []
        private var _asked: [Asked] = []
        private var _nonces: [Data] = []
        private var _fromDocument: [String: Int] = [:]
        private var _fromRelay: [String: Int] = [:]
        private var _attempts: [GatewayRouter.Replica] = []
        private var _sent: [URLRequest] = []
        private var _forwarded: [URLRequest] = []
        private var _reply: @Sendable (String) -> (Int, [String: String])? = { _ in nil }
        private var _entry: @Sendable (String, Int) -> CatalogEntry = { label, _ in CatalogEntry(repo: "tinfoilsh/test", hosts: [label]) }
        private var _beforeAnswer: @Sendable (Int) async -> Void = { _ in }
        private var _refuse: @Sendable (Int) -> GatewayRefusal? = { _ in nil }
        private(set) var router: GatewayRouter!

        init(
            _ answers: String...,
            pins: [String: (reference: String, attestor: Attestor?)] = [GatewaySelectionTests.model: ("tinfoilsh/test", nil)],
            secret: String = "",
            maximumReplicas: Int = GatewayRouter.maximumReplicas
        ) throws {
            _answers = answers
            router = GatewayRouter(
                baseURL: GatewaySelectionTests.base,
                policy: try GatewayPolicy(pins: pins, attestor: Attestor(verifier: FakeVerifier())),
                source: .gateway({ caller, prefix, nonce, exclude in
                    let number = self.lock.withLock { () -> Int in
                        self._asked.append(Asked(caller: caller, prefix: prefix, exclude: exclude))
                        self._nonces.append(nonce)
                        return self._asked.count
                    }
                    await self.beforeAnswer(number)
                    if let refusal = self.refuse(number) {
                        throw refusal
                    }
                    return self.lock.withLock { () -> GatewaySelection in
                        let label = self._answers[min(number, self._answers.count) - 1]
                        return GatewaySelection(label: label, entry: self._entry(label, number), document: Self.document(of: label, for: nonce))
                    }
                }),
                forward: { request in
                    self.lock.withLock { self._forwarded.append(request) }
                    return RecoverableResponse(
                        response: HTTPURLResponse(url: request.url!, statusCode: 200, httpVersion: "HTTP/1.1", headerFields: nil)!,
                        recoveryToken: nil,
                        body: AsyncThrowingStream { $0.finish() }
                    )
                },
                secret: secret,
                maximumReplicas: maximumReplicas,
                makeReplica: { replica, _ in Replica(replica, of: self) }
            )
        }

        /// The document that the gateway serves for the replica that it
        /// labels label, in answer to nonce
        static func document(of label: String, for nonce: Data) -> Data {
            Data("document of \(label) for ".utf8) + nonce
        }

        var answers: [String] {
            get { lock.withLock { _answers } }
            set { lock.withLock { _answers = newValue } }
        }
        var broken: Set<String> {
            get { lock.withLock { _broken } }
            set { lock.withLock { _broken = newValue } }
        }
        var reply: @Sendable (String) -> (Int, [String: String])? {
            get { lock.withLock { _reply } }
            set { lock.withLock { _reply = newValue } }
        }
        /// What the gateway says that the replica that it labels is verified
        /// against, in its nth answer
        var entry: @Sendable (String, Int) -> CatalogEntry {
            get { lock.withLock { _entry } }
            set { lock.withLock { _entry = newValue } }
        }
        /// Runs before the gateway answers its nth request for a replica
        var beforeAnswer: @Sendable (Int) async -> Void {
            get { lock.withLock { _beforeAnswer } }
            set { lock.withLock { _beforeAnswer = newValue } }
        }
        /// What the gateway refuses its nth request for a replica with, or
        /// nil to answer it
        var refuse: @Sendable (Int) -> GatewayRefusal? {
            get { lock.withLock { _refuse } }
            set { lock.withLock { _refuse = newValue } }
        }
        var asked: [Asked] { lock.withLock { _asked } }
        var nonces: [Data] { lock.withLock { _nonces } }
        /// How many times each replica was verified from a document that
        /// came with the gateway's answer
        var fromDocument: [String: Int] { lock.withLock { _fromDocument } }
        /// How many times each replica was verified by fetching its document
        var fromRelay: [String: Int] { lock.withLock { _fromRelay } }
        /// The replicas whose verification was attempted, in order
        var attempts: [GatewayRouter.Replica] { lock.withLock { _attempts } }
        /// The sealed requests, in the order that they were sent
        var sent: [URLRequest] { lock.withLock { _sent } }
        var sealedTo: [String] { sent.map { $0.value(forHTTPHeaderField: GatewayRequest.sealHeader) ?? "" } }
        var forwarded: [URLRequest] { lock.withLock { _forwarded } }

        /// Sends a request for the model with the credential and the cache
        /// prefix, and returns the label of the replica that answered it.
        func request(_ authorization: String, prefix: String, file: StaticString = #filePath, line: UInt = #line) async throws -> String {
            var request = URLRequest(url: URL(string: "v1/files", relativeTo: GatewaySelectionTests.base)!)
            request.setValue(GatewaySelectionTests.model, forHTTPHeaderField: GatewayRequest.modelHeader)
            if !authorization.isEmpty {
                request.setValue(authorization, forHTTPHeaderField: "Authorization")
            }
            if !prefix.isEmpty {
                request.setValue(prefix, forHTTPHeaderField: GatewayRequest.cachePrefixHeader)
            }
            let response = try await router.open(request)
            return try XCTUnwrap(response.response.value(forHTTPHeaderField: Replica.answeredBy), file: file, line: line)
        }

        /// One replica, which keeps a verification for an hour as a real one
        /// does.
        final class Replica: GatewayReplica, @unchecked Sendable {
            static let answeredBy = "X-Answered-By"

            private let replica: GatewayRouter.Replica
            private unowned let gateway: SelectingGateway
            private let lock = NSLock()
            private var current: VerificationReport?
            private var last: Result<VerificationReport, TinfoilError>?

            init(_ replica: GatewayRouter.Replica, of gateway: SelectingGateway) {
                self.replica = replica
                self.gateway = gateway
            }

            private var label: String { replica.host }

            private func verify() throws -> VerificationReport {
                gateway.lock.withLock { gateway._attempts.append(replica) }
                guard gateway.broken.isDisjoint(with: [label, replica.reference]) else {
                    let error = TinfoilError.attestation("\(label) does not verify")
                    lock.withLock {
                        current = nil
                        last = .failure(error)
                    }
                    throw error
                }
                let report = VerificationReport.stub(repo: replica.reference, expiresAt: gateway.clock.now.addingTimeInterval(3600)).withHost(label)
                lock.withLock {
                    current = report
                    last = .success(report)
                }
                return report
            }

            var currentVerification: VerificationReport? {
                get async { lock.withLock { current.flatMap { gateway.clock.now < $0.freshnessExpiresAt ? $0 : nil } } }
            }

            var lastVerificationAttempt: Result<VerificationReport, TinfoilError>? {
                get async { lock.withLock { last } }
            }

            func usableVerification() async throws -> VerificationReport {
                if let current = await currentVerification {
                    return current
                }
                return try await reverify()
            }

            func reverify() async throws -> VerificationReport {
                gateway.lock.withLock { gateway._fromRelay[label, default: 0] += 1 }
                return try verify()
            }

            func verify(document: Data, nonce: Data) async throws -> VerificationReport {
                guard document == SelectingGateway.document(of: label, for: nonce) else {
                    throw TinfoilError.attestation("the document is not \(label)'s for the nonce")
                }
                gateway.lock.withLock { gateway._fromDocument[label, default: 0] += 1 }
                return try verify()
            }

            func open(_ request: URLRequest) async throws -> RecoverableResponse {
                gateway.lock.withLock { gateway._sent.append(request) }
                let (status, headers) = gateway.reply(label) ?? (204, [Self.answeredBy: label])
                return RecoverableResponse(
                    response: HTTPURLResponse(url: request.url!, statusCode: status, httpVersion: "HTTP/1.1", headerFields: headers)!,
                    recoveryToken: nil,
                    body: AsyncThrowingStream { $0.finish() }
                )
            }

            func close() async {}
        }
    }

    private func caller(_ authorization: String = "") -> GatewayCaller {
        GatewayCaller(model: Self.model, authorization: authorization)
    }

    private func assertError(
        _ expected: (TinfoilError) -> Bool,
        _ body: () async throws -> Any,
        file: StaticString = #filePath,
        line: UInt = #line
    ) async {
        do {
            _ = try await body()
            XCTFail("expected an error", file: file, line: line)
        } catch let error as TinfoilError {
            XCTAssertTrue(expected(error), "\(error)", file: file, line: line)
        } catch {
            XCTFail("unexpected \(error)", file: file, line: line)
        }
    }

    // MARK: - Selection

    func testTheGatewayNamesACallersFirstReplica() async throws {
        let gateway = try SelectingGateway("first")
        let answered = try await gateway.request("Bearer one", prefix: "prefix")
        XCTAssertEqual(answered, "first")
        XCTAssertEqual(gateway.asked, [Asked(caller: caller("Bearer one"), prefix: "prefix", exclude: [])], "The gateway is asked with what it routes a request by.")
        XCTAssertEqual(gateway.nonces.map(\.count), [GatewaySelector.nonceBytes])
        XCTAssertEqual(gateway.fromDocument, ["first": 1], "The replica is verified from the document that came with its label.")
        XCTAssertEqual(gateway.fromRelay, [:], "No other document is fetched.")
        XCTAssertEqual(gateway.sealedTo, ["first"], "The request names the replica that it is sealed to by its label.")

        for prefix in ["prefix", "another prefix", ""] {
            let again = try await gateway.request("Bearer one", prefix: prefix)
            XCTAssertEqual(again, "first")
        }
        XCTAssertEqual(gateway.asked.count, 1, "A caller with a replica asks for no other.")

        let other = try await gateway.request("Bearer two", prefix: "prefix")
        XCTAssertEqual(other, "first")
        XCTAssertEqual(gateway.asked.last?.caller, caller("Bearer two"), "Each credential is given its own replicas.")
        XCTAssertEqual(gateway.fromDocument, ["first": 1], "A replica that already verified is not verified again for another caller.")

        let report = try await gateway.router.ensureVerified(model: Self.model)
        XCTAssertEqual(report.metadata.host, "first")
        XCTAssertEqual(gateway.asked.last, Asked(caller: caller(), prefix: "", exclude: []), "Without a request there is no credential and no prefix to ask with.")
        XCTAssertEqual(gateway.asked.count, 3)
        XCTAssertEqual(Set(gateway.nonces).count, 3, "Each request for a replica has a nonce of its own.")

        let entries = await gateway.router.replicaVerifications
        XCTAssertEqual(entries.map(\.host), ["first"])
        XCTAssertEqual(entries.first?.models, [Self.model])
    }

    /// The gateway is asked with the model that the body names, the
    /// request's credential and the cache prefix that the request is sent
    /// with.
    func testTheGatewayIsAskedWithTheRequestsModelCredentialAndPrefix() async throws {
        let gateway = try SelectingGateway("first", secret: "test-secret")
        var request = URLRequest(url: URL(string: "v1/chat/completions", relativeTo: Self.base)!)
        request.httpMethod = "POST"
        request.httpBody = Data(#"{"model":"m","prompt_cache_key":"spec","messages":[{"role":"user","content":"hello"}]}"#.utf8)
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.setValue("Bearer test-api-key", forHTTPHeaderField: "Authorization")
        _ = try await gateway.router.open(request)

        let sent = try XCTUnwrap(gateway.sent.first)
        let prefix = try XCTUnwrap(sent.value(forHTTPHeaderField: GatewayRequest.cachePrefixHeader))
        XCTAssertEqual(gateway.asked, [Asked(caller: caller("Bearer test-api-key"), prefix: prefix, exclude: [])])
        XCTAssertEqual(sent.value(forHTTPHeaderField: GatewayRequest.sealHeader), "first")
        XCTAssertEqual(sent.value(forHTTPHeaderField: GatewayRequest.modelHeader), Self.model)
        XCTAssertNil(sent.value(forHTTPHeaderField: "Expect"), "The client asks for no leave to send its body.")
    }

    /// Two access tokens of one subject share a cache salt and a cache
    /// prefix, and nothing else: each is its own caller, asks for its own
    /// replica and is sent as it is.
    func testTokensOfOneSubjectShareACacheScopeAndNothingElse() async throws {
        let gateway = try SelectingGateway("first", secret: "test-secret")
        // Both name the subject test-api-key, with other claims and another
        // signature.
        let tokens = [
            "Bearer eyJhbGciOiJFUzI1NiIsInR5cCI6ImF0K2p3dCJ9.eyJzdWIiOiJ0ZXN0LWFwaS1rZXkiLCJleHAiOjF9.c2lnbmF0dXJl",
            "Bearer eyJhbGciOiJFUzI1NiIsInR5cCI6ImFwcGxpY2F0aW9uL0FUK0pXVCJ9.eyJleHAiOjIsInN1YiI6InRlc3QtYXBpLWtleSJ9.YW5vdGhlciBzaWduYXR1cmU",
        ]
        for authorization in tokens {
            var request = URLRequest(url: URL(string: "v1/chat/completions", relativeTo: Self.base)!)
            request.httpMethod = "POST"
            request.httpBody = Data(#"{"model":"m","prompt_cache_key":"spec","messages":[{"role":"user","content":"hello"}]}"#.utf8)
            request.setValue("application/json", forHTTPHeaderField: "Content-Type")
            request.setValue(authorization, forHTTPHeaderField: "Authorization")
            _ = try await gateway.router.open(request)
        }

        let scopes = try gateway.sent.map { request -> [String] in
            let body = try XCTUnwrap(JSONSerialization.jsonObject(with: XCTUnwrap(request.httpBody)) as? [String: Any])
            return [
                try XCTUnwrap(body[GatewayRequest.cacheSaltField] as? String),
                try XCTUnwrap(request.value(forHTTPHeaderField: GatewayRequest.cachePrefixHeader)),
            ]
        }
        XCTAssertEqual(scopes.count, tokens.count)
        XCTAssertEqual(Set(scopes).count, 1, "Both are sent with the salt and the prefix of their subject.")
        XCTAssertEqual(gateway.sent.map { $0.value(forHTTPHeaderField: "Authorization") ?? "" }, tokens, "Each is sent under its own token.")
        XCTAssertEqual(gateway.asked.map(\.caller), tokens.map { caller($0) }, "A renewed token is another caller, whose request for a replica carries the token itself.")
    }

    func testAClientKeepsTheReplicasTheGatewayMovesItTo() async throws {
        let gateway = try SelectingGateway("first")
        gateway.reply = { $0 == "first" ? (412, [GatewayRequest.sealHeader: "second"]) : nil }
        let moved = try await gateway.request("Bearer one", prefix: "moved")
        XCTAssertEqual(moved, "second")
        XCTAssertEqual(gateway.sealedTo, ["first", "second"], "The request is sealed again to the replica that the gateway names.")
        XCTAssertEqual(gateway.fromRelay, ["second": 1], "The named replica's document is fetched with its label.")

        gateway.reply = { _ in nil }
        let stayed = try await gateway.request("Bearer one", prefix: "moved")
        XCTAssertEqual(stayed, "second", "A prefix stays on the replica that it was moved to.")
        for prefix in ["p1", "p2", "p3", "p4", "p5", "p6", "p7", "p8"] {
            let answered = try await gateway.request("Bearer one", prefix: prefix)
            XCTAssertEqual(answered, GatewayRouter.rank(["first", "second"], prefix: prefix, first: "").first, "Another prefix goes to its own first of the replicas known.")
        }
        XCTAssertEqual(gateway.asked.count, 1, "Replicas learned from the gateway's answers need no new request for one.")
        XCTAssertEqual(gateway.fromRelay, ["second": 1], "Each replica is verified once.")
    }

    func testASelectionThatFailsVerificationIsLeftOutOfTheNext() async throws {
        let gateway = try SelectingGateway("bad", "worse", "good")
        gateway.broken = ["bad", "worse"]
        let answered = try await gateway.request("Bearer one", prefix: "")
        XCTAssertEqual(answered, "good")
        XCTAssertEqual(gateway.asked.map(\.exclude), [[], ["bad"], ["bad", "worse"]])
        XCTAssertEqual(Set(gateway.nonces).count, 3, "Each request for a replica has a fresh nonce.")
        XCTAssertEqual(gateway.sealedTo, ["good"], "Nothing is sent to a replica that failed verification.")
        var entries = await gateway.router.replicaVerifications
        XCTAssertEqual(entries.map(\.host), ["bad", "good", "worse"], "Each replica that was tried is reported.")
        XCTAssertEqual(entries.map { $0.lastAttempt.error?.message }, ["bad does not verify", nil, "worse does not verify"])

        let never = try SelectingGateway("bad")
        never.broken = ["bad"]
        await assertError({ if case .attestationError = $0 { return $0.message == "bad does not verify" }; return false }) {
            try await never.request("", prefix: "")
        }
        XCTAssertEqual(never.asked.count, GatewayRouter.maximumSelections, "The gateway is asked a bounded number of times.")
        XCTAssertTrue(never.sent.isEmpty)
        entries = await never.router.replicaVerifications
        XCTAssertEqual(entries.map(\.host), ["bad"])
        XCTAssertNil(entries.first?.current)
        XCTAssertEqual(entries.first?.lastAttempt.error?.message, "bad does not verify")
    }

    func testAKnownReplicaThatNoLongerVerifiesIsReplaced() async throws {
        let gateway = try SelectingGateway("first", "second")
        var answered = try await gateway.request("Bearer one", prefix: "prefix")
        XCTAssertEqual(answered, "first")
        gateway.broken = ["first"]
        answered = try await gateway.request("Bearer one", prefix: "prefix")
        XCTAssertEqual(answered, "first", "A verification that is still valid is not made again.")

        gateway.clock.advance(by: 2 * 3600)
        answered = try await gateway.request("Bearer one", prefix: "prefix")
        XCTAssertEqual(answered, "second", "A replica whose verification ran out and fails is given up for a new one.")
        XCTAssertEqual(gateway.asked.count, 2)
        XCTAssertEqual(gateway.asked.last?.exclude, [], "A replica that was given up is not one that this request excluded.")
        answered = try await gateway.request("Bearer one", prefix: "prefix")
        XCTAssertEqual(answered, "second")
        XCTAssertEqual(gateway.asked.count, 2, "The replica that was given up is not asked about again.")
        let entries = await gateway.router.replicaVerifications
        XCTAssertEqual(entries.map(\.host), ["first", "second"])
        XCTAssertNil(entries.first?.current, "The replica that no longer verifies is reported with its failure.")
        XCTAssertEqual(entries.first?.lastAttempt.error?.message, "first does not verify")
    }

    /// A replica that the gateway moves a request to and that fails
    /// verification is reported, and is not one of the caller's replicas.
    func testAReplicaThatARequestIsMovedToAndThatFailsIsNotTheCallers() async throws {
        let gateway = try SelectingGateway("first")
        gateway.broken = ["second"]
        gateway.reply = { $0 == "first" ? (412, [GatewayRequest.sealHeader: "second"]) : nil }
        await assertError({
            if case .attestationError = $0 { return $0.message == "following gateway route to enclave second: second does not verify" }
            return false
        }) { try await gateway.request("Bearer one", prefix: "moved") }
        XCTAssertEqual(gateway.sealedTo, ["first"])
        let entries = await gateway.router.replicaVerifications
        XCTAssertEqual(entries.map(\.host), ["first", "second"])
        XCTAssertEqual(entries.last?.lastAttempt.error?.message, "second does not verify")

        gateway.reply = { _ in nil }
        let attempts = gateway.attempts.count
        let answered = try await gateway.request("Bearer one", prefix: "moved")
        XCTAssertEqual(answered, "first")
        XCTAssertEqual(gateway.attempts.count, attempts, "The replica that failed is not tried for the caller's next request.")
    }

    // MARK: - One label under two entries

    /// Two answers for one caller that name one label with different entries
    /// are each tried once, under their own entry.
    func testAnswersThatNameOneLabelWithDifferentEntriesAreEachTried() async throws {
        let gateway = try SelectingGateway("first", pins: [:])
        gateway.entry = { label, number in
            CatalogEntry(project: number == 1 ? "tinfoil-inference/a" : "tinfoil-inference/b", hosts: [label])
        }
        gateway.broken = ["tinfoil-inference/a"]
        let answered = try await gateway.request("Bearer one", prefix: "")
        XCTAssertEqual(answered, "first")
        XCTAssertEqual(gateway.attempts.map(\.reference), ["tinfoil-inference/a", "tinfoil-inference/b"], "Each entry is tried once.")
        XCTAssertEqual(gateway.asked.map(\.exclude), [[], ["first"]])
        let entries = await gateway.router.replicaVerifications
        XCTAssertEqual(entries.map(\.reference), ["tinfoil-inference/a", "tinfoil-inference/b"], "Each entry is reported.")
        XCTAssertEqual(entries.map { $0.current != nil }, [false, true], "The request is sealed under the entry that verified.")
    }

    /// A caller that knows one label under two entries tries each once: the
    /// second is not passed over for the first.
    func testACallersReplicasOfOneLabelAreEachTried() async throws {
        let gateway = try SelectingGateway("first", pins: [:])
        gateway.entry = { label, number in
            CatalogEntry(project: number == 1 ? "tinfoil-inference/a" : "tinfoil-inference/b", hosts: [label])
        }
        // While the gateway holds its first answer, the caller sends another
        // request, so that it knows the label under entry b and then under
        // entry a.
        gateway.beforeAnswer = { [unowned gateway] number in
            if number == 1 {
                _ = try? await gateway.request("Bearer one", prefix: "")
            }
        }
        _ = try await gateway.request("Bearer one", prefix: "")
        XCTAssertEqual(gateway.attempts.map(\.reference), ["tinfoil-inference/b", "tinfoil-inference/a"])

        gateway.broken = ["tinfoil-inference/b"]
        gateway.clock.advance(by: 2 * 3600)
        let answered = try await gateway.request("Bearer one", prefix: "")
        XCTAssertEqual(answered, "first")
        XCTAssertEqual(
            gateway.attempts.dropFirst(2).map(\.reference),
            ["tinfoil-inference/b", "tinfoil-inference/a"],
            "Each of the caller's replicas is tried once, under its own entry."
        )
        XCTAssertEqual(gateway.asked.count, 2, "The gateway is not asked again while a replica of the caller verifies.")
        let entries = await gateway.router.replicaVerifications
        XCTAssertEqual(entries.map { $0.current != nil }, [true, false], "Only the entry that verifies is in use.")
    }

    // MARK: - Bound on replicas

    /// The router keeps a bounded number of replicas, whichever callers they
    /// belong to. For one more it gives up the replica that it used least
    /// recently, for every caller, and a later request for that replica
    /// verifies it again.
    func testTheReplicasThatTheRouterKeepsAreBounded() async throws {
        let bound = 2
        let gateway = try SelectingGateway("first", "first", "second", "third", "first", maximumReplicas: bound)
        for credential in ["Bearer one", "Bearer two", "Bearer three"] {
            _ = try await gateway.request(credential, prefix: "")
        }
        var entries = await gateway.router.replicaVerifications
        XCTAssertEqual(entries.map(\.host), ["first", "second"])
        XCTAssertEqual(gateway.asked.count, 3)

        let fourth = try await gateway.request("Bearer four", prefix: "")
        XCTAssertEqual(fourth, "third")
        entries = await gateway.router.replicaVerifications
        XCTAssertEqual(entries.map(\.host), ["second", "third"], "The replica used least recently is given up.")
        XCTAssertEqual(gateway.fromDocument, ["first": 1, "second": 1, "third": 1])

        // Neither caller of the replica that was given up has it any more.
        for (credential, asked) in [("Bearer one", 5), ("Bearer two", 6)] {
            let answered = try await gateway.request(credential, prefix: "")
            XCTAssertEqual(answered, "first")
            XCTAssertEqual(gateway.asked.count, asked, "\(credential) asks the gateway for a replica again.")
        }
        XCTAssertEqual(gateway.fromDocument["first"], 2, "The replica that was given up is verified again, once.")
        entries = await gateway.router.replicaVerifications
        XCTAssertEqual(entries.count, bound, "The router never keeps more replicas than its bound.")
        XCTAssertEqual(entries.map(\.host), ["first", "third"])
    }

    /// A replica that failed verification keeps its entry, inside the same
    /// bound, and is given up when it is the one used least recently.
    func testAReplicaThatFailedVerificationIsKeptWithinTheBound() async throws {
        let gateway = try SelectingGateway("bad", "good", "third", maximumReplicas: 2)
        gateway.broken = ["bad"]
        _ = try await gateway.request("Bearer one", prefix: "")
        var entries = await gateway.router.replicaVerifications
        XCTAssertEqual(entries.map(\.host), ["bad", "good"])
        XCTAssertEqual(entries.first?.lastAttempt.error?.message, "bad does not verify")

        let answered = try await gateway.request("Bearer two", prefix: "")
        XCTAssertEqual(answered, "third")
        entries = await gateway.router.replicaVerifications
        XCTAssertEqual(entries.map(\.host), ["good", "third"], "The failed replica was used least recently.")
    }

    func testReverifyMovesOnFromAReplicaThatLosesItsVerification() async throws {
        let gateway = try SelectingGateway("first", "second")
        var report = try await gateway.router.ensureVerified(model: Self.model)
        XCTAssertEqual(report.metadata.host, "first")

        gateway.broken = ["first"]
        report = try await gateway.router.reverify(model: Self.model)
        XCTAssertEqual(report.metadata.host, "second", "A replica whose verification an attestation failure discards is given up for another.")
        XCTAssertEqual(gateway.asked.count, 2, "The gateway is asked for the other replica.")

        gateway.broken = ["first", "second"]
        gateway.answers = ["second"]
        await assertError({ if case .attestationError = $0 { return true }; return false }) {
            try await gateway.router.reverify(model: Self.model)
        }
    }

    func testAClosedRouterAsksTheGatewayNothing() async throws {
        let gateway = try SelectingGateway("first")
        _ = try await gateway.request("Bearer one", prefix: "")
        await gateway.router.close()
        let closed = { (error: TinfoilError) in error.message == "the client is closed" }
        await assertError(closed) { try await gateway.request("Bearer two", prefix: "") }
        await assertError(closed) { try await gateway.router.ensureVerified(model: Self.model) }
        await assertError(closed) { try await gateway.router.reverify(model: Self.model) }
        XCTAssertEqual(gateway.asked.count, 1)
    }

    // MARK: - Model list

    func testARequestForTheModelListAsksForNoReplica() async throws {
        let gateway = try SelectingGateway("first")
        var request = URLRequest(url: URL(string: "v1/models", relativeTo: Self.base)!)
        request.setValue("Bearer one", forHTTPHeaderField: "Authorization")
        let response = try await gateway.router.open(request)
        XCTAssertEqual(response.response.statusCode, 200)
        XCTAssertEqual(gateway.forwarded.map(\.url?.absoluteString), ["https://gw.example/v1/models"])
        XCTAssertEqual(gateway.forwarded.first?.allHTTPHeaderFields, ["Authorization": "Bearer one"])
        XCTAssertTrue(gateway.asked.isEmpty, "The gateway is asked for no replica.")
        XCTAssertTrue(gateway.sent.isEmpty)
    }

    // MARK: - Policy

    /// The project and repository of the gateway's answer are the model's
    /// entry, which the policy is resolved from before the answer's document
    /// is verified.
    func testThePolicyIsResolvedFromTheGatewaysAnswer() async throws {
        let unpinned = try SelectingGateway("first", pins: [:])
        unpinned.entry = { label, _ in CatalogEntry(repo: "tinfoilsh/x", project: "tinfoil-inference/x", hosts: [label]) }
        _ = try await unpinned.request("Bearer one", prefix: "")
        var entries = await unpinned.router.replicaVerifications
        XCTAssertEqual(entries.map(\.reference), ["tinfoil-inference/x"], "A model without a pin is verified against the project that the gateway names.")

        let pinned = try SelectingGateway("first", pins: [Self.model: ("tinfoil-inference/x@v2", nil)])
        pinned.entry = { label, _ in CatalogEntry(project: "tinfoil-inference/x", hosts: [label]) }
        _ = try await pinned.request("Bearer one", prefix: "")
        entries = await pinned.router.replicaVerifications
        XCTAssertEqual(entries.map(\.reference), ["tinfoil-inference/x@v2"], "A pinned model is verified against the complete pinned reference.")
        XCTAssertEqual(entries.map(\.pinnedModel), [Self.model])
    }

    func testAnAnswerThatThePolicyRefusesIsNotVerified() async throws {
        let isConfiguration = { (error: TinfoilError) -> Bool in if case .configurationError = error { return true }; return false }
        let unpinned = try SelectingGateway("first", pins: [:])
        for entry in [CatalogEntry(repo: "tinfoilsh/x", hosts: ["first"]), CatalogEntry(project: "tinfoil-inference/x@v1", hosts: ["first"]), CatalogEntry(hosts: ["first"])] {
            unpinned.entry = { _, _ in entry }
            await assertError(isConfiguration) { try await unpinned.request("Bearer one", prefix: "") }
        }

        let projectPin = try SelectingGateway("first", pins: [Self.model: ("tinfoil-inference/expected@v1", nil)])
        projectPin.entry = { label, _ in CatalogEntry(repo: "tinfoilsh/expected", hosts: [label]) }
        await assertError(isConfiguration) { try await projectPin.request("Bearer one", prefix: "") }
        projectPin.entry = { label, _ in CatalogEntry(project: "tinfoil-inference/other", hosts: [label]) }
        await assertError({
            if case .attestationError = $0 {
                return $0.message == #"model "m": expected project "tinfoil-inference/expected", gateway offered "tinfoil-inference/other""#
            }
            return false
        }) { try await projectPin.request("Bearer one", prefix: "") }

        let repositoryPin = try SelectingGateway("first")
        repositoryPin.entry = { label, _ in CatalogEntry(repo: "tinfoilsh/other", project: "tinfoil-inference/test", hosts: [label]) }
        await assertError({
            if case .attestationError = $0 {
                return $0.message == #"model "m": expected repository "tinfoilsh/test", gateway offered "tinfoilsh/other""#
            }
            return false
        }) { try await repositoryPin.request("Bearer one", prefix: "") }

        for gateway in [unpinned, projectPin, repositoryPin] {
            XCTAssertEqual(gateway.fromDocument, [:], "The answer's document is not verified.")
            XCTAssertTrue(gateway.sent.isEmpty, "Nothing is sealed.")
            XCTAssertEqual(gateway.asked.map(\.exclude), Array(repeating: [], count: gateway.asked.count), "A refused answer is not asked around.")
            let entries = await gateway.router.replicaVerifications
            XCTAssertTrue(entries.isEmpty)
        }
    }

    // MARK: - Bounds

    func testCallersAndTheirReplicasAreBounded() {
        var selected = GatewayCallerReplicas()
        let replica = { (host: String) in GatewayRouter.Replica(host: host, reference: "tinfoilsh/test", pinnedModel: Self.model) }
        let one = caller().key
        for count in 1...GatewayCallerReplicas.maximumReplicas + 1 {
            selected.learn(replica(String(repeating: "r", count: count)), for: one)
        }
        selected.learn(replica("rr"), for: one)
        let known = selected.of(one)
        XCTAssertEqual(known.count, GatewayCallerReplicas.maximumReplicas)
        XCTAssertFalse(known.contains(replica("r")), "A full list gives up its oldest replica.")
        XCTAssertEqual(known.last, replica(String(repeating: "r", count: GatewayCallerReplicas.maximumReplicas + 1)), "A replica that is known is not added again.")
        let only = GatewayCaller(model: "one", authorization: "").key
        selected.learn(replica("rr"), for: only)
        selected.learn(replica("rrr"), for: only)
        selected.forget(replica("rrr"), for: only)
        XCTAssertEqual(selected.of(only), [replica("rr")])
        XCTAssertTrue(selected.of(one).contains(replica("rrr")), "A replica that one caller forgets stays another's.")
        selected.forget(replica("rr"))
        XCTAssertFalse(selected.of(one).contains(replica("rr")), "A replica that is given up is gone from every caller.")
        XCTAssertNil(selected.known[only], "A caller without a replica left takes no place in the table.")

        for count in 1...GatewayCallerReplicas.maximumCallers {
            selected.learn(replica("r"), for: caller(String(repeating: "k", count: count)).key)
        }
        XCTAssertEqual(selected.known.count, GatewayCallerReplicas.maximumCallers, "A new caller takes the place of one other, not of all.")
        XCTAssertEqual(selected.of(caller(String(repeating: "k", count: GatewayCallerReplicas.maximumCallers)).key), [replica("r")])
    }

    /// A caller's replicas are kept under a digest of its `Authorization`
    /// header, so the header is not kept after the request that carried it.
    func testACallerIsKeptUnderADigestOfItsCredential() {
        let credential = "Bearer secret-credential"
        let key = caller(credential).key
        XCTAssertEqual(key, caller(credential).key)
        XCTAssertNotEqual(key, caller("Bearer another-credential").key)
        XCTAssertNotEqual(key, caller().key)
        XCTAssertNotEqual(key, GatewayCaller(model: "another", authorization: credential).key)
        XCTAssertEqual(
            key.credential.map { String(format: "%02x", $0) }.joined(),
            "a2d4b8d5b254cab9c6965538710115a0263b8367673e1ac490dc469f206f87ff",
            "The digest is the SHA-256 of the header."
        )

        var selected = GatewayCallerReplicas()
        selected.learn(GatewayRouter.Replica(host: "first", reference: "tinfoilsh/test", pinnedModel: Self.model), for: key)
        var kept = ""
        dump(selected, to: &kept)
        XCTAssertFalse(kept.contains("secret-credential"), "The table holds no credential: \(kept)")
        XCTAssertTrue(kept.contains(Self.model))
    }

    // MARK: - A request without a model

    private func chat(_ body: String, contentType: String = "application/json") -> URLRequest {
        var request = URLRequest(url: URL(string: "v1/chat/completions", relativeTo: Self.base)!)
        request.httpMethod = "POST"
        request.httpBody = Data(body.utf8)
        request.setValue(contentType, forHTTPHeaderField: "Content-Type")
        request.setValue("Bearer one", forHTTPHeaderField: "Authorization")
        return request
    }

    /// A request that names no model is refused before the gateway is asked
    /// for a replica.
    func testARequestThatNamesNoModelAsksTheGatewayNothing() async throws {
        let gateway = try SelectingGateway("first")
        var blank = chat(#"{"messages":[]}"#)
        blank.setValue(" ", forHTTPHeaderField: GatewayRequest.modelHeader)
        let unnamed = [
            chat(#"{"messages":[]}"#),
            chat(#"{"model":7,"messages":[]}"#),
            chat(#"[{"model":"m"}]"#),
            chat("model=m", contentType: "text/plain"),
            blank,
        ]
        for request in unnamed {
            await assertError({ $0 == .configuration("request names no model") }) { try await gateway.router.open(request) }
        }
        XCTAssertTrue(gateway.asked.isEmpty, "The gateway receives nothing.")
        XCTAssertTrue(gateway.attempts.isEmpty)
    }

    // MARK: - The gateway's refusal

    /// The gateway's refusal of a request for a replica, as
    /// `GatewaySelector.select` throws it, which amounts to error for a
    /// verification that no request started
    private static func refusal(_ status: Int, error: TinfoilError) -> GatewayRefusal {
        GatewayRefusal(
            response: HTTPURLResponse(
                url: URL(string: "replica-attestation?nonce=00", relativeTo: base)!,
                statusCode: status,
                httpVersion: "HTTP/1.1",
                headerFields: ["Content-Type": "application/json", "Retry-After": "7"]
            )!,
            body: Data(#"{"error":{"message":"refused","type":"server_error"}}"#.utf8),
            error: error
        )
    }

    /// The gateway's refusal to select a replica for a request is its answer
    /// to that request: its status, its headers and its body are the
    /// request's response, and nothing is verified or sealed.
    func testTheGatewaysRefusalIsTheRequestsResponse() async throws {
        for status in [404, 503] {
            let gateway = try SelectingGateway("first")
            let refusal = Self.refusal(status, error: .network("refused", status: status))
            gateway.refuse = { _ in refusal }

            let answer = try await gateway.router.open(chat(#"{"model":"m","messages":[]}"#))
            XCTAssertEqual(answer.response.statusCode, status)
            XCTAssertEqual(answer.response.value(forHTTPHeaderField: "Content-Type"), "application/json")
            XCTAssertEqual(answer.response.value(forHTTPHeaderField: "Retry-After"), "7")
            XCTAssertEqual(answer.response.url?.absoluteString, "https://gw.example/v1/chat/completions", "The response is the request's.")
            var body = Data()
            for try await chunk in answer.body {
                body.append(chunk)
            }
            XCTAssertEqual(body, refusal.body)
            XCTAssertNil(answer.recoveryToken)
            XCTAssertEqual(gateway.asked, [Asked(caller: caller("Bearer one"), prefix: "", exclude: [])])
            XCTAssertTrue(gateway.attempts.isEmpty, "Nothing is verified.")
            XCTAssertTrue(gateway.sent.isEmpty, "Nothing is sealed.")

            gateway.refuse = { _ in nil }
            let served = try await gateway.request("Bearer one", prefix: "")
            XCTAssertEqual(served, "first", "A refusal is not kept: the next request asks again.")
        }
    }

    /// A replica that the gateway selected and that failed verification is
    /// the failure of the request, or of the verification, whatever the
    /// gateway answers when it is asked for another.
    func testARefusalDoesNotReplaceAReplicasFailure() async throws {
        let gateway = try SelectingGateway("first")
        gateway.broken = ["first"]
        let refusal = Self.refusal(503, error: .network("refused", status: 503))
        gateway.refuse = { number in number.isMultiple(of: 2) ? refusal : nil }
        let isTheReplicas = { (error: TinfoilError) -> Bool in error == .attestation("first does not verify") }

        await assertError(isTheReplicas) { try await gateway.router.open(self.chat(#"{"model":"m","messages":[]}"#)) }
        XCTAssertEqual(gateway.asked.map(\.exclude), [[], ["first"]], "The gateway refuses the request that leaves the replica out.")

        await assertError(isTheReplicas) { try await gateway.router.ensureVerified(model: Self.model) }
        XCTAssertEqual(gateway.asked.map(\.exclude), [[], ["first"], [], ["first"]])
        XCTAssertTrue(gateway.sent.isEmpty, "Nothing is sealed.")
    }

    /// A verification that no request started has no response that the
    /// gateway's refusal could be: it fails with the error that the refusal
    /// amounts to.
    func testAVerificationFailsWithWhatARefusalAmountsTo() async throws {
        let errors: [(status: Int, error: TinfoilError)] = [
            (404, .configuration(#"model "m" is not served by the gateway"#)),
            (503, .network("refused", status: 503)),
        ]
        for (status, error) in errors {
            let gateway = try SelectingGateway("first")
            let refusal = Self.refusal(status, error: error)
            gateway.refuse = { _ in refusal }
            await assertError({ $0 == error }) { try await gateway.router.ensureVerified(model: Self.model) }
            await assertError({ $0 == error }) { try await gateway.router.reverify(model: Self.model) }
            XCTAssertEqual(gateway.asked.count, 2)
            XCTAssertTrue(gateway.attempts.isEmpty, "Nothing is verified.")
        }
    }

    /// An answer with a client or server error status is the gateway's
    /// refusal, which keeps the answer. For a verification that no request
    /// started it amounts to a configuration error when the gateway does not
    /// serve the model, and to a network error with the status otherwise.
    func testAnErrorAnswerToTheRequestForAReplicaIsARefusal() async throws {
        let nonce = Data(repeating: 1, count: GatewaySelector.nonceBytes)
        let fetcher = DocumentFetcher {
            let configuration = URLSessionConfiguration.ephemeral
            configuration.protocolClasses = [StubURLProtocol.self]
            return configuration
        }
        for status in [400, 401, 404, 429, 500, 503] {
            StubURLProtocol.serve { _ in .headed(status: status, headers: ["Retry-After": "7"], body: Data("refused".utf8)) }
            do {
                _ = try await GatewaySelector.select(
                    at: URL(string: "https://gateway.example")!,
                    for: GatewayCaller(model: "m", authorization: "Bearer key"),
                    prefix: "",
                    nonce: nonce,
                    exclude: [],
                    get: GatewaySelector.get(through: fetcher)
                )
                XCTFail("\(status) should be a refusal")
            } catch let refusal as GatewayRefusal {
                XCTAssertEqual(refusal.response.statusCode, status)
                XCTAssertEqual(refusal.response.value(forHTTPHeaderField: "Retry-After"), "7")
                XCTAssertEqual(refusal.body, Data("refused".utf8))
                if status == 404 {
                    XCTAssertEqual(refusal.error, .configuration(#"model "m" is not served by the gateway"#))
                } else if case .networkError(let failure) = refusal.error {
                    XCTAssertEqual(failure.status, status)
                } else {
                    XCTFail("\(status): \(refusal.error)")
                }
            }
        }
    }

    // MARK: - The request for a replica

    /// A GET that answers with headers and a body, and records what it was
    /// asked.
    final class Endpoint: @unchecked Sendable {
        private let lock = NSLock()
        private var _asked: [(url: URL, headers: [String: String])] = []
        var headers: [String: String] = [GatewayRequest.sealHeader: "0123456789abcdef0123456789abcdef", GatewaySelector.projectHeader: "tinfoil-inference/m"]

        var asked: [(url: URL, headers: [String: String])] { lock.withLock { _asked } }

        var get: GatewaySelector.Get {
            { url, headers in
                self.lock.withLock { self._asked.append((url, headers)) }
                return (Data("document".utf8), HTTPURLResponse(url: url, statusCode: 200, httpVersion: "HTTP/1.1", headerFields: self.headers)!)
            }
        }
    }

    func testTheRequestForAReplicaCarriesWhatTheGatewayRoutesBy() async throws {
        let endpoint = Endpoint()
        let nonce = Data(repeating: 0x6e, count: GatewaySelector.nonceBytes)
        let hex = String(repeating: "6e", count: GatewaySelector.nonceBytes)
        let selection = try await GatewaySelector.select(
            at: URL(string: "https://gateway.example/mount")!,
            for: GatewayCaller(model: "m", authorization: "Bearer key"),
            prefix: "prefix",
            nonce: nonce,
            exclude: ["a", "b.example:8443"],
            get: endpoint.get
        )
        XCTAssertEqual(endpoint.asked.last?.url.absoluteString, "https://gateway.example/mount/replica-attestation?nonce=\(hex)&exclude=a,b.example%3A8443")
        XCTAssertEqual(
            endpoint.asked.last?.headers,
            [GatewayRequest.modelHeader: "m", "Authorization": "Bearer key", GatewayRequest.cachePrefixHeader: "prefix"]
        )
        XCTAssertEqual(selection.label, "0123456789abcdef0123456789abcdef")
        XCTAssertEqual(selection.entry, CatalogEntry(project: "tinfoil-inference/m", hosts: [selection.label]))
        XCTAssertEqual(selection.document, Data("document".utf8))

        for base in ["https://gateway.example", "https://gateway.example/"] {
            _ = try await GatewaySelector.select(at: URL(string: base)!, for: GatewayCaller(model: "m", authorization: ""), prefix: "", nonce: nonce, exclude: [], get: endpoint.get)
            XCTAssertEqual(endpoint.asked.last?.url.absoluteString, "https://gateway.example/replica-attestation?nonce=\(hex)")
            XCTAssertEqual(endpoint.asked.last?.headers, [GatewayRequest.modelHeader: "m"], "No credential or prefix is invented for a caller without one.")
        }
    }

    /// The request for a replica carries the credential, so no redirect of
    /// it is followed, within the gateway's origin or not: the redirect is
    /// a network error, and nothing is sent where it points.
    func testARedirectOfTheRequestForAReplicaIsNotFollowed() async throws {
        let base = URL(string: "https://gateway.example/mount")!
        let nonce = Data(repeating: 0x6e, count: GatewaySelector.nonceBytes)
        let asked = try GatewaySelector.url(base, nonce: nonce, exclude: [])
        let fetcher = DocumentFetcher {
            let configuration = URLSessionConfiguration.ephemeral
            configuration.protocolClasses = [StubURLProtocol.self]
            return configuration
        }
        for location in ["https://elsewhere.example/replica-attestation", "https://gateway.example/moved/replica-attestation"] {
            StubURLProtocol.serve { request in
                request.url == asked
                    ? .redirect(to: URL(string: location)!)
                    : .headed(status: 200, headers: [GatewayRequest.sealHeader: "replica.example"], body: Data("document".utf8))
            }
            await assertError({
                if case .networkError(let failure) = $0 { return failure.message.contains("refusing redirect to \(location)") }
                return false
            }) {
                try await GatewaySelector.select(
                    at: base,
                    for: GatewayCaller(model: "m", authorization: "Bearer key"),
                    prefix: "",
                    nonce: nonce,
                    exclude: [],
                    get: GatewaySelector.get(through: fetcher)
                )
            }
            XCTAssertEqual(StubURLProtocol.requests.map(\.url), [asked], "Nothing is sent to \(location).")
            XCTAssertEqual(StubURLProtocol.requests.first?.value(forHTTPHeaderField: "Authorization"), "Bearer key")
        }
    }

    func testAnAnswerThatNamesNoSingleReplicaIsANetworkError() async {
        let nonce = Data(repeating: 1, count: GatewaySelector.nonceBytes)
        let select = { (endpoint: Endpoint, nonce: Data) in
            try await GatewaySelector.select(at: URL(string: "https://gateway.example")!, for: GatewayCaller(model: "m", authorization: "Bearer key"), prefix: "", nonce: nonce, exclude: [], get: endpoint.get)
        }
        let isNetwork = { (error: TinfoilError) -> Bool in if case .networkError = error { return true }; return false }
        // Foundation folds a repeated header into one value.
        for label in [nil, "", "label, another", "label,another", "a/b", "a b", "user@label", "label?x", "é.example"] {
            let endpoint = Endpoint()
            endpoint.headers[GatewayRequest.sealHeader] = label
            await assertError(isNetwork) { try await select(endpoint, nonce) }
        }
        let short = Endpoint()
        await assertError({ if case .configurationError = $0 { return true }; return false }) { try await select(short, nonce.prefix(8)) }
        XCTAssertTrue(short.asked.isEmpty)

        for label in ["replica.example", "replica.example:8443", "192.0.2.1", "[2001:db8::1]:8443", "REPLICA-1_a"] {
            let endpoint = Endpoint()
            endpoint.headers[GatewayRequest.sealHeader] = label
            do {
                let selection = try await select(endpoint, nonce)
                XCTAssertEqual(selection.label, label)
            } catch {
                XCTFail("\(label): \(error)")
            }
        }
    }
}
