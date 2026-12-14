import XCTest
import Foundation
@testable import Tinfoil

/// The gateway router over stand-in replicas: which replica a request is
/// sealed to, failing over, following the gateway's reroutes, the policy's
/// pins, and closing.
final class GatewayRouterTests: XCTestCase {
    private static let base = URL(string: "https://gw.example/v1/")!
    /// Enough requests for a random choice to reach more than one replica
    private static let floorRequests = 32

    /// A replica that verifies unless told not to and answers each send from
    /// a script, recording what it was sent.
    final class FakeReplica: GatewayReplica, @unchecked Sendable {
        let replica: GatewayRouter.Replica
        private let lock = NSLock()
        private var _sent: [URLRequest] = []
        private var _last: Result<VerificationReport, TinfoilError>?
        /// The verification in use: the last that passed, until an
        /// attestation failure discards it
        private var _current: VerificationReport?
        private var _closed = false
        let fails: Bool
        let respond: @Sendable (URLRequest) -> (Int, [String: String])
        /// Called with the host on each send, so a harness can keep one
        /// chronological log across replicas
        let record: @Sendable (String) -> Void

        init(
            _ replica: GatewayRouter.Replica,
            fails: Bool,
            respond: @escaping @Sendable (URLRequest) -> (Int, [String: String]),
            record: @escaping @Sendable (String) -> Void = { _ in }
        ) {
            self.replica = replica
            self.fails = fails
            self.respond = respond
            self.record = record
        }

        var sent: [URLRequest] { lock.withLock { _sent } }
        var closed: Bool { lock.withLock { _closed } }

        func usableVerification() async throws -> VerificationReport {
            if fails {
                let error = TinfoilError.attestation("\(replica.host) failed verification")
                lock.withLock {
                    _last = .failure(error)
                    _current = nil
                }
                throw error
            }
            let verification = VerificationReport.stub(repo: replica.reference)
            lock.withLock {
                _last = .success(verification)
                _current = verification
            }
            return verification
        }

        func reverify() async throws -> VerificationReport {
            try await usableVerification()
        }

        func verify(document: Data, nonce: Data) async throws -> VerificationReport {
            try await usableVerification()
        }

        var currentVerification: VerificationReport? {
            get async {
                lock.withLock { _current.flatMap { Date() < $0.freshnessExpiresAt ? $0 : nil } }
            }
        }

        func open(_ request: URLRequest) async throws -> RecoverableResponse {
            lock.withLock { _sent.append(request) }
            record(replica.host)
            let (status, headers) = respond(request)
            return RecoverableResponse(
                response: HTTPURLResponse(url: request.url!, statusCode: status, httpVersion: "HTTP/1.1", headerFields: headers)!,
                recoveryToken: nil,
                body: AsyncThrowingStream { $0.yield(Data("from \(self.replica.host)".utf8)); $0.finish() }
            )
        }

        var lastVerificationAttempt: Result<VerificationReport, TinfoilError>? {
            get async { lock.withLock { _last } }
        }

        func close() async {
            lock.withLock { _closed = true }
        }
    }

    /// Builds routers and keeps the replicas they make.
    final class Harness: @unchecked Sendable {
        private let lock = NSLock()
        private var _replicas: [FakeReplica] = []
        private var _catalogReads = 0
        private var _forwarded: [URLRequest] = []
        private var _sealedTo: [String] = []
        private var _attestors: [Attestor] = []
        var failing: Set<String> = []
        var respond: @Sendable (URLRequest) -> (Int, [String: String]) = { _ in (200, [:]) }
        var catalog: Catalog = [
            "m": CatalogEntry(repo: "tinfoilsh/model-repo", hosts: ["a.example", "b.example", "c.example", "d.example"]),
            "other": CatalogEntry(repo: "tinfoilsh/other-repo", hosts: ["o.example"]),
        ]

        var replicas: [FakeReplica] { lock.withLock { _replicas } }
        /// The policy that each replica was made with, in the order of
        /// `replicas`
        var attestors: [Attestor] { lock.withLock { _attestors } }
        var catalogReads: Int { lock.withLock { _catalogReads } }
        /// The requests that were sent to the gateway as they were
        var forwarded: [URLRequest] { lock.withLock { _forwarded } }

        /// Hosts that a request was sealed to, in the order of the sends
        var sealedTo: [String] { lock.withLock { _sealedTo } }

        /// What the stand-in gateway answers a request for the model list
        static let modelList = #"{"object":"list","data":[]}"#

        /// Pins for the two models that the default catalog lists
        static let pins: [String: (reference: String, attestor: Attestor?)] = [
            "m": ("tinfoilsh/model-repo", nil),
            "other": ("tinfoilsh/other-repo", nil),
        ]

        func router(
            pins: [String: (reference: String, attestor: Attestor?)] = Harness.pins,
            attestor: Attestor = Attestor(verifier: FakeVerifier()),
            secret: String = ""
        ) throws -> GatewayRouter {
            try GatewayRouter(
                baseURL: GatewayRouterTests.base,
                policy: GatewayPolicy(pins: pins, attestor: attestor),
                source: .catalog({
                    self.lock.withLock { self._catalogReads += 1 }
                    return self.catalog
                }),
                forward: { request in
                    self.lock.withLock { self._forwarded.append(request) }
                    return RecoverableResponse(
                        response: HTTPURLResponse(url: request.url!, statusCode: 200, httpVersion: "HTTP/1.1", headerFields: nil)!,
                        recoveryToken: nil,
                        body: AsyncThrowingStream { $0.yield(Data(Harness.modelList.utf8)); $0.finish() }
                    )
                },
                secret: secret,
                makeReplica: { replica, attestor in
                    let fake = FakeReplica(replica, fails: self.failing.contains(replica.host), respond: self.respond) { host in
                        self.lock.withLock { self._sealedTo.append(host) }
                    }
                    self.lock.withLock {
                        self._replicas.append(fake)
                        self._attestors.append(attestor)
                    }
                    return fake
                }
            )
        }
    }

    private func chat(_ model: String = "m", prefix: String? = nil) -> URLRequest {
        var request = URLRequest(url: URL(string: "chat/completions", relativeTo: Self.base)!)
        request.httpMethod = "POST"
        request.httpBody = Data(#"{"model":"\#(model)","messages":[]}"#.utf8)
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        if let prefix {
            request.setValue(prefix, forHTTPHeaderField: GatewayRequest.cachePrefixHeader)
        }
        return request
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

    // MARK: - Ranking

    /// The order tinfoil-go ranks the same hosts in, so that every SDK keeps a
    /// conversation on the same replica.
    func testRendezvousRankingMatchesGo() {
        let hosts = ["a.example", "b.example", "c.example", "d.example"]
        XCTAssertEqual(GatewayRouter.rank(hosts, prefix: "prefix-1", first: ""), ["a.example", "b.example", "d.example", "c.example"])
        XCTAssertEqual(GatewayRouter.rank(hosts, prefix: "m", first: ""), ["d.example", "b.example", "c.example", "a.example"])
        XCTAssertEqual(GatewayRouter.rank(hosts, prefix: "m", first: "c.example"), ["c.example", "d.example", "b.example", "a.example"])
        XCTAssertEqual(GatewayRouter.rank(hosts, prefix: "m", first: "elsewhere.example"), ["d.example", "b.example", "c.example", "a.example"])
        XCTAssertEqual(Set(GatewayRouter.rank(hosts, prefix: "", first: "")), Set(hosts))
    }

    // MARK: - Routing

    func testARequestIsSealedToAVerifiedReplicaOfItsModel() async throws {
        let harness = Harness()
        let router = try harness.router()
        let response = try await router.open(chat(prefix: "m"))

        XCTAssertEqual(response.response.statusCode, 200)
        let replica = try XCTUnwrap(harness.replicas.first)
        XCTAssertEqual(replica.replica, GatewayRouter.Replica(host: "d.example", reference: "tinfoilsh/model-repo", pinnedModel: "m"))
        let sent = try XCTUnwrap(replica.sent.first)
        XCTAssertEqual(sent.value(forHTTPHeaderField: GatewayRequest.sealHeader), "d.example")
        XCTAssertEqual(sent.value(forHTTPHeaderField: GatewayRequest.modelHeader), "m")
        XCTAssertEqual(sent.url?.absoluteString, "https://gw.example/v1/chat/completions")

        let current = await router.replicaVerifications
        XCTAssertEqual(current.map(\.host), ["d.example"])
        XCTAssertEqual(current.first?.models, ["m"])
        XCTAssertEqual(current.first?.reference, "tinfoilsh/model-repo")
    }

    func testAReplicaThatFailsVerificationIsSkipped() async throws {
        let harness = Harness()
        harness.failing = ["d.example", "b.example"]
        let router = try harness.router()
        _ = try await router.open(chat(prefix: "m"))
        XCTAssertEqual(harness.sealedTo, ["c.example"], "Nothing is sealed to a replica that failed verification.")

        // Each replica tried keeps its own last attempt, failed ones included.
        let attempts = await router.replicaVerifications
        XCTAssertEqual(attempts.map(\.host), ["b.example", "c.example", "d.example"])
        for entry in attempts {
            if entry.host == "c.example" {
                XCTAssertNotNil(entry.lastAttempt.report, "c.example verified.")
            } else {
                XCTAssertEqual(entry.lastAttempt.error?.message, "\(entry.host) failed verification")
            }
        }
    }

    func testWhenNoReplicaVerifiesTheLastFailureIsThrown() async throws {
        let harness = Harness()
        harness.failing = ["a.example", "b.example", "c.example", "d.example"]
        let router = try harness.router()
        await assertError({ $0.message == "a.example failed verification" }) { try await router.open(self.chat(prefix: "m")) }
        XCTAssertTrue(harness.sealedTo.isEmpty)
    }

    func testTheGatewaysRerouteIsFollowedAndRemembered() async throws {
        let harness = Harness()
        harness.respond = { request in
            request.value(forHTTPHeaderField: GatewayRequest.sealHeader) == "d.example"
                ? (412, [GatewayRequest.sealHeader: "a.example"])
                : (200, [:])
        }
        let router = try harness.router()
        let response = try await router.open(chat(prefix: "m"))
        XCTAssertEqual(response.response.statusCode, 200)
        XCTAssertEqual(harness.sealedTo, ["d.example", "a.example"], "The request is sealed again to the replica the gateway chose.")

        _ = try await router.open(chat(prefix: "m"))
        XCTAssertEqual(harness.sealedTo.last, "a.example", "The reroute is remembered for the prefix.")
        XCTAssertEqual(harness.sealedTo.filter { $0 == "d.example" }.count, 1)
    }

    func testAReplicaTheGatewayReroutesToIsVerifiedFirst() async throws {
        let harness = Harness()
        harness.failing = ["a.example"]
        harness.respond = { _ in (412, [GatewayRequest.sealHeader: "a.example"]) }
        let router = try harness.router()
        await assertError({ $0.message == "following gateway route to enclave a.example: a.example failed verification" }) {
            try await router.open(self.chat(prefix: "m"))
        }
        XCTAssertEqual(harness.sealedTo, ["d.example"])
    }

    /// A reroute names a replica by a label, as the gateway's answer to a
    /// request for a replica does: a value that is not one, such as the two
    /// values of a repeated header, is followed nowhere.
    func testARerouteToAnInvalidLabelIsNotFollowed() async throws {
        for label in ["a.example, b.example", "a.example/x", "a b", "user@a.example"] {
            let harness = Harness()
            harness.respond = { _ in (412, [GatewayRequest.sealHeader: label]) }
            let router = try harness.router()
            await assertError({
                if case .configurationError = $0 {
                    return $0.message == "following gateway route to enclave \(label): the gateway named the replica by an invalid label"
                }
                return false
            }) { try await router.open(self.chat(prefix: "m")) }
            XCTAssertEqual(harness.replicas.map(\.replica.host), ["d.example"], "No replica is made for \(label).")
            XCTAssertEqual(harness.sealedTo, ["d.example"])
        }
    }

    func testReroutesAreBounded() async throws {
        let harness = Harness()
        let hosts = ["a.example", "b.example", "c.example", "d.example", "e.example"]
        harness.respond = { request in
            let sealed = request.value(forHTTPHeaderField: GatewayRequest.sealHeader) ?? ""
            let next = hosts[((hosts.firstIndex(of: sealed) ?? 0) + 1) % hosts.count]
            return (412, [GatewayRequest.sealHeader: next])
        }
        let router = try harness.router()
        await assertError({
            if case .networkError = $0 { return $0.message.hasPrefix("gateway kept routing away") }
            return false
        }) { try await router.open(self.chat(prefix: "m")) }
        XCTAssertEqual(harness.sealedTo.count, 1 + GatewayRouter.maximumSealRedirects)
    }

    /// A caller that cancels while its request is out isn't sent again when
    /// the gateway reroutes it.
    func testACancelledRequestIsNotResentAfterAReroute() async throws {
        let harness = Harness()
        harness.respond = { _ in
            withUnsafeCurrentTask { $0?.cancel() }
            return (412, [GatewayRequest.sealHeader: "a.example"])
        }
        let router = try harness.router()
        do {
            _ = try await router.open(chat(prefix: "m"))
            XCTFail("expected the cancellation")
        } catch is CancellationError {
        }
        XCTAssertEqual(harness.sealedTo, ["d.example"])
    }

    func testA412WithoutAnotherReplicaIsReturned() async throws {
        let harness = Harness()
        harness.respond = { request in (412, [GatewayRequest.sealHeader: request.value(forHTTPHeaderField: GatewayRequest.sealHeader)!]) }
        let response = try await harness.router().open(chat(prefix: "m"))
        XCTAssertEqual(response.response.statusCode, 412)
        XCTAssertEqual(harness.sealedTo.count, 1)
    }

    /// A prompt under the prefix floor goes to any replica, as a request
    /// without a prefix does; a prompt at the floor goes to its prefix's
    /// replica.
    func testPromptsUnderTheFloorAreNotKeptOnOneReplica() async throws {
        let hosts = ["a.example", "b.example", "c.example", "d.example"]
        // The replica that a new client seals a chat request with prompt to,
        // and the request's cache prefix.
        func sealedTo(_ prompt: String) async throws -> (host: String, prefix: String) {
            let harness = Harness()
            var request = chat()
            request.httpBody = Data(#"{"model":"m","messages":[{"role":"user","content":"\#(prompt)"}]}"#.utf8)
            _ = try await harness.router(secret: "test-secret").open(request)
            let sent = try XCTUnwrap(harness.replicas.first { !$0.sent.isEmpty }?.sent.first)
            return (try XCTUnwrap(harness.sealedTo.first), sent.value(forHTTPHeaderField: GatewayRequest.cachePrefixHeader) ?? "")
        }

        var picked: Set<String> = []
        for _ in 0..<Self.floorRequests {
            let (host, prefix) = try await sealedTo("hello")
            XCTAssertEqual(prefix, "")
            picked.insert(host)
        }
        XCTAssertGreaterThan(picked.count, 1, "A short prompt is sent to more than one replica.")

        for _ in 0..<Self.floorRequests {
            let (host, prefix) = try await sealedTo(String(repeating: "x", count: GatewayCachePrefix.minimumPromptBytes))
            XCTAssertFalse(prefix.isEmpty)
            XCTAssertEqual(host, GatewayRouter.rank(hosts, prefix: prefix, first: "").first, "A long prompt is sent to its prefix's replica.")
        }
    }

    func testAnUpgradeIsRefusedBeforeTheCatalogIsRead() async throws {
        let harness = Harness()
        var request = chat()
        request.setValue("websocket", forHTTPHeaderField: "Upgrade")
        let router = try harness.router()
        await assertError({ if case .configurationError = $0 { return true }; return false }) { try await router.open(request) }
        XCTAssertEqual(harness.catalogReads, 0)
    }

    func testEnsureVerifiedTriesReplicasInTheModelsOrder() async throws {
        let harness = Harness()
        harness.failing = ["d.example"]
        let router = try harness.router()
        let verification = try await router.ensureVerified(model: "m")
        XCTAssertEqual(verification.verifiedFacts?.configRepo, "tinfoilsh/model-repo")
        XCTAssertEqual(harness.replicas.map(\.replica.host), ["d.example", "b.example"])
        XCTAssertTrue(harness.sealedTo.isEmpty, "Verifying sends nothing.")
    }

    // MARK: - Model list

    private func modelList(_ path: String = "models", method: String = "GET") -> URLRequest {
        var request = URLRequest(url: URL(string: path, relativeTo: Self.base)!)
        request.httpMethod = method
        request.setValue("Bearer one", forHTTPHeaderField: "Authorization")
        return request
    }

    /// A request for the model list names no model and has nothing to seal:
    /// it goes to the gateway as it is, and no replica is selected for it.
    func testARequestForTheModelListGoesToTheGatewayAsItIs() async throws {
        let harness = Harness()
        let router = try harness.router(secret: "test-secret")
        for path in ["models", "/mount/openai/v1/models?limit=2"] {
            let response = try await router.open(modelList(path))
            var body = Data()
            for try await chunk in response.body {
                body.append(chunk)
            }
            XCTAssertEqual(String(decoding: body, as: UTF8.self), Harness.modelList, "The gateway's answer is returned unchanged.")
            XCTAssertNil(response.recoveryToken)
        }
        XCTAssertEqual(harness.forwarded.map(\.url?.absoluteString), ["https://gw.example/v1/models", "https://gw.example/mount/openai/v1/models?limit=2"])
        for sent in harness.forwarded {
            XCTAssertEqual(sent.allHTTPHeaderFields, ["Authorization": "Bearer one"], "Nothing is added: no model, prefix or seal header.")
        }
        XCTAssertEqual(harness.catalogReads, 0)
        XCTAssertTrue(harness.replicas.isEmpty, "No replica is selected or verified.")
    }

    func testOnlyAGetOfTheModelListIsNotSealed() async throws {
        let harness = Harness()
        let router = try harness.router()
        var others = [modelList("models/some-model"), modelList("modelsets"), modelList("models/"), modelList(method: "POST")]
        for index in others.indices {
            others[index].setValue("m", forHTTPHeaderField: GatewayRequest.modelHeader)
            _ = try await router.open(others[index])
        }
        XCTAssertTrue(harness.forwarded.isEmpty, "Any other request goes to a replica.")
        XCTAssertEqual(harness.sealedTo.count, others.count)
    }

    /// A GET to the model list's path that carries a body is not a request
    /// for the model list. It is handled as any other request, sealed to a
    /// replica of the model that it names, so a body is never sent unsealed.
    func testAModelListRequestWithABodyIsSealed() async throws {
        let harness = Harness()
        let router = try harness.router()
        let isRefused = { (error: TinfoilError) -> Bool in if case .configurationError = error { return true }; return false }
        var request = modelList()
        request.httpBody = Data(#"{"prompt":"private"}"#.utf8)
        await assertError(isRefused) { try await router.open(request) }

        request.setValue("m", forHTTPHeaderField: GatewayRequest.modelHeader)
        _ = try await router.open(request)
        let sent = try XCTUnwrap(harness.replicas.first { !$0.sent.isEmpty }?.sent.first)
        XCTAssertEqual(sent.httpBody, request.httpBody, "The body goes to the replica that it is sealed to.")
        XCTAssertEqual(sent.value(forHTTPHeaderField: GatewayRequest.sealHeader), harness.sealedTo.first)

        var streamed = modelList()
        streamed.httpBodyStream = InputStream(data: Data("private".utf8))
        await assertError(isRefused) { try await router.open(streamed) }
        XCTAssertTrue(harness.forwarded.isEmpty, "No body is sent to the gateway unsealed.")
        XCTAssertEqual(harness.sealedTo.count, 1)
    }

    func testAModelListRequestForAnotherOriginIsRefused() async throws {
        let harness = Harness()
        let router = try harness.router()
        for url in ["https://elsewhere.example/v1/models", "http://gw.example/v1/models", "https://user:secret@gw.example/v1/models"] {
            var request = modelList()
            request.url = URL(string: url)
            await assertError({ if case .configurationError = $0 { return true }; return false }) { try await router.open(request) }
        }
        XCTAssertTrue(harness.forwarded.isEmpty, "Nothing leaves for another origin.")
    }

    // MARK: - Policy

    func testThePolicyServesOnlyUsableEntries() throws {
        var catalog = Harness().catalog
        catalog["tagged"] = CatalogEntry(repo: "tinfoilsh/x@v1", hosts: ["t.example"])
        catalog["foreign"] = CatalogEntry(repo: "someone/x", hosts: ["f.example"])
        catalog["empty"] = CatalogEntry(repo: "tinfoilsh/x", hosts: [])
        catalog["malformed"] = CatalogEntry(repo: "tinfoilsh/", hosts: ["x.example"])
        catalog["project"] = CatalogEntry(project: "tinfoil-inference/x", hosts: ["p.example"])
        catalog["revision"] = CatalogEntry(project: "tinfoil-inference/x@v1", hosts: ["r.example"])
        // The catalog's models that a policy with pins resolves
        func served(_ pins: [String: (reference: String, attestor: Attestor?)]) throws -> [String] {
            let policy = try GatewayPolicy(pins: pins, attestor: Attestor(verifier: FakeVerifier()))
            return catalog.keys.filter { (try? policy.resolve($0, in: catalog)) != nil }.sorted()
        }
        XCTAssertEqual(try served(Harness.pins), ["m", "other", "project"], "Only usable entries that have pins or a project are served.")
        XCTAssertEqual(try served(["m": ("tinfoilsh/model-repo@v1", nil)]), ["m", "project"])
        XCTAssertEqual(try served([:]), ["project"])
    }

    func testAPinnedModelIsVerifiedAgainstItsPin() async throws {
        let harness = Harness()
        let router = try harness.router(pins: ["m": ("tinfoilsh/model-repo@v2", nil)])
        _ = try await router.open(chat(prefix: "m"))
        XCTAssertEqual(harness.replicas.first?.replica, GatewayRouter.Replica(host: "d.example", reference: "tinfoilsh/model-repo@v2", pinnedModel: "m"))
        let current = await router.replicaVerifications
        XCTAssertEqual(current.first?.pinnedModel, "m")
    }

    /// A model without a pin is served only from a project of the trusted
    /// namespace that the catalog names, and its replicas are verified
    /// against that project alone.
    func testAnUnpinnedModelIsVerifiedAgainstItsCatalogProject() throws {
        let refused = "tinfoilsh/refused"
        let policy = try GatewayPolicy(
            pins: ["pinned": ("tinfoilsh/pinned", Attestor(verifier: FakeVerifier()))],
            attestor: Attestor(verifier: FakeVerifier(refusedRepo: refused))
        )
        let hosts = ["a.example"]
        let catalog: Catalog = [
            "project": CatalogEntry(repo: "tinfoilsh/project", project: "tinfoil-inference/project", hosts: hosts),
            "pinned": CatalogEntry(repo: "tinfoilsh/pinned", project: "tinfoil-inference/pinned", hosts: hosts),
            "repository": CatalogEntry(repo: "tinfoilsh/repository", hosts: hosts),
            "elsewhere": CatalogEntry(project: "tinfoilsh/elsewhere", hosts: hosts),
            "revision": CatalogEntry(project: "tinfoil-inference/revision@v1", hosts: hosts),
        ]
        let project = try policy.resolve("project", in: catalog)
        XCTAssertEqual(project.hosts, hosts)
        XCTAssertEqual(project.replica, GatewayRouter.Replica(host: "", reference: "tinfoil-inference/project", pinnedModel: "project"))
        XCTAssertEqual(GatewayCatalog.pin(project.replica.reference), Pin(project: "tinfoil-inference/project"))
        XCTAssertThrowsError(
            try policy.attestor(for: project.replica).checkPinVerifiability(Pin(repo: refused)),
            "A model without a pin is verified under the gateway's policy."
        )

        let pinned = try policy.resolve("pinned", in: catalog)
        XCTAssertEqual(
            GatewayCatalog.pin(pinned.replica.reference),
            Pin(repo: "tinfoilsh/pinned"),
            "A pin takes precedence over the catalog's project, and names the repository alone."
        )
        XCTAssertNoThrow(try policy.attestor(for: pinned.replica).checkPinVerifiability(Pin(repo: refused)))

        for model in ["repository", "elsewhere", "revision", "missing"] {
            XCTAssertThrowsError(try policy.resolve(model, in: catalog), model) { error in
                guard case TinfoilError.configurationError = error else {
                    return XCTFail("\(model): \(error)")
                }
            }
        }
    }

    func testAGatewayOfferingAnotherRepositoryForAPinIsRefused() async throws {
        let harness = Harness()
        let router = try harness.router(pins: ["m": ("tinfoilsh/expected", nil)])
        await assertError({
            if case .attestationError = $0 {
                return $0.message == #"model "m": expected repository "tinfoilsh/expected", gateway offered "tinfoilsh/model-repo""#
            }
            return false
        }) { try await router.open(self.chat(prefix: "m")) }
        XCTAssertTrue(harness.replicas.isEmpty)
    }

    func testAProjectPinIsServedFromItsCatalogProject() async throws {
        let harness = Harness()
        harness.catalog["p"] = CatalogEntry(repo: "tinfoilsh/p", project: "tinfoil-inference/p", hosts: ["p.example"])
        harness.catalog["r"] = CatalogEntry(repo: "tinfoilsh/r", hosts: ["r.example"])
        let router = try harness.router(pins: ["p": ("tinfoil-inference/p@v3", nil), "r": ("tinfoil-inference/r", nil)])
        _ = try await router.open(chat("p"))
        XCTAssertEqual(harness.replicas.map(\.replica), [GatewayRouter.Replica(host: "p.example", reference: "tinfoil-inference/p@v3", pinnedModel: "p")])
        await assertError({
            if case .configurationError = $0 {
                return $0.message == #"model "r" has no valid bare tinfoil-inference/ project with replicas in the gateway catalog"#
            }
            return false
        }) { try await router.open(self.chat("r")) }
        XCTAssertEqual(harness.replicas.count, 1, "No replica is contacted for r.")
    }

    /// A catalog project other than the pinned one is refused before any
    /// replica is used, even one that is already verified.
    func testAGatewayOfferingAnotherProjectForAPinIsRefusedEvenWithACachedReplica() async throws {
        let harness = Harness()
        harness.catalog["p"] = CatalogEntry(project: "tinfoil-inference/expected", hosts: ["p.example"])
        let router = try harness.router(pins: ["p": ("tinfoil-inference/expected@v1", nil)])
        _ = try await router.open(chat("p"))
        XCTAssertEqual(harness.replicas.count, 1)
        XCTAssertEqual(harness.sealedTo, ["p.example"])

        harness.catalog["p"] = CatalogEntry(project: "tinfoil-inference/other", hosts: ["p.example"])
        let offeredAnother = { (error: TinfoilError) -> Bool in
            if case .attestationError = error {
                return error.message == #"model "p": expected project "tinfoil-inference/expected", gateway offered "tinfoil-inference/other""#
            }
            return false
        }
        await assertError(offeredAnother) { try await router.open(self.chat("p")) }
        await assertError(offeredAnother) { try await router.ensureVerified(model: "p") }
        XCTAssertEqual(harness.replicas.count, 1, "No replica is made.")
        XCTAssertEqual(harness.sealedTo, ["p.example"], "Nothing more is sent, not even to the cached replica.")
    }

    /// A project pin and a model served without a pin from the same project
    /// on the same host are verified independently, each under its own
    /// policy.
    func testAProjectPinAndTheUnpinnedPathAreVerifiedIndependently() async throws {
        let harness = Harness()
        harness.catalog = [
            "pinned": CatalogEntry(project: "tinfoil-inference/x", hosts: ["x.example"]),
            "unpinned": CatalogEntry(project: "tinfoil-inference/x", hosts: ["x.example"]),
        ]
        // Each policy refuses a different repository, which tells them apart.
        let pinAttestor = Attestor(verifier: FakeVerifier(refusedRepo: "tinfoilsh/pin-policy"))
        let gatewayAttestor = Attestor(verifier: FakeVerifier(refusedRepo: "tinfoilsh/gateway-policy"))
        let router = try harness.router(pins: ["pinned": ("tinfoil-inference/x", pinAttestor)], attestor: gatewayAttestor)
        _ = try await router.open(chat("pinned"))
        _ = try await router.open(chat("unpinned"))
        let replicas = harness.replicas.map(\.replica)
        XCTAssertEqual(replicas, [
            GatewayRouter.Replica(host: "x.example", reference: "tinfoil-inference/x", pinnedModel: "pinned"),
            GatewayRouter.Replica(host: "x.example", reference: "tinfoil-inference/x", pinnedModel: "unpinned"),
        ])
        let attestors = harness.attestors
        XCTAssertEqual(attestors.count, 2)
        XCTAssertThrowsError(try attestors[0].checkPinVerifiability(Pin(repo: "tinfoilsh/pin-policy")), "The pin's replica has the pin's policy.")
        XCTAssertNoThrow(try attestors[0].checkPinVerifiability(Pin(repo: "tinfoilsh/gateway-policy")))
        XCTAssertThrowsError(try attestors[1].checkPinVerifiability(Pin(repo: "tinfoilsh/gateway-policy")), "The unpinned replica has the gateway's policy.")
        XCTAssertNoThrow(try attestors[1].checkPinVerifiability(Pin(repo: "tinfoilsh/pin-policy")))
    }

    func testRequestsForUnservedModelsAreRefused() async throws {
        let harness = Harness()
        let router = try harness.router(pins: ["other": ("tinfoilsh/other-repo", nil), "missing": ("tinfoilsh/missing", nil)])
        let unpinned = { (error: TinfoilError) -> Bool in
            if case .configurationError = error {
                return error.message == #"model "m" is not pinned and has no valid bare tinfoil-inference/ project with replicas in the gateway catalog"#
            }
            return false
        }
        await assertError(unpinned) { try await router.open(self.chat()) }
        await assertError(unpinned) { try await router.ensureVerified(model: "m") }
        await assertError({
            $0.message == #"model "missing" has no valid bare tinfoilsh/ repository with replicas in the gateway catalog"#
        }) { try await router.open(self.chat("missing")) }
        XCTAssertTrue(harness.replicas.isEmpty, "No replica is contacted for a model that is not served.")
    }

    func testAModelThatTheCatalogAddsLaterIsNotServed() async throws {
        let harness = Harness()
        let router = try harness.router()
        harness.catalog["added"] = CatalogEntry(repo: "tinfoilsh/added", hosts: ["n.example"])
        let unpinned = { (error: TinfoilError) -> Bool in
            if case .configurationError = error {
                return error.message == #"model "added" is not pinned and has no valid bare tinfoil-inference/ project with replicas in the gateway catalog"#
            }
            return false
        }
        await assertError(unpinned) { try await router.open(self.chat("added")) }
        await assertError(unpinned) { try await router.ensureVerified(model: "added") }
        XCTAssertTrue(harness.replicas.isEmpty)
    }

    func testThePolicyIsCheckedUpFront() {
        let message = { (body: () throws -> Any) -> String? in
            do {
                _ = try body()
                return nil
            } catch let error as TinfoilError {
                return error.message
            } catch {
                return "\(error)"
            }
        }
        let refusing = Attestor(verifier: FakeVerifier(refusedRepo: "tinfoilsh/bad"))
        XCTAssertEqual(message { try GatewayPolicy(pins: ["m": ("someone/x", nil)], attestor: refusing) },
                       #"model pin "m" reference "someone/x" must belong to tinfoil-inference/ or tinfoilsh/"#)
        XCTAssertEqual(message { try GatewayPolicy(pins: [" ": ("tinfoilsh/x", nil)], attestor: refusing) },
                       #"model pin " " must name a model"#)
        XCTAssertEqual(message { try GatewayPolicy(pins: [" ": ("tinfoil-inference/x", nil)], attestor: refusing) },
                       #"model pin " " must name a model"#)
        XCTAssertEqual(message { try GatewayPolicy(pins: ["m": ("tinfoilsh/bad", nil)], attestor: refusing) },
                       #"model "m": repo tinfoilsh/bad cannot be verified"#)
    }

    // MARK: - Closing

    func testAClosedRouterRefusesAndClosesItsReplicas() async throws {
        let harness = Harness()
        let router = try harness.router()
        _ = try await router.open(chat(prefix: "m"))
        let reads = harness.catalogReads

        await router.close()

        XCTAssertTrue(harness.replicas.allSatisfy(\.closed))
        let closed = { (error: TinfoilError) in error.message == "the client is closed" }
        await assertError(closed) { try await router.open(self.chat(prefix: "m")) }
        await assertError(closed) { try await router.open(self.modelList()) }
        await assertError(closed) { try await router.ensureVerified(model: "m") }
        await assertError(closed) { try await router.reverify(model: "m") }
        XCTAssertEqual(harness.catalogReads, reads)
        XCTAssertEqual(harness.sealedTo.count, 1)
        XCTAssertTrue(harness.forwarded.isEmpty)
    }
}

/// The catalog fetch.
final class GatewayCatalogTests: XCTestCase {
    func testFetchRefusesAHostThatIsNotAnAuthority() async {
        for host in ["", "gw.example/x", "user@gw.example", "gw.example?q", "gw.example#f", "https://gw.example"] {
            do {
                _ = try await GatewayCatalog.fetch(host: host) { url in
                    XCTFail("fetched \(url) for the host \(host)")
                    return Data()
                }
                XCTFail("\(host) must be refused")
            } catch TinfoilError.configurationError {
            } catch {
                XCTFail("unexpected \(error)")
            }
        }
    }

    func testFetchKeepsOnlyRoutableEntries() async throws {
        let body = #"""
        {
          "good": {"repo": "tinfoilsh/good", "hosts": ["g.example"]},
          "tagged": {"repo": "tinfoilsh/good@v1", "hosts": ["g.example"]},
          "foreign": {"repo": "someone/x", "hosts": ["f.example"]},
          "empty": {"repo": "tinfoilsh/x", "hosts": []},
          "project": {"project": "tinfoil-inference/good", "hosts": ["g.example"]},
          "revision": {"project": "tinfoil-inference/good@v1", "hosts": ["g.example"]},
          "other project": {"project": "someone/x", "hosts": ["f.example"]},
          "empty project": {"project": "tinfoil-inference/x", "hosts": []}
        }
        """#
        let requested = Box<URL?>(value: nil)
        let catalog = try await GatewayCatalog.fetch(host: "gw.example:8443") { url in
            requested.value = url
            return Data(body.utf8)
        }
        XCTAssertEqual(catalog, [
            "good": CatalogEntry(repo: "tinfoilsh/good", hosts: ["g.example"]),
            "project": CatalogEntry(project: "tinfoil-inference/good", hosts: ["g.example"]),
        ])
        XCTAssertEqual(requested.value?.absoluteString, "https://gw.example:8443/catalog")

        do {
            _ = try await GatewayCatalog.fetch(host: "gw.example") { _ in Data("not json".utf8) }
            XCTFail("expected a decoding failure")
        } catch TinfoilError.networkError(let failure) {
            XCTAssertTrue(failure.message.hasPrefix("decoding gateway catalog"), failure.message)
        }
    }
}
