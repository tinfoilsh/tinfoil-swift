import XCTest
import Foundation
import OpenAI
@testable import Tinfoil

/// The public gateway clients: the configuration checks, which need no
/// network I/O, a stand-in gateway that selects replicas, and live runs
/// against Tinfoil's gateway.
final class GatewayClientTests: XCTestCase {
    /// A valid pin set for tests in which the pinned model is never requested
    private static let pins = ["pinned": ModelPin(project: "tinfoil-inference/pinned")]

    /// A repository pin, without the deprecation warning of
    /// `ModelPin(repo:policy:)`
    private static func repoPin(_ repo: String, policy: Policy? = nil) -> ModelPin {
        ModelPin(project: "", repository: repo, policy: policy)
    }

    private func assertRefusedBeforeIO(
        _ expected: String,
        modelPins: [String: ModelPin] = GatewayClientTests.pins,
        policy: Policy = Policy(),
        url: URL? = nil,
        file: StaticString = #filePath,
        line: UInt = #line
    ) async {
        do {
            _ = try GatewayHTTPClient(
                options: .init(modelPins: modelPins, url: url, policy: policy, userCacheSecret: "test-secret", catalog: {
                    XCTFail("the catalog was read despite a refused configuration", file: file, line: line)
                    return [:]
                })
            )
            XCTFail("expected \(expected)", file: file, line: line)
        } catch TinfoilError.configurationError(let failure) {
            XCTAssertTrue(failure.message.contains(expected), "\(failure.message) should mention \(expected)", file: file, line: line)
        } catch {
            XCTFail("unexpected \(error)", file: file, line: line)
        }
    }

    func testTheConfigurationIsCheckedBeforeAnyNetworkIO() async {
        await assertRefusedBeforeIO("the gateway URL must use HTTPS", url: URL(string: "http://localhost/v1/")!)
        await assertRefusedBeforeIO("must not carry a query or a fragment", url: URL(string: "https://gw.example/v1/?")!)
        await assertRefusedBeforeIO("must not carry a query or a fragment", url: URL(string: "https://gw.example/v1/#x")!)
        await assertRefusedBeforeIO("carry no credentials", url: URL(string: "https://user:pass@gw.example/v1/")!)
        await assertRefusedBeforeIO("must belong to tinfoilsh/", modelPins: ["m": Self.repoPin("someone/model")])
        await assertRefusedBeforeIO(#"model "m""#, modelPins: ["m": Self.repoPin("tinfoilsh/")])
        await assertRefusedBeforeIO(
            #"model pin "m" project "tinfoilsh/model" must belong to tinfoil-inference/"#,
            modelPins: ["m": ModelPin(project: "tinfoilsh/model")]
        )
        await assertRefusedBeforeIO(
            #"model pin "m" project "someone/model" must belong to tinfoil-inference/"#,
            modelPins: ["m": ModelPin(project: "someone/model")]
        )
        for malformed in ["tinfoil-inference/", "tinfoil-inference/model@", "tinfoil-inference/model@sha256:00"] {
            await assertRefusedBeforeIO(#"model "m""#, modelPins: ["m": ModelPin(project: malformed)])
        }
        await assertRefusedBeforeIO(
            #"model pin "m" names both a project and a repository; name one"#,
            modelPins: ["m": ModelPin(project: "tinfoil-inference/model", repository: "tinfoilsh/model", policy: nil)]
        )
        await assertRefusedBeforeIO(#"model pin "m" names neither a project nor a repository"#, modelPins: ["m": ModelPin(project: "")])
        await assertRefusedBeforeIO(#"model pin "m" names neither a project nor a repository"#, modelPins: ["m": Self.repoPin("")])
        await assertRefusedBeforeIO(
            "freshness maximum age",
            modelPins: ["m": ModelPin(project: "tinfoil-inference/model", policy: Policy(freshnessMaxAge: -1))]
        )
        await assertRefusedBeforeIO("freshness maximum age", modelPins: ["m": Self.repoPin("tinfoilsh/model", policy: Policy(freshnessMaxAge: -1))])
        // The gateway's policy is checked even when every pin sets its own.
        await assertRefusedBeforeIO(
            "freshness maximum age",
            modelPins: ["m": ModelPin(project: "tinfoil-inference/model", policy: Policy())],
            policy: Policy(freshnessMaxAge: -1)
        )
    }

    /// The framework's reference parser accepts a project pin with a
    /// revision and a digest.
    func testAProjectPinWithARevisionAndADigestIsAccepted() async throws {
        for reference in ["tinfoil-inference/model", "tinfoil-inference/model@v2", "tinfoil-inference/model@v2@sha256:" + String(repeating: "ab", count: 32)] {
            let client = try GatewayHTTPClient(options: .init(
                modelPins: ["m": ModelPin(project: reference)],
                url: URL(string: "https://gw.example/")!,
                userCacheSecret: "test-secret",
                catalog: { [:] }
            ))
            await client.close()
        }
    }

    func testAnUnpinnedModelIsRefusedWithoutContactingAReplica() async throws {
        let client = try GatewayHTTPClient(options: .init(
            modelPins: Self.pins,
            url: URL(string: "https://gw.example/v1/")!,
            userCacheSecret: "test-secret",
            catalog: {
                [
                    "pinned": CatalogEntry(project: "tinfoil-inference/pinned", hosts: ["p.example"]),
                    "unpinned": CatalogEntry(repo: "tinfoilsh/unpinned", hosts: ["u.example"]),
                    "project": CatalogEntry(project: "tinfoil-inference/project", hosts: ["c.example"]),
                ]
            }
        ))
        let isUnpinned = { (error: Error) -> Bool in
            if case TinfoilError.configurationError(let failure) = error {
                return failure.message == #"model "unpinned" is not pinned and has no valid bare tinfoil-inference/ project with replicas in the gateway catalog"#
            }
            return false
        }
        do {
            _ = try await client.ensureVerified(model: "unpinned")
            XCTFail("a model that the catalog lists with a repository alone and that has no pin should be refused")
        } catch {
            XCTAssertTrue(isUnpinned(error), "\(error)")
        }
        var request = URLRequest(url: URL(string: "chat/completions", relativeTo: client.baseURL)!)
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.httpBody = Data(#"{"model":"unpinned","messages":[]}"#.utf8)
        do {
            _ = try await client.data(for: request)
            XCTFail("a request for an unpinned model should be refused")
        } catch {
            XCTAssertTrue(isUnpinned(error), "\(error)")
        }
        let attempts = await client.replicas
        XCTAssertTrue(attempts.isEmpty, "No replica is contacted for an unpinned model.")
        await client.close()
    }

    /// Stands in for a gateway that selects replicas. It answers a request
    /// for a replica with the first of its labels that the request doesn't
    /// exclude, or with the last, in `X-Tinfoil-Seal`, with its repository
    /// and project in `X-Tinfoil-Repo` and `X-Tinfoil-Project`, and with the
    /// replica's document for the request's nonce. It relays the document of
    /// the replica that a relayed fetch names. Each document carries
    /// `verdict`. It records every request.
    final class FakeGateway: @unchecked Sendable {
        private let lock = NSLock()
        private var _asked: [(url: URL, headers: [String: String])] = []
        let labels: [String]
        let repo: String?
        let project: String?
        let verdict: String

        init(labels: [String] = ["replica.example"], repo: String? = nil, project: String? = nil, serving verdict: String = "ok") {
            self.labels = labels
            self.repo = repo
            self.project = project
            self.verdict = verdict
        }

        var asked: [(url: URL, headers: [String: String])] { lock.withLock { _asked } }
        var urls: [String] { asked.map(\.url.absoluteString) }
        /// The requests for a replica
        var selections: [(url: URL, headers: [String: String])] { asked.filter { $0.url.path.hasSuffix("/replica-attestation") } }

        /// The `exclude` parameter of each request for a replica
        var exclusions: [String?] { selections.map { FakeNetwork.query($0.url, "exclude") } }

        private static func excluded(_ url: URL) -> [String] {
            FakeNetwork.query(url, "exclude").map { $0.split(separator: ",").map(String.init) } ?? []
        }

        func get(_ url: URL, _ headers: [String: String]) async throws -> (body: Data, response: HTTPURLResponse) {
            lock.withLock { _asked.append((url, headers)) }
            var answer: [String: String] = [:]
            if url.path.hasSuffix("/replica-attestation") {
                let excluded = Self.excluded(url)
                answer[GatewayRequest.sealHeader] = labels.first { !excluded.contains($0) } ?? labels.last
                answer[GatewaySelector.repoHeader] = repo
                answer[GatewaySelector.projectHeader] = project
            }
            return (
                Data(FakeNetwork.document(verdict, for: url).utf8),
                HTTPURLResponse(url: url, statusCode: 200, httpVersion: "HTTP/1.1", headerFields: answer)!
            )
        }
    }

    /// A model without a pin is verified against the project that the
    /// gateway names for it, and against nothing else.
    func testAnUnpinnedModelsReplicaIsVerifiedAgainstTheProjectAlone() async throws {
        let verifier = FakeVerifier()
        let gateway = FakeGateway(project: "tinfoil-inference/project", serving: "registry=tinfoil-inference/project")
        let client = try GatewayHTTPClient(
            options: .init(url: URL(string: "https://gw.example/")!, userCacheSecret: "test-secret"),
            get: { try await gateway.get($0, $1) },
            verifier: { _ in verifier }
        )
        try await client.ensureVerified(model: "m")
        XCTAssertEqual(verifier.pins, [Pin(project: "tinfoil-inference/project")])
        let replicas = await client.replicas
        XCTAssertEqual(replicas.map(\.reference), ["tinfoil-inference/project"])
        await client.close()
    }

    /// A client with the model "pinned" pinned to pin, behind gateway. By
    /// default the gateway names `tinfoilsh/pinned` and
    /// `tinfoil-inference/pinned` for the model, and its replica serves
    /// documents with the given verdict.
    private func pinnedGateway(
        _ pin: ModelPin = GatewayClientTests.repoPin("tinfoilsh/pinned"),
        gateway: FakeGateway? = nil,
        serving verdict: String = "ok",
        verifier: FakeVerifier
    ) throws -> GatewayHTTPClient {
        let gateway = gateway ?? FakeGateway(repo: "tinfoilsh/pinned", project: "tinfoil-inference/pinned", serving: verdict)
        return try GatewayHTTPClient(
            options: .init(modelPins: ["pinned": pin], url: URL(string: "https://gw.example/")!, userCacheSecret: "test-secret"),
            get: { try await gateway.get($0, $1) },
            verifier: { _ in verifier }
        )
    }

    private func chat(_ model: String, through client: GatewayHTTPClient) -> URLRequest {
        var request = URLRequest(url: URL(string: "chat/completions", relativeTo: client.baseURL)!)
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.httpBody = Data(#"{"model":"\#(model)","messages":[]}"#.utf8)
        return request
    }

    /// Asserts that a verification and a request for the model "pinned"
    /// both fail with an attestation error. The request fails before its
    /// body is sent: a body would be sent only to a verified replica.
    private func assertRefusedAttestation(_ client: GatewayHTTPClient, file: StaticString = #filePath, line: UInt = #line) async {
        let isRefused = { (error: Error) -> Bool in
            if case TinfoilError.attestationError = error {
                return true
            }
            return false
        }
        do {
            _ = try await client.ensureVerified(model: "pinned")
            XCTFail("the replica should not satisfy the pin", file: file, line: line)
        } catch {
            XCTAssertTrue(isRefused(error), "\(error)", file: file, line: line)
        }
        do {
            _ = try await client.data(for: chat("pinned", through: client))
            XCTFail("a request for the pinned model should fail before its body is sent", file: file, line: line)
        } catch {
            XCTAssertTrue(isRefused(error), "The body is not sent: \(error)", file: file, line: line)
        }
        let replicas = await client.replicas
        XCTAssertNil(replicas.first?.current, "No verification is kept for the replica.", file: file, line: line)
    }

    /// A pin names a GitHub repository alone. A replica that attests through
    /// a config registry project named like the pinned repository doesn't
    /// satisfy it, since the two namespaces have unrelated owners, and no
    /// request is sealed to it.
    func testAPinnedModelsReplicaAttestingThroughARegistryProjectOfTheSameNameIsRefused() async throws {
        let verifier = FakeVerifier()
        let client = try pinnedGateway(serving: "registry=tinfoilsh/pinned", verifier: verifier)
        await assertRefusedAttestation(client)
        XCTAssertFalse(verifier.pins.isEmpty)
        XCTAssertTrue(verifier.pins.allSatisfy { $0 == Pin(repo: "tinfoilsh/pinned") }, "\(verifier.pins)")
        await client.close()
    }

    /// A replica that attests through the pinned repository's collateral
    /// still satisfies the pin.
    func testAPinnedModelsReplicaAttestingThroughThePinnedRepositoryIsVerified() async throws {
        let verifier = FakeVerifier()
        let client = try pinnedGateway(serving: "repository=tinfoilsh/pinned", verifier: verifier)
        try await client.ensureVerified(model: "pinned")
        XCTAssertEqual(verifier.pins, [Pin(repo: "tinfoilsh/pinned")])
        let replicas = await client.replicas
        XCTAssertEqual(replicas.map(\.reference), ["tinfoilsh/pinned"])
        await client.close()
    }

    /// The deprecated public repository pin still pins a model to the
    /// repository alone.
    @available(*, deprecated, message: "exercises the deprecated ModelPin(repo:policy:)")
    func testTheDeprecatedRepositoryPinStillVerifiesAgainstTheRepository() async throws {
        let pin = ModelPin(repo: "tinfoilsh/pinned")
        XCTAssertEqual(pin.repo, "tinfoilsh/pinned")
        XCTAssertEqual(pin.project, "")
        let verifier = FakeVerifier()
        let client = try pinnedGateway(pin, serving: "repository=tinfoilsh/pinned", verifier: verifier)
        try await client.ensureVerified(model: "pinned")
        XCTAssertEqual(verifier.pins, [Pin(repo: "tinfoilsh/pinned")])
        await client.close()

        let refused = try pinnedGateway(pin, serving: "registry=tinfoilsh/pinned", verifier: FakeVerifier())
        await assertRefusedAttestation(refused)
        await refused.close()
    }

    /// A model pinned to a project whose entry names that project is
    /// verified against the complete pinned reference, its revision and
    /// digest included, and reported with it.
    func testAProjectPinIsVerifiedAgainstItsCompleteReference() async throws {
        let reference = "tinfoil-inference/pinned@v2@sha256:" + String(repeating: "ab", count: 32)
        let verifier = FakeVerifier()
        let client = try pinnedGateway(ModelPin(project: reference), serving: "registry=\(reference)", verifier: verifier)
        try await client.ensureVerified(model: "pinned")
        XCTAssertEqual(verifier.pins, [Pin(project: reference)])
        let replicas = await client.replicas
        XCTAssertEqual(replicas.map(\.reference), [reference])
        XCTAssertEqual(replicas.map(\.pinnedModel), ["pinned"])
        await client.close()
    }

    /// A replica whose config is another revision or digest of the pinned
    /// project doesn't satisfy the pin, and no request is sealed to it.
    func testAProjectPinsReplicaOfAnotherRevisionOrDigestIsRefused() async throws {
        let digest = "@sha256:" + String(repeating: "ab", count: 32)
        let offered = [
            ("tinfoil-inference/pinned@v2", "registry=tinfoil-inference/pinned@v1"),
            ("tinfoil-inference/pinned@v2\(digest)", "registry=tinfoil-inference/pinned@v2@sha256:\(String(repeating: "cd", count: 32))"),
        ]
        for (reference, verdict) in offered {
            let verifier = FakeVerifier()
            let client = try pinnedGateway(ModelPin(project: reference), serving: verdict, verifier: verifier)
            await assertRefusedAttestation(client)
            XCTAssertFalse(verifier.pins.isEmpty)
            XCTAssertTrue(verifier.pins.allSatisfy { $0 == Pin(project: reference) }, "\(verifier.pins)")
            await client.close()
        }
    }

    /// A project pin is not satisfied by repository collateral for the same
    /// name, since the two namespaces have unrelated owners.
    func testAProjectPinsReplicaAttestingThroughARepositoryIsRefused() async throws {
        let verifier = FakeVerifier()
        let client = try pinnedGateway(
            ModelPin(project: "tinfoil-inference/pinned"),
            serving: "repository=tinfoil-inference/pinned",
            verifier: verifier
        )
        await assertRefusedAttestation(client)
        XCTAssertFalse(verifier.pins.isEmpty)
        XCTAssertTrue(verifier.pins.allSatisfy { $0 == Pin(project: "tinfoil-inference/pinned") }, "\(verifier.pins)")
        await client.close()
    }

    /// A model pinned to a project whose entry names only a repository is
    /// refused: the answer's document is not verified and nothing is sealed.
    func testAProjectPinWhoseEntryNamesOnlyARepositoryIsRefused() async throws {
        let gateway = FakeGateway(repo: "tinfoilsh/pinned", serving: "registry=tinfoil-inference/pinned")
        let verifier = FakeVerifier()
        let client = try pinnedGateway(ModelPin(project: "tinfoil-inference/pinned"), gateway: gateway, verifier: verifier)
        do {
            _ = try await client.data(for: chat("pinned", through: client))
            XCTFail("expected a configuration error")
        } catch TinfoilError.configurationError(let failure) {
            XCTAssertEqual(failure.message, #"model "pinned" has no valid bare tinfoil-inference/ project with replicas in the gateway catalog"#)
        }
        XCTAssertEqual(gateway.asked.count, gateway.selections.count, "No replica's document is fetched: \(gateway.urls)")
        XCTAssertTrue(verifier.pins.isEmpty, "The answer's document is not verified.")
        let replicas = await client.replicas
        XCTAssertTrue(replicas.isEmpty)
        await client.close()
    }

    /// The URL is the gateway's root: the request for a replica, the
    /// attestation relay and the OpenAI client's API path join under its
    /// path, whether or not it ends with a slash. Creating the client
    /// fetches nothing.
    func testTheReplicaRequestTheRelayAndTheAPIPathJoinUnderTheGatewayURL() async throws {
        let cases: [(url: String?, root: String)] = [
            (nil, "https://inference-gateway.tinfoil.sh/"),
            ("https://gw.example", "https://gw.example/"),
            ("https://gw.example/", "https://gw.example/"),
            ("https://gw.example:8443/relay", "https://gw.example:8443/relay/"),
            ("https://gw.example:8443/relay/", "https://gw.example:8443/relay/"),
        ]
        for (url, root) in cases {
            let gateway = FakeGateway(project: "tinfoil-inference/model")
            let client = try GatewayHTTPClient(
                options: .init(modelPins: ["m": ModelPin(project: "tinfoil-inference/model")], url: url.map { URL(string: $0)! }, userCacheSecret: "test-secret"),
                get: { try await gateway.get($0, $1) },
                verifier: { _ in FakeVerifier() }
            )
            XCTAssertTrue(gateway.asked.isEmpty, "A gateway client is created without network I/O.")
            let report = try await client.ensureVerified(model: "m")
            XCTAssertEqual(report.metadata.host, "replica.example")
            let asked = try XCTUnwrap(gateway.urls.first, "\(url ?? "default")")
            XCTAssertTrue(asked.hasPrefix(root + "replica-attestation?nonce="), asked)
            XCTAssertEqual(gateway.urls.count, 1, "The replica is verified from the answer's document: \(gateway.urls)")

            try await client.reverify(model: "m")
            let relayed = try XCTUnwrap(gateway.urls.last, "\(url ?? "default")")
            XCTAssertTrue(
                relayed.hasPrefix(root + ".well-known/tinfoil-attestation?nonce=") && relayed.hasSuffix("&enclave=replica.example"),
                relayed
            )
            XCTAssertEqual(gateway.urls.count, 2, "Nothing else is fetched: \(gateway.urls)")

            let openAI = try OpenAIClient(httpClient: client, apiKey: "k")
            XCTAssertEqual(openAI.baseURL.absoluteString, root + "v1/")
            let custom = try OpenAIClient(httpClient: client, apiPath: "/openai/v1", apiKey: "k")
            XCTAssertEqual(custom.baseURL.absoluteString, root + "openai/v1/")
            await client.close()
        }
    }

    func testABaseURLIsADirectory() {
        let directory = { GatewayHTTPClient.directory(URL(string: $0)!).absoluteString }
        XCTAssertEqual(directory("https://gw.example/v1"), "https://gw.example/v1/")
        XCTAssertEqual(directory("https://gw.example/v1/"), "https://gw.example/v1/")
        XCTAssertEqual(directory("https://gw.example"), "https://gw.example")
    }

    func testTheDefaultsNameTinfoilsGateway() async throws {
        let client = try GatewayHTTPClient(options: .init(userCacheSecret: "pinned", catalog: { [:] }))
        XCTAssertEqual(client.baseURL.absoluteString, "https://inference-gateway.tinfoil.sh/")
        let openAI = try OpenAIClient(httpClient: client, apiKey: "test-key")
        XCTAssertEqual(openAI.openAI.configuration.host, "inference-gateway.tinfoil.sh")
        XCTAssertEqual(openAI.openAI.configuration.timeoutInterval, 60, "The default idle timeout")
        let patient = try OpenAIClient(httpClient: client, apiKey: "test-key", timeoutInterval: 600)
        XCTAssertEqual(patient.openAI.configuration.timeoutInterval, 600)
        XCTAssertEqual(openAI.openAI.configuration.basePath, "/v1")
    }

    // MARK: - Selection

    /// A replica whose document fails verification is left out of the next
    /// request for one, which has a nonce of its own, and nothing is sealed
    /// to it. Its failed attempt is reported.
    func testAReplicaThatFailsVerificationIsExcludedFromTheNextRequest() async throws {
        let gateway = FakeGateway(labels: ["a.example", "b.example", "c.example"], repo: "tinfoilsh/pinned", serving: "reject")
        let attempts = Recorder<(String, Result<VerificationReport, TinfoilError>)>()
        let client = try GatewayHTTPClient(
            options: .init(
                modelPins: ["pinned": Self.repoPin("tinfoilsh/pinned")],
                url: URL(string: "https://gw.example/")!,
                userCacheSecret: "test-secret",
                onVerificationAttempt: { attempts.record(($0, $1)) }
            ),
            get: { try await gateway.get($0, $1) },
            verifier: { _ in FakeVerifier() }
        )
        await assertRefusedAttestation(client)
        XCTAssertEqual(
            gateway.exclusions,
            [nil, "a.example", "a.example,b.example", nil, "a.example", "a.example,b.example"],
            "Each of the two attempts asks three times, leaving out the replicas that it rejected."
        )
        XCTAssertEqual(Set(gateway.selections.map { FakeNetwork.nonce($0.url) }).count, gateway.selections.count, "Every request has a fresh nonce.")
        XCTAssertEqual(gateway.asked.count, gateway.selections.count, "A rejected replica's document is not fetched again.")
        let hosts = ["a.example", "b.example", "c.example"]
        XCTAssertEqual(attempts.values.map(\.0), hosts + hosts, "Each failed attempt is reported with its replica.")
        XCTAssertTrue(attempts.values.allSatisfy { $0.1.error != nil })
        let replicas = await client.replicas
        XCTAssertEqual(replicas.map(\.host), hosts)
        XCTAssertTrue(replicas.allSatisfy { $0.current == nil && $0.lastAttempt.error != nil })
        await client.close()
    }

    /// The answer's document is verified as one that the client fetched for
    /// its nonce: a document that answers another nonce is refused.
    func testAnAnswersDocumentMustAnswerTheRequestsNonce() async throws {
        let stale = URL(string: "https://gw.example/replica-attestation?nonce=\(String(repeating: "00", count: GatewaySelector.nonceBytes))")!
        let client = try GatewayHTTPClient(
            options: .init(modelPins: ["pinned": Self.repoPin("tinfoilsh/pinned")], url: URL(string: "https://gw.example/")!, userCacheSecret: "test-secret"),
            get: { url, _ in
                (
                    Data(FakeNetwork.document("ok", for: stale).utf8),
                    HTTPURLResponse(url: url, statusCode: 200, httpVersion: "HTTP/1.1", headerFields: [
                        GatewayRequest.sealHeader: "replica.example", GatewaySelector.repoHeader: "tinfoilsh/pinned",
                    ])!
                )
            },
            verifier: { _ in FakeVerifier() }
        )
        do {
            _ = try await client.ensureVerified(model: "pinned")
            XCTFail("a document for another nonce should not verify the replica")
        } catch TinfoilError.attestationError(let failure) {
            XCTAssertEqual(failure.message, "document is not bound to the nonce")
        }
        await client.close()
    }

    /// With a catalog, the client selects among its hosts, and the gateway
    /// is never asked to select.
    func testACallerSuppliedCatalogAsksTheGatewayForNoReplica() async throws {
        let gateway = FakeGateway()
        let client = try GatewayHTTPClient(
            options: .init(
                modelPins: Self.pins,
                url: URL(string: "https://gw.example/")!,
                userCacheSecret: "test-secret",
                catalog: { ["pinned": CatalogEntry(project: "tinfoil-inference/pinned", hosts: ["p.example"])] }
            ),
            get: { try await gateway.get($0, $1) },
            verifier: { _ in FakeVerifier() }
        )
        XCTAssertTrue(gateway.asked.isEmpty, "A gateway client is created without network I/O.")
        let report = try await client.ensureVerified(model: "pinned")
        XCTAssertEqual(report.metadata.host, "p.example")
        XCTAssertTrue(gateway.selections.isEmpty, "The gateway is not asked to select.")
        XCTAssertEqual(gateway.urls.count, 1)
        XCTAssertTrue(gateway.urls[0].hasSuffix("&enclave=p.example"), gateway.urls[0])
        await client.close()
    }

    // MARK: - Model list

    private static let mount = URL(string: "https://gw.example/mount/")!
    private static let modelList = Data(#"{"object":"list","data":[{"id":"m","object":"model","created":1,"owned_by":"tinfoil"}]}"#.utf8)

    /// A client whose model list requests are served by `StubURLProtocol`,
    /// and that fails the test if it asks the gateway for a replica or a
    /// document.
    private func listingGateway(file: StaticString = #filePath, line: UInt = #line) throws -> GatewayHTTPClient {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.protocolClasses = [StubURLProtocol.self]
        return try GatewayHTTPClient(
            options: .init(url: Self.mount, userCacheSecret: "test-secret"),
            get: { url, _ in
                XCTFail("fetched \(url) for a model list", file: file, line: line)
                throw TinfoilError.network("no replica in this test")
            },
            configuration: configuration,
            verifier: { _ in FakeVerifier() }
        )
    }

    /// A request for the model list is sent to the gateway as it is, under
    /// any API path, and the gateway's answer is returned unchanged.
    func testTheModelListIsTheGatewaysAnswer() async throws {
        StubURLProtocol.serve { _ in .headed(status: 200, headers: ["Content-Type": "application/json"], body: Self.modelList) }
        let client = try listingGateway()
        for path in ["v1/models", "openai/v1/models?limit=2"] {
            var request = URLRequest(url: URL(string: path, relativeTo: client.baseURL)!)
            request.setValue("Bearer key", forHTTPHeaderField: "Authorization")
            let (data, response) = try await client.data(for: request)
            XCTAssertEqual(response.statusCode, 200)
            XCTAssertEqual(data, Self.modelList)
        }
        let sent = StubURLProtocol.requests
        XCTAssertEqual(sent.map(\.url?.absoluteString), ["https://gw.example/mount/v1/models", "https://gw.example/mount/openai/v1/models?limit=2"])
        for request in sent {
            XCTAssertEqual(request.value(forHTTPHeaderField: "Authorization"), "Bearer key")
            XCTAssertEqual(request.value(forHTTPHeaderField: DocumentFetcher.sdkNameHeader), TinfoilConstants.sdkName)
            XCTAssertEqual(request.value(forHTTPHeaderField: DocumentFetcher.sdkVersionHeader), TinfoilConstants.sdkVersion)
            let names = Set((request.allHTTPHeaderFields ?? [:]).keys.map { $0.lowercased() })
            XCTAssertTrue(names.allSatisfy { !$0.hasPrefix("x-tinfoil-") && !$0.hasPrefix("ehbp-") }, "Nothing is routed or sealed: \(names)")
        }
        let replicas = await client.replicas
        XCTAssertTrue(replicas.isEmpty, "No replica is selected or verified.")
        await client.close()
    }

    /// An `OpenAIClient` lists the gateway's models through the same request.
    func testAnOpenAIClientListsTheGatewaysModels() async throws {
        StubURLProtocol.serve { _ in .headed(status: 200, headers: ["Content-Type": "application/json"], body: Self.modelList) }
        let client = try listingGateway()
        let models = try await OpenAIClient(httpClient: client, apiKey: "key").models()
        XCTAssertEqual(models.data.map(\.id), ["m"])
        let sent = try XCTUnwrap(StubURLProtocol.requests.first)
        XCTAssertEqual(StubURLProtocol.requests.count, 1)
        XCTAssertEqual(sent.url?.host, "gw.example")
        XCTAssertEqual(sent.url?.path, "/mount/v1/models", "The API path joins under the gateway's URL.")
        XCTAssertEqual(sent.value(forHTTPHeaderField: "Authorization"), "Bearer key")
        await client.close()
    }

    /// A request for the model list is not sealed, so the client's origin
    /// binding alone keeps it, and the credential that it carries, on the
    /// gateway: a redirect to plain HTTP or to another origin is refused
    /// before it is followed.
    func testAModelListRequestIsNotFollowedOffTheGateway() async throws {
        let list = URL(string: "v1/models", relativeTo: Self.mount)!.absoluteURL
        for location in ["http://gw.example/mount/v1/models", "https://elsewhere.example/v1/models", "https://gw.example:8443/mount/v1/models"] {
            StubURLProtocol.serve { request in
                request.url == list ? .redirect(to: URL(string: location)!) : .response(status: 200, body: Self.modelList)
            }
            let client = try listingGateway()
            var request = URLRequest(url: list)
            request.setValue("Bearer key", forHTTPHeaderField: "Authorization")
            do {
                _ = try await client.data(for: request)
                XCTFail("the redirect to \(location) should be refused")
            } catch TinfoilError.configurationError(let failure) {
                XCTAssertTrue(failure.message.hasPrefix("refusing redirect to \(location)"), failure.message)
            }
            XCTAssertEqual(StubURLProtocol.requests.map(\.url), [list], "The redirect to \(location) is not followed.")
            await client.close()
        }

        let moved = URL(string: "v2/models", relativeTo: Self.mount)!.absoluteURL
        StubURLProtocol.serve { request in
            request.url == list ? .redirect(to: moved) : .response(status: 200, body: Self.modelList)
        }
        let client = try listingGateway()
        let (data, _) = try await client.data(for: URLRequest(url: list))
        XCTAssertEqual(data, Self.modelList, "A redirect within the gateway's origin is followed.")
        XCTAssertEqual(StubURLProtocol.requests.map(\.url), [list, moved])
        await client.close()
    }

    // MARK: - The gateway's refusal

    /// What a stand-in gateway refuses a request for a replica with
    private static let refusals: [(status: Int, headers: [String: String], body: Data)] = [
        (
            404,
            ["Content-Type": "application/json"],
            Data(#"{"error":{"message":"the model is not served","type":"invalid_request_error","code":"model_not_found"}}"#.utf8)
        ),
        (
            503,
            ["Content-Type": "application/json", "Retry-After": "7"],
            Data(#"{"error":{"message":"no healthy replica","type":"server_error","code":"unavailable"}}"#.utf8)
        ),
    ]

    /// A client that asks for a replica as it does over the network, with
    /// `StubURLProtocol` in the gateway's place.
    private func stubbedGateway(modelPins: [String: ModelPin] = [:]) throws -> GatewayHTTPClient {
        let fetcher = DocumentFetcher {
            let configuration = URLSessionConfiguration.ephemeral
            configuration.protocolClasses = [StubURLProtocol.self]
            return configuration
        }
        return try GatewayHTTPClient(
            options: .init(modelPins: modelPins, url: Self.mount, userCacheSecret: "test-secret"),
            get: GatewaySelector.get(through: fetcher),
            verifier: { _ in FakeVerifier() }
        )
    }

    /// The gateway's refusal to select a replica for a request comes back as
    /// that request's response, with its status, headers and body. It is no
    /// error of the SDK, and the request itself is never sent.
    func testTheGatewaysRefusalToSelectIsTheRequestsResponse() async throws {
        for refusal in Self.refusals {
            StubURLProtocol.serve { _ in .headed(status: refusal.status, headers: refusal.headers, body: refusal.body) }
            let client = try stubbedGateway()
            var request = chat("m", through: client)
            request.setValue("Bearer key", forHTTPHeaderField: "Authorization")

            let (data, response) = try await client.data(for: request)
            XCTAssertEqual(response.statusCode, refusal.status)
            XCTAssertEqual(data, refusal.body)
            for (name, value) in refusal.headers {
                XCTAssertEqual(response.value(forHTTPHeaderField: name), value, name)
            }
            XCTAssertEqual(response.url?.absoluteString, "https://gw.example/mount/chat/completions", "The response is the request's.")

            let asked = StubURLProtocol.requests
            XCTAssertEqual(asked.map(\.url?.path), ["/mount/replica-attestation"], "Only the request for a replica reaches the gateway.")
            let carried = [
                "Authorization": "Bearer key",
                GatewayRequest.modelHeader: "m",
                GatewayRequest.cacheHintsHeader: "v=1; p=2887dac03c29918ecc3f73d87cbdcb32; n=27",
                DocumentFetcher.sdkNameHeader: TinfoilConstants.sdkName,
                DocumentFetcher.sdkVersionHeader: TinfoilConstants.sdkVersion,
            ]
            for (name, value) in carried {
                XCTAssertEqual(asked.first?.value(forHTTPHeaderField: name), value, name)
            }
            let replicas = await client.replicas
            XCTAssertTrue(replicas.isEmpty, "No replica is verified.")
            await client.close()
        }
    }

    /// Through an `OpenAIClient` the refusal is the API error that the
    /// gateway answered with, not an error of the SDK.
    func testAnOpenAIClientReportsTheGatewaysRefusalAsAnAPIError() async throws {
        let refusal = Self.refusals[0]
        StubURLProtocol.serve { _ in .headed(status: refusal.status, headers: refusal.headers, body: refusal.body) }
        let client = try stubbedGateway()
        do {
            _ = try await OpenAIClient(httpClient: client, apiKey: "key").chats(
                query: ChatQuery(messages: [.user(.init(content: .string("hello")))], model: "m")
            )
            XCTFail("the gateway's \(refusal.status) should be reported")
        } catch {
            let reported = try XCTUnwrap(error as? APIErrorResponse, "\(error)")
            XCTAssertEqual(reported.error.code, "model_not_found")
            XCTAssertEqual(reported.error.message, "the model is not served")
        }
        XCTAssertEqual(StubURLProtocol.requests.map(\.url?.path), ["/mount/replica-attestation"])
        await client.close()
    }

    /// A verification that no request started has no response: it reports
    /// the gateway's `404` as a configuration error and any other error
    /// status as a network error.
    func testAVerificationReportsTheGatewaysRefusalAsAnError() async throws {
        for refusal in Self.refusals {
            StubURLProtocol.serve { _ in .headed(status: refusal.status, headers: refusal.headers, body: refusal.body) }
            let client = try stubbedGateway()
            for ensuring in [true, false] {
                do {
                    _ = try await ensuring ? client.ensureVerified(model: "m") : client.reverify(model: "m")
                    XCTFail("a verification should fail on \(refusal.status)")
                } catch TinfoilError.configurationError(let failure) where refusal.status == 404 {
                    XCTAssertEqual(failure.message, #"model "m" is not served by the gateway"#)
                } catch TinfoilError.networkError(let failure) where refusal.status != 404 {
                    XCTAssertEqual(failure.status, refusal.status)
                }
            }
            XCTAssertEqual(StubURLProtocol.requests.count, 2)
            await client.close()
        }
    }

    /// A replica that failed verification is the failure of the request, or
    /// of the verification, even when the gateway then refuses to select
    /// another.
    func testAReplicasFailureOutlastsALaterRefusal() async throws {
        let refusal = Self.refusals[1]
        StubURLProtocol.serve { request in
            guard let url = request.url, FakeNetwork.query(url, "exclude") == nil else {
                return .headed(status: refusal.status, headers: refusal.headers, body: refusal.body)
            }
            return .headed(
                status: 200,
                headers: [GatewayRequest.sealHeader: "a.example", GatewaySelector.repoHeader: "tinfoilsh/pinned"],
                body: Data(FakeNetwork.document("reject", for: url).utf8)
            )
        }
        let client = try stubbedGateway(modelPins: ["pinned": Self.repoPin("tinfoilsh/pinned")])
        await assertRefusedAttestation(client)
        XCTAssertEqual(
            StubURLProtocol.requests.map { $0.url.flatMap { FakeNetwork.query($0, "exclude") } },
            [nil, "a.example", nil, "a.example"],
            "The gateway refuses each request that leaves the replica out."
        )
        await client.close()
    }

    /// A redirect in answer to the request for a replica, or any other `3xx`
    /// answer, is no answer to pass on: the request fails with a network
    /// error.
    func testARedirectOfTheRequestForAReplicaFailsTheRequest() async throws {
        let replies: [StubURLProtocol.Reply] = [
            .redirect(to: URL(string: "https://gw.example/mount/elsewhere")!),
            .headed(status: 300, headers: Self.refusals[0].headers, body: Self.refusals[0].body),
        ]
        for reply in replies {
            StubURLProtocol.serve { _ in reply }
            let client = try stubbedGateway()
            do {
                _ = try await client.data(for: chat("m", through: client))
                XCTFail("a 3xx answer should fail the request")
            } catch TinfoilError.networkError {
            }
            XCTAssertEqual(StubURLProtocol.requests.count, 1, "Nothing is sent to a redirect's target.")
            await client.close()
        }
    }

    /// A request that names no model is refused before anything reaches the
    /// gateway.
    func testARequestThatNamesNoModelIsRefusedBeforeTheGateway() async throws {
        StubURLProtocol.serve { _ in .response(status: 200, body: Data()) }
        let client = try stubbedGateway()
        var request = chat("m", through: client)
        request.httpBody = Data(#"{"messages":[]}"#.utf8)
        do {
            _ = try await client.data(for: request)
            XCTFail("a request that names no model should be refused")
        } catch TinfoilError.configurationError(let failure) {
            XCTAssertEqual(failure.message, "request names no model")
        }
        XCTAssertTrue(StubURLProtocol.requests.isEmpty, "The gateway receives nothing.")
        await client.close()
    }

    // MARK: - Live

    /// One snapshot of the live gateway's catalog. A test pins the models
    /// that it lists without a usable project and gives the client the same
    /// snapshot, so that the two can't drift apart, and so that the test
    /// needs nothing of the gateway but its catalog and its relay.
    private func liveCatalog() async throws -> Catalog {
        let host = try XCTUnwrap(GatewayHTTPClient.defaultURL.host)
        return try await GatewayHTTPClient.fetchCatalog(host: host)
    }

    /// Pins each model that catalog lists without a usable project to the
    /// repository that it names.
    private func repositoryPins(of catalog: Catalog) -> [String: ModelPin] {
        catalog.filter { !$0.value.hasTrustedProject }.mapValues { Self.repoPin($0.repo) }
    }

    /// Fetches the gateway's catalog and verifies a replica through it, which
    /// needs no API key.
    func testLiveGatewayVerifiesAReplica() async throws {
        try requireLiveIntegration()
        let results = Recorder<(String, Result<VerificationReport, TinfoilError>)>()
        let catalog = try await liveCatalog()
        let client = try GatewayHTTPClient(options: .init(
            modelPins: repositoryPins(of: catalog),
            userCacheSecret: "test-secret",
            onVerificationAttempt: { results.record(($0, $1)) },
            catalog: { catalog }
        ))
        guard let model = catalog.keys.sorted().first else {
            throw XCTSkip("the gateway's catalog lists no model that the client serves")
        }

        let report = try await client.ensureVerified(model: model)
        let verification = try XCTUnwrap(report.verifiedFacts)

        let entry = try XCTUnwrap(catalog[model])
        if !entry.hasTrustedProject {
            XCTAssertTrue(verification.configRepo.hasPrefix("tinfoilsh/"), verification.configRepo)
        }
        XCTAssertFalse(verification.hpkePublicKey.isEmpty, "Gateway replicas seal with EHBP.")
        let current = await client.replicas
        XCTAssertEqual(current.count, 1)
        XCTAssertEqual(current.first?.reference, entry.hasTrustedProject ? entry.project : entry.repo)
        XCTAssertEqual(current.first?.lastAttempt.report, report)
        XCTAssertEqual(current.first?.pinnedModel, model)
        guard let (host, reported) = results.values.last, case .success = reported else {
            return XCTFail("the verification should be reported, got \(results.values)")
        }
        XCTAssertEqual(host, current.first?.host, "The callback names the replica.")
        await client.close()
    }

    /// A chat through the gateway, sealed to a verified replica. It needs
    /// TINFOIL_API_KEY.
    func testLiveGatewayChat() async throws {
        try requireLiveIntegration()
        guard let apiKey = ProcessInfo.processInfo.environment["TINFOIL_API_KEY"], !apiKey.isEmpty else {
            throw XCTSkip("set TINFOIL_API_KEY to send inference through the gateway")
        }
        let catalog = try await liveCatalog()
        let gateway = try GatewayHTTPClient(options: .init(
            modelPins: repositoryPins(of: catalog),
            userCacheSecret: "test-secret",
            catalog: { catalog }
        ))
        let client = try OpenAIClient(httpClient: gateway, apiKey: apiKey)
        let chatModels = try await liveChatModels()
        guard let model = catalog.keys.sorted().first(where: { chatModels.contains($0) }) else {
            throw XCTSkip("the gateway's catalog lists no chat model that the client serves")
        }
        let result = try await client.chats(query: ChatQuery(
            messages: [.user(.init(content: .string("Reply with the single word: ready")))],
            model: model
        ))
        XCTAssertFalse((result.choices.first?.message.content ?? "").isEmpty)
        let current = await gateway.replicas
        XCTAssertEqual(current.first?.models, [model])
    }
}

/// Every public gateway type is marked experimental in its documentation,
/// and this list pins which they are.
final class GatewayExperimentalSurfaceTests: XCTestCase {
    func testEveryGatewayExportIsMarkedExperimental() throws {
        let sources = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("Sources/Tinfoil")
        let files = try FileManager.default.contentsOfDirectory(at: sources.appendingPathComponent("Gateway"), includingPropertiesForKeys: nil)
            + ["GatewayHTTPClient.swift"].map { sources.appendingPathComponent("Clients/\($0)") }
        var exports: Set<String> = []
        for file in files {
            let lines = try String(contentsOf: file, encoding: .utf8).components(separatedBy: "\n")
            for (index, line) in lines.enumerated() {
                let words = line.split(separator: " ")
                guard words.first == "public", let kind = words.dropFirst().first(where: { ["class", "struct", "enum", "typealias", "protocol"].contains($0) }),
                      let nameIndex = words.firstIndex(of: kind).map({ $0 + 1 }), nameIndex < words.count
                else {
                    continue
                }
                let name = String(words[nameIndex].prefix { $0.isLetter || $0.isNumber })
                exports.insert(name)
                let documentation = lines[..<index].reversed().prefix { $0.hasPrefix("///") }
                XCTAssertTrue(documentation.contains { $0.contains("Experimental:") }, "\(name) is not marked experimental")
            }
        }
        XCTAssertEqual(exports, ["CatalogEntry", "Catalog", "ModelPin", "ReplicaVerification", "GatewayHTTPClient", "GatewayOptions"])
    }
}
