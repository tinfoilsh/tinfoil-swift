import XCTest
import Foundation
import OpenAI
@testable import Tinfoil

/// The public gateway clients: the configuration checks that come before any
/// network I/O, and live runs against Tinfoil's gateway.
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
            _ = try await GatewayHTTPClient(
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
            let client = try await GatewayHTTPClient(options: .init(
                modelPins: ["m": ModelPin(project: reference)],
                url: URL(string: "https://gw.example/")!,
                userCacheSecret: "test-secret",
                catalog: { [:] }
            ))
            await client.close()
        }
    }

    func testAnUnpinnedModelIsRefusedWithoutContactingAReplica() async throws {
        let client = try await GatewayHTTPClient(options: .init(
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
        let models = try await client.models()
        XCTAssertEqual(models, ["pinned", "project"])
        let attempts = await client.replicas
        XCTAssertTrue(attempts.isEmpty, "No replica is contacted for an unpinned model.")
        await client.close()
    }

    /// A model without a pin is verified against the project that the
    /// catalog names for it, and against nothing else.
    func testAnUnpinnedModelsReplicaIsVerifiedAgainstTheProjectAlone() async throws {
        let verifier = FakeVerifier()
        let client = try await GatewayHTTPClient(
            options: .init(url: URL(string: "https://gw.example/")!, userCacheSecret: "test-secret"),
            get: { url in
                if url.path.hasSuffix("/catalog") {
                    return Data(#"{"m":{"project":"tinfoil-inference/project","hosts":["replica.example"]}}"#.utf8)
                }
                return Data(FakeNetwork.document("registry=tinfoil-inference/project", for: url).utf8)
            },
            verifier: { _ in verifier }
        )
        try await client.ensureVerified(model: "m")
        XCTAssertEqual(verifier.pins, [Pin(project: "tinfoil-inference/project")])
        let replicas = await client.replicas
        XCTAssertEqual(replicas.map(\.reference), ["tinfoil-inference/project"])
        await client.close()
    }

    /// A client with the model "pinned" pinned to pin, whose catalog entry
    /// names `tinfoilsh/pinned` and `tinfoil-inference/pinned`, and whose
    /// replica serves documents with the given verdict. It records the URLs
    /// that it fetches in urls.
    private func pinnedGateway(
        _ pin: ModelPin = GatewayClientTests.repoPin("tinfoilsh/pinned"),
        catalog: String = #"{"pinned":{"repo":"tinfoilsh/pinned","project":"tinfoil-inference/pinned","hosts":["replica.example"]}}"#,
        serving verdict: String,
        verifier: FakeVerifier,
        urls: Recorder<URL> = Recorder()
    ) async throws -> GatewayHTTPClient {
        try await GatewayHTTPClient(
            options: .init(modelPins: ["pinned": pin], url: URL(string: "https://gw.example/")!, userCacheSecret: "test-secret"),
            get: { url in
                urls.record(url)
                if url.path.hasSuffix("/catalog") {
                    return Data(catalog.utf8)
                }
                return Data(FakeNetwork.document(verdict, for: url).utf8)
            },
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
        let client = try await pinnedGateway(serving: "registry=tinfoilsh/pinned", verifier: verifier)
        await assertRefusedAttestation(client)
        XCTAssertFalse(verifier.pins.isEmpty)
        XCTAssertTrue(verifier.pins.allSatisfy { $0 == Pin(repo: "tinfoilsh/pinned") }, "\(verifier.pins)")
        await client.close()
    }

    /// A replica that attests through the pinned repository's collateral
    /// still satisfies the pin.
    func testAPinnedModelsReplicaAttestingThroughThePinnedRepositoryIsVerified() async throws {
        let verifier = FakeVerifier()
        let client = try await pinnedGateway(serving: "repository=tinfoilsh/pinned", verifier: verifier)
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
        let client = try await pinnedGateway(pin, serving: "repository=tinfoilsh/pinned", verifier: verifier)
        try await client.ensureVerified(model: "pinned")
        XCTAssertEqual(verifier.pins, [Pin(repo: "tinfoilsh/pinned")])
        await client.close()

        let refused = try await pinnedGateway(pin, serving: "registry=tinfoilsh/pinned", verifier: FakeVerifier())
        await assertRefusedAttestation(refused)
        await refused.close()
    }

    /// A model pinned to a project whose catalog entry names that project is
    /// verified against the complete pinned reference, its revision and
    /// digest included, and reported with it.
    func testAProjectPinIsVerifiedAgainstItsCompleteReference() async throws {
        let reference = "tinfoil-inference/pinned@v2@sha256:" + String(repeating: "ab", count: 32)
        let verifier = FakeVerifier()
        let client = try await pinnedGateway(ModelPin(project: reference), serving: "registry=\(reference)", verifier: verifier)
        let models = try await client.models()
        XCTAssertEqual(models, ["pinned"])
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
            let client = try await pinnedGateway(ModelPin(project: reference), serving: verdict, verifier: verifier)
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
        let client = try await pinnedGateway(
            ModelPin(project: "tinfoil-inference/pinned"),
            serving: "repository=tinfoil-inference/pinned",
            verifier: verifier
        )
        await assertRefusedAttestation(client)
        XCTAssertFalse(verifier.pins.isEmpty)
        XCTAssertTrue(verifier.pins.allSatisfy { $0 == Pin(project: "tinfoil-inference/pinned") }, "\(verifier.pins)")
        await client.close()
    }

    /// A model pinned to a project whose catalog entry names only a
    /// repository is refused without contacting a replica.
    func testAProjectPinWhoseEntryNamesOnlyARepositoryIsRefused() async throws {
        let urls = Recorder<URL>()
        let client = try await pinnedGateway(
            ModelPin(project: "tinfoil-inference/pinned"),
            catalog: #"{"pinned":{"repo":"tinfoilsh/pinned","hosts":["replica.example"]}}"#,
            serving: "registry=tinfoil-inference/pinned",
            verifier: FakeVerifier(),
            urls: urls
        )
        let models = try await client.models()
        XCTAssertEqual(models, [])
        do {
            _ = try await client.data(for: chat("pinned", through: client))
            XCTFail("expected a configuration error")
        } catch TinfoilError.configurationError(let failure) {
            XCTAssertEqual(failure.message, #"model "pinned" has no valid bare tinfoil-inference/ project with replicas in the gateway catalog"#)
        }
        XCTAssertTrue(urls.values.allSatisfy { $0.path.hasSuffix("/catalog") }, "No replica is contacted: \(urls.values)")
        let replicas = await client.replicas
        XCTAssertTrue(replicas.isEmpty)
        await client.close()
    }

    /// A gateway that records every URL that the client fetches: the
    /// catalog, and each replica's attestation document through the relay.
    private func recordingGateway(url: URL?, urls: Recorder<URL>) async throws -> GatewayHTTPClient {
        try await GatewayHTTPClient(
            options: .init(modelPins: ["m": ModelPin(project: "tinfoil-inference/model")], url: url, userCacheSecret: "test-secret"),
            get: { url in
                urls.record(url)
                if url.path.hasSuffix("/catalog") {
                    return Data(#"{"m":{"project":"tinfoil-inference/model","hosts":["replica.example"]}}"#.utf8)
                }
                return Data(FakeNetwork.document("ok", for: url).utf8)
            },
            verifier: { _ in FakeVerifier() }
        )
    }

    /// The URL is the gateway's root: the catalog, the attestation relay and
    /// the OpenAI client's API path join under its path, whether or not it
    /// ends with a slash.
    func testTheCatalogTheRelayAndTheAPIPathJoinUnderTheGatewayURL() async throws {
        let cases: [(url: String?, root: String)] = [
            (nil, "https://inference-gateway.tinfoil.sh/"),
            ("https://gw.example", "https://gw.example/"),
            ("https://gw.example/", "https://gw.example/"),
            ("https://gw.example:8443/relay", "https://gw.example:8443/relay/"),
            ("https://gw.example:8443/relay/", "https://gw.example:8443/relay/"),
        ]
        for (url, root) in cases {
            let urls = Recorder<URL>()
            let client = try await recordingGateway(url: url.map { URL(string: $0)! }, urls: urls)
            let report = try await client.ensureVerified(model: "m")
            XCTAssertEqual(report.metadata.host, "replica.example")

            let fetched = urls.values.map(\.absoluteString)
            XCTAssertEqual(fetched.first, root + "catalog", "\(url ?? "default")")
            let relayed = try XCTUnwrap(fetched.dropFirst().first, "\(url ?? "default")")
            XCTAssertTrue(
                relayed.hasPrefix(root + ".well-known/tinfoil-attestation?nonce=") && relayed.hasSuffix("&enclave=replica.example"),
                relayed
            )
            XCTAssertEqual(fetched.count, 2, "Nothing else is fetched: \(fetched)")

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
        let client = try await GatewayHTTPClient(options: .init(userCacheSecret: "pinned", catalog: { [:] }))
        XCTAssertEqual(client.baseURL.absoluteString, "https://inference-gateway.tinfoil.sh/")
        let models = try await client.models()
        XCTAssertEqual(models, [])
        let openAI = try OpenAIClient(httpClient: client, apiKey: "test-key")
        XCTAssertEqual(openAI.openAI.configuration.host, "inference-gateway.tinfoil.sh")
        XCTAssertEqual(openAI.openAI.configuration.timeoutInterval, 60, "The default idle timeout")
        let patient = try OpenAIClient(httpClient: client, apiKey: "test-key", timeoutInterval: 600)
        XCTAssertEqual(patient.openAI.configuration.timeoutInterval, 600)
        XCTAssertEqual(openAI.openAI.configuration.basePath, "/v1")
    }

    // MARK: - Live

    /// One snapshot of the live gateway's catalog. A test pins the models
    /// that it lists without a usable project and gives the client the same
    /// snapshot, so that the two can't drift apart.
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
        let client = try await GatewayHTTPClient(options: .init(
            modelPins: repositoryPins(of: catalog),
            userCacheSecret: "test-secret",
            onVerificationAttempt: { results.record(($0, $1)) },
            catalog: { catalog }
        ))
        let models = try await client.models()
        guard let model = models.first else {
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
        let gateway = try await GatewayHTTPClient(options: .init(
            modelPins: repositoryPins(of: catalog),
            userCacheSecret: "test-secret",
            catalog: { catalog }
        ))
        let client = try OpenAIClient(httpClient: gateway, apiKey: apiKey)
        let models = try await gateway.models()
        let chatModels = try await liveChatModels()
        guard let model = models.first(where: { chatModels.contains($0) }) else {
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
