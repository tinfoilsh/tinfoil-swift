import XCTest
import Foundation
import CryptoKit
import EHBP
import OpenAI
@testable import Tinfoil

final class UserCacheSecretTests: XCTestCase {

    private func assertIsGeneratedSecret(_ secret: String, file: StaticString = #filePath, line: UInt = #line) {
        XCTAssertEqual(secret.count, 64, "expected a hex-encoded 256-bit secret", file: file, line: line)
        XCTAssertEqual(secret, secret.lowercased(), "expected lowercase hex", file: file, line: line)
        XCTAssertTrue(secret.allSatisfy { $0.isHexDigit }, "expected hex digits only", file: file, line: line)
    }

    // MARK: - Resolution

    func testAnExplicitSecretWinsAndOtherwiseTheProcessSecret() throws {
        XCTAssertEqual(try UserCacheSecret.resolve(explicit: "s1"), "s1")
        for unset in [nil, ""] as [String?] {
            let resolved = try UserCacheSecret.resolve(explicit: unset)
            assertIsGeneratedSecret(resolved)
            XCTAssertEqual(resolved, try UserCacheSecret.processSecret.value(), "Every client in the process shares one secret.")
        }
    }

    /// The SDK reads no environment variable or file for the secret.
    func testTheEnvironmentIsNotRead() throws {
        let original = ProcessInfo.processInfo.environment["TINFOIL_USER_CACHE_SECRET"]
        setenv("TINFOIL_USER_CACHE_SECRET", "from-the-environment", 1)
        defer {
            if let original {
                setenv("TINFOIL_USER_CACHE_SECRET", original, 1)
            } else {
                unsetenv("TINFOIL_USER_CACHE_SECRET")
            }
        }
        XCTAssertEqual(try UserCacheSecret.resolve(explicit: nil), try UserCacheSecret.processSecret.value())
    }

    func testGeneratedSecretsAreFresh() throws {
        let first = try UserCacheSecret.generate()
        assertIsGeneratedSecret(first)
        XCTAssertNotEqual(first, try UserCacheSecret.generate())
    }

    /// A random source that fails with `status` on its first call, and then
    /// succeeds.
    private func failingOnce(status: OSStatus) -> UserCacheSecret.RandomSource {
        let calls = Calls()
        return { bytes in
            calls.record() == 1 ? status : UserCacheSecret.systemRandom(&bytes)
        }
    }

    private final class Calls: @unchecked Sendable {
        private let lock = NSLock()
        private var count = 0
        /// Records a call, returning how many have been made, this one included.
        func record() -> Int {
            lock.lock()
            defer { lock.unlock() }
            count += 1
            return count
        }
        var made: Int {
            lock.lock()
            defer { lock.unlock() }
            return count
        }
    }

    func testAFailingGeneratorThrowsItsStatusAndIsTriedAgain() throws {
        let process = UserCacheSecret.ProcessSecret(random: failingOnce(status: errSecAllocate))
        XCTAssertThrowsError(try UserCacheSecret.resolve(explicit: nil, process: process)) { error in
            XCTAssertEqual(error as? SecureRandomError, SecureRandomError(status: errSecAllocate))
        }
        XCTAssertEqual(try UserCacheSecret.resolve(explicit: "s1", process: process), "s1", "An explicit secret needs no generation.")
        let generated = try UserCacheSecret.resolve(explicit: nil, process: process)
        assertIsGeneratedSecret(generated)
        XCTAssertEqual(try UserCacheSecret.resolve(explicit: nil, process: process), generated, "The failure was not kept as the secret.")
    }

    func testARouterWhoseSecretCantBeGeneratedFailsBeforeDiscovery() async throws {
        let process = UserCacheSecret.ProcessSecret(random: failingOnce(status: errSecAllocate))
        // Discovery fetches a candidate router first.
        let fetches = Calls()
        let attestor = Attestor(
            verifier: FakeVerifier(),
            fetch: { _ in throw TinfoilError.network("no network in this test") },
            fetchRouterAttestation: RouterAttestationFetcher { _, _ in
                _ = fetches.record()
                throw TinfoilError.network("no network in this test")
            }
        )
        do {
            _ = try await EnclaveConnection.router(
                attestor: attestor,
                transportMode: .ehbp,
                baseURL: nil,
                userCacheSecret: nil,
                processSecret: process,
                onVerificationAttempt: nil
            )
            XCTFail("expected SecureRandomError")
        } catch {
            XCTAssertEqual(error as? SecureRandomError, SecureRandomError(status: errSecAllocate))
        }
        XCTAssertEqual(fetches.made, 0, "Discovery did not start.")
        // Discovery finds no router, so the fallback, Tinfoil's router, is used.
        let connection = try await EnclaveConnection.router(
            attestor: attestor,
            transportMode: .ehbp,
            baseURL: nil,
            userCacheSecret: nil,
            processSecret: process,
            onVerificationAttempt: nil
        )
        XCTAssertGreaterThan(fetches.made, 0, "Discovery ran once the secret was generated.")
        XCTAssertEqual(connection.userCacheSecret, try process.value())
    }

    func testAGatewayWhoseSecretCantBeGeneratedIsNotCreated() throws {
        let process = UserCacheSecret.ProcessSecret(random: failingOnce(status: errSecAllocate))
        let gets = Calls()
        let options = GatewayOptions(
            modelPins: ["pinned": ModelPin(project: "tinfoil-inference/pinned")],
            url: URL(string: "https://gateway.example/")!
        )
        let get: GatewaySelector.Get = { _, _ in
            _ = gets.record()
            throw TinfoilError.network("no network in this test")
        }
        XCTAssertThrowsError(try GatewayHTTPClient(options: options, get: get, verifier: { _ in FakeVerifier() }, processSecret: process)) { error in
            XCTAssertEqual(error as? SecureRandomError, SecureRandomError(status: errSecAllocate))
        }
        // A later client generates the secret.
        _ = try GatewayHTTPClient(options: options, get: get, verifier: { _ in FakeVerifier() }, processSecret: process)
        assertIsGeneratedSecret(try process.value())
        XCTAssertEqual(gets.made, 0, "Creating a gateway client fetches nothing.")
    }

    func testAnEnclaveTheCallerNamesGetsNoSecret() throws {
        let connection = try EnclaveHTTPClient.connection(
            enclave: "enclave.example",
            pin: Pin(repo: "org/repo"),
            transportMode: .tls,
            baseURL: nil,
            attestor: Attestor(verifier: FakeVerifier(), fetch: { _ in throw TinfoilError.network("no network in this test") }),
            onVerificationAttempt: nil
        )
        XCTAssertEqual(connection.userCacheSecret, "", "Only Tinfoil's routers read the secret, so none is added for another enclave.")
        // With no client secret, an eligible body is sent as written, an
        // empty or caller-set field included.
        for body in [#"{"model":"m","user_cache_secret":""}"#, #"{"model":"m","user_cache_secret":"caller"}"#, #"{"model":"m"}"#] {
            var request = URLRequest(url: URL(string: "https://enclave.example/v1/chat/completions")!)
            request.httpMethod = "POST"
            request.httpBody = Data(body.utf8)
            var headers: [String: String] = [:]
            XCTAssertEqual(UserCacheSecret.provision(request: request, headers: &headers, clientSecret: connection.userCacheSecret), Data(body.utf8), body)
        }
    }

    func testDiscoveringARouterUsesTheProcessSecret() async throws {
        // Discovery finds no router, so the fallback, Tinfoil's router, is used.
        let connection = try await EnclaveConnection.router(
            attestor: Attestor(
                verifier: FakeVerifier(),
                fetch: { _ in throw TinfoilError.network("no network in this test") },
                fetchRouterAttestation: RouterAttestationFetcher { _, _ in throw TinfoilError.network("no network in this test") }
            ),
            transportMode: .ehbp,
            baseURL: nil,
            userCacheSecret: nil,
            onVerificationAttempt: nil
        )
        XCTAssertEqual(connection.userCacheSecret, try UserCacheSecret.processSecret.value())
    }

    // MARK: - Injection

    // What a body is sent with under each root secret
    private static let derived = [
        "s1": (secret: "4shQV3YecUOjkBTv9mHCoZKy0Sz46fwuHnp5q3pgksU", salt: "sKI1BZZFVQhk6TZOce4K-8CtceVy_l4kraCsCKIy0Yc"),
        "client-level": (secret: "XgDuBfDS57rbdc35Cm4dQ4tapfnikYuzJzrnC3HicuY", salt: "9BWeOoH7k3hTgCuv22657rUFAXRW5QtKvoqh59iDSxQ"),
        "end-user-7": (secret: "T1aAirm078YkkydDp_LNSi72nr8drxC5LmwN4TIl_YE", salt: "nk7kJpQNOPIoZluPayz2e2PooDPUNiFj6YpEioGpPBI"),
    ]

    private func postRequest(path: String, body: String?) -> URLRequest {
        var request = URLRequest(url: URL(string: "https://enclave.example.com\(path)")!)
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        if let body {
            request.httpBody = Data(body.utf8)
        }
        return request
    }

    /// The body that a chat request with raw as its body is sent with under
    /// the client-level secret
    private func provisioned(_ raw: String, clientSecret: String = "s1") throws -> String {
        var headers: [String: String] = [:]
        let request = postRequest(path: "/v1/chat/completions", body: raw)
        return String(decoding: try XCTUnwrap(UserCacheSecret.provision(request: request, headers: &headers, clientSecret: clientSecret)), as: UTF8.self)
    }

    func testInjectsOnEligiblePaths() throws {
        let paths = [
            "/v1/chat/completions",
            "/v1/completions",
            "/v1/responses",
            "/api/v1/chat/completions", // proxy base URL with a path prefix
            "/chat/completions", // custom base URL without a /v1 root
        ]
        let derived = try XCTUnwrap(Self.derived["s1"])
        for path in paths {
            let raw = #"{"model":"m"}"#
            let request = postRequest(path: path, body: raw)
            var headers = ["Content-Type": "application/json", "Content-Length": String(raw.utf8.count)]

            let body = try XCTUnwrap(
                UserCacheSecret.provision(request: request, headers: &headers, clientSecret: "s1"),
                "expected a body for \(path)"
            )
            XCTAssertEqual(
                String(decoding: body, as: UTF8.self),
                #"{"model":"m","user_cache_secret":"\#(derived.secret)","cache_salt":"\#(derived.salt)"}"#,
                "expected the derived secret and salt on \(path), and not the secret itself"
            )

            // Length metadata must describe the injected bytes: the sealing
            // client frames and encrypts exactly what we hand it, so a stale
            // Content-Length would describe a body that no longer exists.
            XCTAssertEqual(headers["Content-Length"], String(body.count))
        }
    }

    func testSkipsIneligibleRequests() throws {
        // Non-allowlisted endpoints forward the body byte-identical.
        let raw = #"{"model":"m","input":"text"}"#
        var headers: [String: String] = [:]
        for path in ["/v1/embeddings", "/embeddings"] {
            let embeddings = postRequest(path: path, body: raw)
            XCTAssertEqual(
                UserCacheSecret.provision(request: embeddings, headers: &headers, clientSecret: "s1"),
                Data(raw.utf8),
                "expected no injection on \(path)"
            )
        }

        // GET with no body is forwarded as-is.
        var get = URLRequest(url: URL(string: "https://enclave.example.com/v1/models")!)
        get.httpMethod = "GET"
        XCTAssertNil(UserCacheSecret.provision(request: get, headers: &headers, clientSecret: "s1"))

        // An empty client-level secret disables injection.
        let chat = postRequest(path: "/v1/chat/completions", body: #"{"model":"m"}"#)
        XCTAssertEqual(
            UserCacheSecret.provision(request: chat, headers: &headers, clientSecret: ""),
            Data(#"{"model":"m"}"#.utf8)
        )
    }

    /// A body's own non-empty secret is its root secret: the body is sent
    /// with the values derived from it, in the caller's place and under the
    /// caller's spelling of the name.
    func testABodysSecretIsItsRootSecret() throws {
        let derived = try XCTUnwrap(Self.derived["end-user-7"])
        XCTAssertEqual(
            try provisioned(#"{"model":"m","user_cache_secret":"end-user-7"}"#, clientSecret: "client-level"),
            #"{"model":"m","user_cache_secret":"\#(derived.secret)","cache_salt":"\#(derived.salt)"}"#
        )
        XCTAssertEqual(
            try provisioned(#"{"user_cache_secre\u0074":"end-user-7","model":"m"}"#, clientSecret: "client-level"),
            #"{"user_cache_secre\u0074":"\#(derived.secret)","model":"m","cache_salt":"\#(derived.salt)"}"#
        )
    }

    /// A caller's secret that is empty or no string, and a caller's salt,
    /// are replaced by the values derived from the client-level secret.
    func testReplacesWhatTheCallerSetOtherwise() throws {
        let derived = try XCTUnwrap(Self.derived["client-level"])
        let cases = [
            (
                #"{"large":9007199254740993,"user_cache_secret":"","nested":{"value":1}}  "#,
                #"{"large":9007199254740993,"user_cache_secret":"\#(derived.secret)","nested":{"value":1},"cache_salt":"\#(derived.salt)"}"#
            ),
            (
                #"{"user_cache_secret":7,"cache_salt":"a caller's"}"#,
                #"{"user_cache_secret":"\#(derived.secret)","cache_salt":"\#(derived.salt)"}"#
            ),
            (
                #"{"user_cache_secre\u0074":""}"#,
                #"{"user_cache_secre\u0074":"\#(derived.secret)","cache_salt":"\#(derived.salt)"}"#
            ),
        ]
        for (raw, expected) in cases {
            let request = postRequest(path: "/v1/chat/completions", body: raw)
            var headers = ["Content-Length": String(raw.utf8.count)]
            let body = try XCTUnwrap(
                UserCacheSecret.provision(request: request, headers: &headers, clientSecret: "client-level")
            )

            XCTAssertEqual(String(decoding: body, as: UTF8.self), expected)
            XCTAssertEqual(headers["Content-Length"], String(body.count))
        }
    }

    func testDuplicateDecodedExistingFieldsForwardedUntouched() {
        let keys = [
            #""user_cache_secret""#,
            #""user_cache_secre\u0074""#,
        ]
        let values = [
            #""""#,
            #""per-request""#,
        ]

        for firstKey in keys {
            for secondKey in keys {
                for firstValue in values {
                    for secondValue in values {
                        let raw = """
                        {"large":9007199254740993,\(firstKey):\(firstValue),\(secondKey):\(secondValue)}
                        """
                        let request = postRequest(path: "/v1/chat/completions", body: raw)
                        var headers = ["Content-Length": String(raw.utf8.count)]

                        XCTAssertEqual(
                            UserCacheSecret.provision(
                                request: request,
                                headers: &headers,
                                clientSecret: "client-level"
                            ),
                            Data(raw.utf8),
                            "duplicate decoded fields must not trigger an ambiguous rewrite: \(raw)"
                        )
                        XCTAssertEqual(headers["Content-Length"], String(raw.utf8.count))
                    }
                }
            }
        }
    }

    func testNonObjectBodiesForwardedUntouched() {
        // The trailing '}' / ']' cases matter: a parser that stops at the
        // first complete object would re-serialize the body with the trailing
        // bytes silently dropped, turning a request the server rejects into
        // one it accepts.
        let bodies = [
            "not json",
            "[1,2,3]",
            "null",
            #"{"model":"m"} trailing"#,
            #"{"model":"m"}}"#,
            #"{"model":"m"}]"#,
            #"{"model":"m"}} garbage"#,
            // Malformed variants the structural scan must reject too.
            "{",
            #"{"a":}"#,
            #"{"a":1,}"#,
            #"{"a" "b"}"#,
            #"{"a":01}"#,
            #"{"a":truey}"#,
            #"{"a":"unterminated"#,
        ]
        for raw in bodies {
            let request = postRequest(path: "/v1/chat/completions", body: raw)
            var headers: [String: String] = [:]
            XCTAssertEqual(
                UserCacheSecret.provision(request: request, headers: &headers, clientSecret: "s1"),
                Data(raw.utf8),
                "bodies the router-side schema would reject must be forwarded untouched: \(raw)"
            )
        }
    }

    func testInvalidUTF8BodyForwardedUntouched() {
        let raw = Data([0x7B, 0x22, 0x78, 0x22, 0x3A, 0x22, 0xFF, 0x22, 0x7D])
        var request = URLRequest(url: URL(string: "https://enclave.example.com/v1/chat/completions")!)
        request.httpMethod = "POST"
        request.httpBody = raw
        var headers: [String: String] = [:]

        XCTAssertEqual(
            UserCacheSecret.provision(request: request, headers: &headers, clientSecret: "s1"),
            raw
        )
    }

    func testAllowsTrailingWhitespace() throws {
        // Trailing whitespace is not trailing data: strict JSON parsers
        // accept it, so the injection must too — clients routinely end
        // bodies with \n.
        let derived = try XCTUnwrap(Self.derived["s1"])
        XCTAssertEqual(
            try provisioned("{\"model\":\"m\"}\n\t "),
            #"{"model":"m","user_cache_secret":"\#(derived.secret)","cache_salt":"\#(derived.salt)"}"#
        )
    }

    func testPreservesNumberPrecision() throws {
        // 2^53+1 is not representable as a Double; a decode/re-encode cycle
        // that goes through floating point would corrupt it.
        let text = try provisioned(#"{"model":"m","seed":9007199254740993,"ratio":1.50e0}"#)
        XCTAssertTrue(text.hasPrefix(#"{"model":"m","seed":9007199254740993,"ratio":1.50e0,"user_cache_secret":""#), "numbers must survive injection as written: \(text)")
    }

    func testInjectsIntoEmptyObject() throws {
        let derived = try XCTUnwrap(Self.derived["s1"])
        XCTAssertEqual(try provisioned("{}"), #"{"user_cache_secret":"\#(derived.secret)","cache_salt":"\#(derived.salt)"}"#)
    }

    func testUnsupportedJSONForwardedUntouched() {
        let depth = 600
        let bodies = [
            #"{"model":"m","x":1e999}"#,
            #"{"model":"m","a":"#
                + String(repeating: #"{"n":"#, count: depth)
                + "1"
                + String(repeating: "}", count: depth)
                + "}",
        ]
        for raw in bodies {
            let request = postRequest(path: "/v1/chat/completions", body: raw)
            var headers: [String: String] = [:]
            XCTAssertEqual(
                UserCacheSecret.provision(request: request, headers: &headers, clientSecret: "s1"),
                Data(raw.utf8)
            )
        }
    }

    func testBracesInsideStringsDoNotConfuseInjection() throws {
        let raw = #"{"a":"} \" { not the end","b":[1,2]}"#
        let derived = try XCTUnwrap(Self.derived["s1"])
        XCTAssertEqual(try provisioned(raw), String(raw.dropLast()) + #","user_cache_secret":"\#(derived.secret)","cache_salt":"\#(derived.salt)"}"#)
    }

    // MARK: - End to end through the real client machinery

    /// Drives the real Client client (OpenAI SDK -> EHBP session) against
    /// a local server holding the matching HPKE private key, pinning that the
    /// values derived from the client-level secret ride inside the sealed
    /// body exactly as the SDK builds it — and that a per-request field set
    /// via `ChatQuery.extraBody` wins over the client-level secret.
    func testEndToEndThroughTinfoilClient() async throws {
        let privateKey = Curve25519.KeyAgreement.PrivateKey()
        let server = LocalTestServer()
        server.responseBody = {
            // A zero-length chunk: enough for EHBP response framing; the
            // OpenAI decode then fails, which the test tolerates.
            var data = Data()
            var length = UInt32(0).bigEndian
            data.append(Data(bytes: &length, count: 4))
            return data
        }()
        try server.start()
        defer { server.stop() }

        let client = try SealedClient(
            apiKey: "test-api-key",
            baseURL: server.baseURL,
            enclaveURL: server.baseURL,
            hpkePublicKeyHex: privateKey.publicKey.rawRepresentation.hexString,
            userCacheSecret: "client-level"
        )

        // The secret derived from the client-level one arrives inside the
        // encrypted body.
        let query = ChatQuery(
            messages: [.user(.init(content: .string("hi")))],
            model: "m"
        )
        do { _ = try await client.chats(query: query) } catch {
            // Expected: the mock response is not a valid chat completion.
        }
        try await Task.sleep(nanoseconds: 100_000_000)

        var body = try decryptedRequestBody(from: server, privateKey: privateKey)
        var object = try XCTUnwrap(JSONSerialization.jsonObject(with: body) as? [String: Any])
        let clientLevel = try XCTUnwrap(Self.derived["client-level"])
        XCTAssertEqual(server.requestStore.lastRequest?.path, "/v1/chat/completions")
        XCTAssertEqual(object[UserCacheSecret.bodyField] as? String, clientLevel.secret)
        XCTAssertEqual(object[UserCacheSecret.saltField] as? String, clientLevel.salt)
        XCTAssertEqual(object["model"] as? String, "m")

        // The streaming session seals the same injected body.
        server.requestStore.clear()
        let streamQuery = ChatQuery(
            messages: [.user(.init(content: .string("hi")))],
            model: "m",
            stream: true
        )
        do {
            for try await _ in client.chatsStream(query: streamQuery) {}
        } catch {
            // Expected: the mock response carries no usable chunks.
        }
        try await Task.sleep(nanoseconds: 100_000_000)

        body = try decryptedRequestBody(from: server, privateKey: privateKey)
        object = try XCTUnwrap(JSONSerialization.jsonObject(with: body) as? [String: Any])
        XCTAssertEqual(object[UserCacheSecret.bodyField] as? String, clientLevel.secret)

        // A per-request field set through the public API wins over the
        // client-level secret.
        server.requestStore.clear()
        let overrideQuery = ChatQuery(
            messages: [.user(.init(content: .string("hi")))],
            model: "m",
            extraBody: [UserCacheSecret.bodyField: .string("end-user-7")]
        )
        do { _ = try await client.chats(query: overrideQuery) } catch {
            // Expected: the mock response is not a valid chat completion.
        }
        try await Task.sleep(nanoseconds: 100_000_000)

        body = try decryptedRequestBody(from: server, privateKey: privateKey)
        object = try XCTUnwrap(JSONSerialization.jsonObject(with: body) as? [String: Any])
        XCTAssertEqual(
            object[UserCacheSecret.bodyField] as? String,
            Self.derived["end-user-7"]?.secret,
            "a per-request field must win over the client-level secret"
        )
    }

    /// Decrypts the last captured EHBP request body with the server's HPKE
    /// private key, proving the injected field sits inside the sealed body.
    private func decryptedRequestBody(
        from server: LocalTestServer,
        privateKey: Curve25519.KeyAgreement.PrivateKey
    ) throws -> Data {
        let request = try XCTUnwrap(server.requestStore.lastRequest, "no request was captured")
        let encapsulatedHex = try XCTUnwrap(
            request.headers[EHBPProtocol.encapsulatedKeyHeader],
            "request must carry the EHBP encapsulated key"
        )
        let encapsulatedKey = try XCTUnwrap(Data(hexString: encapsulatedHex))
        let framed = [UInt8](try XCTUnwrap(request.body, "no request body was captured"))

        // Request framing: LEN (4 bytes big-endian) || ciphertext.
        XCTAssertGreaterThan(framed.count, 4)
        let length = Int(framed[0]) << 24 | Int(framed[1]) << 16 | Int(framed[2]) << 8 | Int(framed[3])
        XCTAssertEqual(framed.count, 4 + length, "body must be a single framed chunk")
        let ciphertext = Data(framed[4...])

        var recipient = try HPKE.Recipient(
            privateKey: privateKey,
            ciphersuite: HPKE.Ciphersuite(kem: .Curve25519_HKDF_SHA256, kdf: .HKDF_SHA256, aead: .AES_GCM_256),
            info: Data(EHBPConstants.hpkeRequestInfo.utf8),
            encapsulatedKey: encapsulatedKey
        )
        return try recipient.open(ciphertext)
    }
}
