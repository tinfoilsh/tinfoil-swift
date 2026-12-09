import XCTest
import CryptoKit
import Foundation
import EHBP
@testable import Tinfoil

#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

/// The two HPKE key formats of an `hpke` crypto material item: each is
/// sealed with the KEM that it names, an unknown one fails under either
/// transport, a hybrid key is checked for FIPS 203 before anything is sealed
/// to it, and a platform without MLKEM768-X25519 fails only an EHBP request.
final class HybridHPKETests: XCTestCase {
    private var server: LocalTestServer!

    override func setUp() async throws {
        try await super.setUp()
        server = LocalTestServer()
        try server.start()
    }

    override func tearDown() async throws {
        server.stop()
        server = nil
        try await super.tearDown()
    }

    // MARK: - Helpers

    private func connection(_ verdict: String, transportMode: TransportMode, baseURL: URL? = nil) throws -> (FakeNetwork, EnclaveConnection) {
        let network = FakeNetwork { url, _ in FakeNetwork.document(verdict, for: url) }
        let attestor = Attestor(verifier: FakeVerifier(), fetch: { try network.fetch($0) }, retryDelay: 0)
        let connection = try EnclaveConnection(
            handle: EnclaveHandle(
                enclave: "enclave.example",
                pin: Pin(repo: "org/repo"),
                attestationRelay: nil,
                attestor: attestor,
                requiresHPKEKey: transportMode == .ehbp
            ),
            transportMode: transportMode,
            baseURL: baseURL,
            userCacheSecret: ""
        )
        return (network, connection)
    }

    private func post(_ path: String = "/v1/chat/completions") -> URLRequest {
        var request = URLRequest(url: URL(string: "\(server.baseURL)\(path)")!)
        request.httpMethod = "POST"
        request.httpBody = Data(#"{"model":"m"}"#.utf8)
        return request
    }

    /// The session that seals to the key of report, as a verified client's does
    private func session(for report: VerificationReport, sealsMLKEM768X25519: Bool = true, refreshes: AsyncRefreshCounter? = nil) throws -> EHBPURLSession {
        let state = EHBPVerifiedState(
            endpoint: try EHBPVerifiedEndpoint(enclaveURL: server.baseURL, verification: report, sealsMLKEM768X25519: sealsMLKEM768X25519),
            refresh: { stale in
                await refreshes?.increment()
                return stale
            },
            sealsMLKEM768X25519: sealsMLKEM768X25519
        )
        return EHBPURLSession(baseURL: server.baseURL, verifiedState: state)
    }

    /// The encapsulated key that the request carries
    private func encapsulatedKey(of request: CapturedHTTPRequest?) throws -> Data {
        try XCTUnwrap(request?.headers[EHBPProtocol.encapsulatedKeyHeader].flatMap(Data.init(hexString:)))
    }

    /// The body that a server holding exporter's secret sends: plaintext in
    /// one sealed chunk
    private func sealedResponse(_ plaintext: Data, exportedSecret: Data, requestEnc: Data) throws -> Data {
        let material = try deriveResponseKeys(
            exportedSecret: exportedSecret,
            requestEnc: requestEnc,
            responseNonce: try XCTUnwrap(Data(hexString: server.responseNonce))
        )
        let ciphertext = try encryptChunk(keyMaterial: material, seq: 0, plaintext: plaintext)
        var length = UInt32(ciphertext.count).bigEndian
        return Data(bytes: &length, count: EHBPConstants.responseLengthPrefixBytes) + ciphertext
    }

    /// Serves `/.well-known/hpke-keys` with an X25519 key config, as an
    /// enclave in the transition advertises one, and answers every other
    /// request through answer
    /// - Parameter hybridConfig: A MLKEM768-X25519 key that discovery also
    ///   lists, after the X25519 one
    private func serveDiscoveryAnd(hybridConfig: Data? = nil, _ answer: @escaping (CapturedHTTPRequest) -> LocalTestServer.Response) {
        let x25519 = Curve25519.KeyAgreement.PrivateKey().publicKey.rawRepresentation
        let suite = Data([0x00, 0x04, 0x00, 0x01, 0x00, 0x02])
        var config = Data([0x00, 0x00, 0x20]) + x25519 + suite
        if let hybridConfig {
            config += Data([0x00, 0x64, 0x7a]) + hybridConfig + suite
        }
        server.responseHandler = { request in
            if request.path == EHBPProtocol.keysPath {
                return .init(statusCode: 200, contentType: EHBPProtocol.keysMediaType, body: config, includeNonce: false)
            }
            return answer(request)
        }
    }

    /// Answers every request, other than EHBP key discovery, with reply
    /// sealed under the HPKE context that open derives from the request's
    /// encapsulated key, or with a 400 when open fails
    private func answerSealed(_ reply: Data, discoveredHybridKey: Data? = nil, open: @escaping (Data) throws -> Data) {
        serveDiscoveryAnd(hybridConfig: discoveredHybridKey) { request in
            guard let enc = request.headers[EHBPProtocol.encapsulatedKeyHeader].flatMap(Data.init(hexString:)),
                  let secret = try? open(enc),
                  let body = try? self.sealedResponse(reply, exportedSecret: secret, requestEnc: enc) else {
                return .init(statusCode: 400, contentType: "text/plain", body: Data("not sealed to the expected key".utf8), includeNonce: false)
            }
            return .init(statusCode: 200, contentType: "application/json", body: body, includeNonce: true)
        }
    }

    /// The exported secret of a request that is sealed to key with X25519
    private static func x25519Secret(_ key: Curve25519.KeyAgreement.PrivateKey, enc: Data) throws -> Data {
        let recipient = try HPKE.Recipient(
            privateKey: key,
            ciphersuite: .init(kem: .Curve25519_HKDF_SHA256, kdf: .HKDF_SHA256, aead: .AES_GCM_256),
            info: Data(EHBPConstants.hpkeRequestInfo.utf8),
            encapsulatedKey: enc
        )
        return try recipient.exportSecret(
            context: Data(EHBPConstants.exportLabel.utf8), outputByteCount: EHBPConstants.exportLength
        ).withUnsafeBytes { Data($0) }
    }

    /// The exported secret of a request that is sealed to key with
    /// MLKEM768-X25519
    @available(macOS 26, iOS 26, tvOS 26, watchOS 26, visionOS 26, *)
    private static func hybridSecret(_ key: XWingMLKEM768X25519.PrivateKey, enc: Data) throws -> Data {
        let recipient = try HPKE.Recipient(
            privateKey: key,
            ciphersuite: .init(kem: .XWingMLKEM768X25519, kdf: .HKDF_SHA256, aead: .AES_GCM_256),
            info: Data(EHBPConstants.hpkeRequestInfo.utf8),
            encapsulatedKey: enc
        )
        return try recipient.exportSecret(
            context: Data(EHBPConstants.exportLabel.utf8), outputByteCount: EHBPConstants.exportLength
        ).withUnsafeBytes { Data($0) }
    }

    // MARK: - The hpke-pq item

    func testBothItemsSealToTheHPKEPQKeyAndTheResponseDecrypts() async throws {
        guard #available(macOS 26, iOS 26, tvOS 26, watchOS 26, visionOS 26, *) else {
            throw XCTSkip("MLKEM768-X25519 needs macOS or iOS 26")
        }
        let x25519 = Curve25519.KeyAgreement.PrivateKey()
        let hybrid = try XWingMLKEM768X25519.PrivateKey()
        let reply = Data(#"{"ok":"pq"}"#.utf8)
        // Only the hybrid key opens the request; discovery offers X25519.
        answerSealed(reply) { try Self.hybridSecret(hybrid, enc: $0) }
        let report = VerificationReport.stub(
            hpkePublicKey: x25519.publicKey.rawRepresentation.hexString,
            hpkePQPublicKey: hybrid.publicKey.rawRepresentation.hexString
        )
        XCTAssertEqual(report.verifiedFacts?.hpkePQPublicKey, hybrid.publicKey.rawRepresentation.hexString)

        let (data, response) = try await session(for: report).data(for: post(), delegate: nil)

        XCTAssertEqual((response as? HTTPURLResponse)?.statusCode, 200)
        XCTAssertEqual(data, reply, "The response sealed under the hpke-pq key decrypts.")
        let requests = server.requestStore.requests
        XCTAssertEqual(requests.map(\.path), ["/v1/chat/completions"], "EHBP key discovery is not consulted.")
        XCTAssertEqual(try encapsulatedKey(of: requests.first).count, 1120, "Sealed with MLKEM768-X25519, kem_id 0x647a.")
    }

    func testBothItemsWithoutMLKEM768X25519SealToTheHPKEKeyAndTheResponseDecrypts() async throws {
        let x25519 = Curve25519.KeyAgreement.PrivateKey()
        let reply = Data(#"{"ok":"x25519"}"#.utf8)
        answerSealed(reply) { try Self.x25519Secret(x25519, enc: $0) }
        let report = VerificationReport.stub(
            hpkePublicKey: x25519.publicKey.rawRepresentation.hexString,
            hpkePQPublicKey: VerificationReport.stubHybridHPKEKey
        )
        let refreshes = AsyncRefreshCounter()

        let (data, response) = try await session(for: report, sealsMLKEM768X25519: false, refreshes: refreshes)
            .data(for: post(), delegate: nil)

        XCTAssertEqual((response as? HTTPURLResponse)?.statusCode, 200)
        XCTAssertEqual(data, reply, "The response sealed under the hpke key decrypts.")
        let requests = server.requestStore.requests
        XCTAssertEqual(requests.map(\.path), ["/v1/chat/completions"], "EHBP key discovery is not consulted.")
        XCTAssertEqual(try encapsulatedKey(of: requests.first).count, 32, "Sealed with DHKEM(X25519), kem_id 0x0020.")
        let refreshCount = await refreshes.value
        XCTAssertEqual(refreshCount, 0)
    }

    func testAnHPKEPQItemInAnotherFormatFailsUnderEitherTransport() async throws {
        for verdict in ["hpke-pq-x25519", "hpke-pq-unknown"] {
            for transportMode in [TransportMode.tls, .ehbp] {
                let (_, connection) = try connection(verdict, transportMode: transportMode)
                do {
                    _ = try await connection.ensureUsable()
                    XCTFail("\(verdict) must fail under \(transportMode)")
                } catch TinfoilError.attestationError(let failure) {
                    XCTAssertTrue(failure.message.contains("hpke-pq"), failure.message)
                }
            }
        }
    }

    /// Without an hpke item, EHBP has no key to seal to, even with an
    /// hpke-pq item, while the TLS transport still accepts the document.
    func testADocumentWithoutAnHPKEItemFailsOnlyUnderEHBP() async throws {
        for verdict in ["tls-only", "hpke-pq-only"] {
            let (_, tls) = try connection(verdict, transportMode: .tls)
            _ = try await tls.ensureUsable()

            let (_, ehbp) = try connection(verdict, transportMode: .ehbp)
            do {
                _ = try await ehbp.ensureUsable()
                XCTFail("\(verdict): EHBP must not be offered without an hpke item")
            } catch TinfoilError.attestationError(let failure) {
                XCTAssertTrue(failure.message.contains("no HPKE public key"), failure.message)
            }
        }
        let pqOnly = VerifiedFacts.stub(hpkePublicKey: "", hpkePQPublicKey: VerificationReport.stubHybridHPKEKey)
        XCTAssertThrowsError(try pqOnly.ehbpPublicKey(sealsMLKEM768X25519: true), "The hpke-pq key alone is not sealed to.")
    }

    func testAnHPKEPQKeyThatFailsTheMLKEMCheckDoesntFallBackToTheHPKEKey() async throws {
        let facts = VerifiedFacts.stub(hpkePQPublicKey: VerificationReport.stubInvalidHybridHPKEKey)
        XCTAssertThrowsError(try facts.ehbpPublicKey(sealsMLKEM768X25519: true), "The hpke key is not used in its place.") { error in
            guard case TinfoilError.attestationError(let failure) = error else {
                return XCTFail("expected an attestation error, got \(error)")
            }
            XCTAssertTrue(failure.message.contains("hpke-pq") && failure.message.contains("FIPS 203"), failure.message)
        }
        XCTAssertEqual(try facts.ehbpPublicKey(sealsMLKEM768X25519: false), Data(hexString: VerificationReport.stubHPKEKey),
                       "Without MLKEM768-X25519 the hpke-pq key isn't used, so it isn't checked.")
    }

    func testDiscoveryThatListsAnotherHybridKeyIsNotConsulted() async throws {
        guard #available(macOS 26, iOS 26, tvOS 26, watchOS 26, visionOS 26, *) else {
            throw XCTSkip("MLKEM768-X25519 needs macOS or iOS 26")
        }
        let attested = try XWingMLKEM768X25519.PrivateKey()
        let discovered = try XWingMLKEM768X25519.PrivateKey().publicKey.rawRepresentation
        let reply = Data(#"{"ok":"attested"}"#.utf8)
        // Discovery lists X25519 first and then a hybrid key that the
        // attestation doesn't endorse; only the attested key opens the request.
        answerSealed(reply, discoveredHybridKey: discovered) { try Self.hybridSecret(attested, enc: $0) }
        let report = VerificationReport.stub(
            hpkePublicKey: Curve25519.KeyAgreement.PrivateKey().publicKey.rawRepresentation.hexString,
            hpkePQPublicKey: attested.publicKey.rawRepresentation.hexString
        )

        let (data, _) = try await session(for: report).data(for: post(), delegate: nil)

        XCTAssertEqual(data, reply, "Sealed to the attested hpke-pq key.")
        XCTAssertEqual(server.requestStore.requests.map(\.path), ["/v1/chat/completions"], "EHBP key discovery is not consulted.")
    }

    /// No failure of a request sealed to the hpke-pq key leads to sealing to
    /// the hpke key: not a key rejection, after which the enclave is
    /// verified again and the request replayed, not an error status, and
    /// not a response that doesn't decrypt.
    func testAFailedRequestSealedToTheHPKEPQKeyIsNeverSealedToTheHPKEKey() async throws {
        guard HPKEKeyFormat.platformSupportsMLKEM768X25519 else {
            throw XCTSkip("MLKEM768-X25519 needs macOS or iOS 26")
        }
        let failures: [(String, LocalTestServer.Response)] = [
            ("a key rejection", .init(
                statusCode: 422, contentType: EHBPProtocol.problemJSONMediaType,
                body: Data(#"{"type":"urn:ietf:params:ehbp:error:key-config","title":"stale key"}"#.utf8), includeNonce: false
            )),
            ("an error status", .init(statusCode: 400, contentType: "text/plain", body: Data("bad request".utf8), includeNonce: false)),
            ("a response that doesn't decrypt", .init(statusCode: 200, contentType: "application/json", body: Data(repeating: 0x01, count: 64), includeNonce: true)),
        ]
        for (failure, response) in failures {
            server.requestStore.clear()
            // Every request that carries a hybrid encapsulated key fails;
            // one sealed to the X25519 key would succeed.
            serveDiscoveryAnd { request in
                let enc = request.headers[EHBPProtocol.encapsulatedKeyHeader].flatMap(Data.init(hexString:))
                return enc?.count == EHBPConstants.requestEncLengthMLKEM768X25519
                    ? response
                    : .init(statusCode: 200, contentType: "application/json", body: Data("{}".utf8), includeNonce: false)
            }
            let dualStack = { (seed: UInt8) in
                VerificationReport.stub(
                    hpkePublicKey: VerificationReport.stubHPKEKey,
                    hpkePQPublicKey: String(repeating: "00", count: 1184) + String(repeating: String(format: "%02x", seed), count: 32)
                )
            }
            let refreshes = AsyncRefreshCounter()
            let state = EHBPVerifiedState(
                endpoint: try EHBPVerifiedEndpoint(enclaveURL: server.baseURL, verification: dualStack(1), sealsMLKEM768X25519: true),
                // Re-verification returns a new document with both items,
                // to which the same rule applies.
                refresh: { _ in
                    await refreshes.increment()
                    return try EHBPVerifiedEndpoint(enclaveURL: self.server.baseURL, verification: dualStack(2), sealsMLKEM768X25519: true)
                },
                sealsMLKEM768X25519: true
            )

            var succeeded = false
            do {
                let (_, received) = try await EHBPURLSession(baseURL: server.baseURL, verifiedState: state).data(for: post(), delegate: nil)
                succeeded = (received as? HTTPURLResponse)?.statusCode == 200
            } catch {}

            XCTAssertFalse(succeeded, "\(failure): the request fails.")
            let requests = server.requestStore.requests
            XCTAssertFalse(requests.isEmpty, failure)
            for request in requests {
                XCTAssertEqual(try encapsulatedKey(of: request).count, EHBPConstants.requestEncLengthMLKEM768X25519,
                               "\(failure): every attempt is sealed to the hpke-pq key, none with kem_id 0x0020.")
            }
            let refreshCount = await refreshes.value
            if failure == "a key rejection" {
                XCTAssertEqual(requests.count, 2, "The request is replayed once after re-verification.")
                XCTAssertEqual(refreshCount, 1)
            } else {
                XCTAssertEqual(requests.count, 1, failure)
            }
        }
    }

    /// A response to a request that is sealed to the hpke-pq key and that
    /// fails EHBP's authentication is an attestation error on every path, as
    /// one sealed to the hpke key is. It is neither replayed nor verified
    /// again, and nothing is sealed to the hpke key.
    func testAForgedResponseToAnHPKEPQSealedRequestIsAnAttestationError() async throws {
        guard #available(macOS 26, iOS 26, tvOS 26, watchOS 26, visionOS 26, *) else {
            throw XCTSkip("MLKEM768-X25519 needs macOS or iOS 26")
        }
        let attested = try XWingMLKEM768X25519.PrivateKey()
        serveDiscoveryAnd { request in
            guard let enc = request.headers[EHBPProtocol.encapsulatedKeyHeader].flatMap(Data.init(hexString:)),
                  let secret = try? Self.hybridSecret(attested, enc: enc),
                  var body = try? self.sealedResponse(Data("{}".utf8), exportedSecret: secret, requestEnc: enc) else {
                return .init(statusCode: 200, contentType: "application/json", body: Data("{}".utf8), includeNonce: false)
            }
            body[body.index(before: body.endIndex)] ^= 0x01
            return .init(statusCode: 200, contentType: "application/json", body: body, includeNonce: true)
        }
        let report = VerificationReport.stub(
            hpkePublicKey: VerificationReport.stubHPKEKey,
            hpkePQPublicKey: attested.publicKey.rawRepresentation.hexString
        )
        let paths: [(String, (EHBPURLSession) async throws -> Void)] = [
            ("data(for:)", { session in _ = try await session.data(for: self.post(), delegate: nil) }),
            ("recoverableBytes(for:)", { session in _ = try await session.recoverableBytes(for: self.post()) }),
        ]
        for (path, send) in paths {
            server.requestStore.clear()
            let refreshes = AsyncRefreshCounter()
            do {
                try await send(try session(for: report, refreshes: refreshes))
                XCTFail("\(path): a forged response should fail")
            } catch TinfoilError.attestationError(let failure) {
                XCTAssertTrue(failure.message.contains("AEAD_DECRYPT_FAILED"), "\(path): \(failure.message)")
            } catch {
                XCTFail("\(path): expected an attestation error, got \(error)")
            }
            let requests = server.requestStore.requests
            XCTAssertEqual(requests.count, 1, "\(path): the request isn't replayed.")
            XCTAssertEqual(try encapsulatedKey(of: requests.first).count, EHBPConstants.requestEncLengthMLKEM768X25519,
                           "\(path): the request is sealed to the hpke-pq key.")
            let refreshCount = await refreshes.value
            XCTAssertEqual(refreshCount, 0, "\(path): the enclave isn't verified again.")
        }
    }

    func testBothItemsVerifyUnderEitherTransport() async throws {
        for transportMode in [TransportMode.tls, .ehbp] {
            let (_, connection) = try connection("hpke-pq", transportMode: transportMode)
            let verified = try await connection.ensureUsable()
            XCTAssertEqual(verified.verifiedFacts?.hpkePQPublicKey, VerificationReport.stubHybridHPKEKey)
            XCTAssertEqual(verified.verifiedFacts?.cryptoMaterial.map(\.id), ["tls", "hpke", "hpke-pq"])
        }
    }

    // MARK: - Sealing with the format's KEM

    func testAnX25519ItemIsSealedWithDHKEMX25519() async throws {
        let key = Curve25519.KeyAgreement.PrivateKey()
        server.sealingKey = key
        let report = VerificationReport.stub(hpkePublicKey: key.publicKey.rawRepresentation.hexString)
        XCTAssertEqual(report.verifiedFacts?.hpkePublicKeyFormat, VerifiedFacts.CryptoMaterial.x25519HPKEFormat)

        let (_, response) = try await session(for: report).data(for: post(), delegate: nil)

        XCTAssertEqual((response as? HTTPURLResponse)?.statusCode, 200)
        let enc = try encapsulatedKey(of: server.requestStore.lastRequest)
        XCTAssertEqual(enc.count, 32, "DHKEM(X25519) (kem_id 0x0020) has a 32-byte encapsulated key.")
        // Only the X25519 recipient opens the body, so it was sealed with 0x0020.
        let body = try XCTUnwrap(server.requestStore.lastRequest?.body)
        let recipient = try HPKE.Recipient(
            privateKey: key,
            ciphersuite: .init(kem: .Curve25519_HKDF_SHA256, kdf: .HKDF_SHA256, aead: .AES_GCM_256),
            info: Data(EHBPConstants.hpkeRequestInfo.utf8),
            encapsulatedKey: enc
        )
        var recipientCopy = recipient
        XCTAssertEqual(try recipientCopy.open(body.dropFirst(4)), Data(#"{"model":"m"}"#.utf8))
    }

    func testAHybridItemIsSealedWithMLKEM768X25519AndItsResponseDecrypts() async throws {
        guard #available(macOS 26, iOS 26, tvOS 26, watchOS 26, visionOS 26, *) else {
            throw XCTSkip("MLKEM768-X25519 needs macOS or iOS 26")
        }
        let key = try XWingMLKEM768X25519.PrivateKey()
        let reply = Data(#"{"ok":true}"#.utf8)
        // The enclave also advertises an X25519 key in EHBP key discovery,
        // which the client must not consult: the attested item decides.
        answerSealed(reply) { try Self.hybridSecret(key, enc: $0) }
        let report = VerificationReport.stub(hpkePublicKey: key.publicKey.rawRepresentation.hexString)
        XCTAssertEqual(report.verifiedFacts?.hpkePublicKeyFormat, VerifiedFacts.CryptoMaterial.mlkem768X25519HPKEFormat)

        let (data, response) = try await session(for: report).data(for: post(), delegate: nil)

        XCTAssertEqual((response as? HTTPURLResponse)?.statusCode, 200)
        XCTAssertEqual(data, reply, "The response sealed under the hybrid key decrypts.")
        let requests = server.requestStore.requests
        XCTAssertEqual(requests.map(\.path), ["/v1/chat/completions"], "EHBP key discovery is not consulted.")
        XCTAssertEqual(try encapsulatedKey(of: requests.first).count, 1120, "MLKEM768-X25519 (kem_id 0x647a) has a 1120-byte encapsulated key.")
    }

    // MARK: - Platforms without MLKEM768-X25519

    func testAHybridKeyOnAPlatformWithoutMLKEM768X25519FailsOnlyTheEHBPRequest() async throws {
        let report = VerificationReport.stub(hpkePublicKey: VerificationReport.stubHybridHPKEKey)
        let refreshes = AsyncRefreshCounter()

        do {
            _ = try await session(for: report, sealsMLKEM768X25519: false, refreshes: refreshes).data(for: post(), delegate: nil)
            XCTFail("a request sealed to a hybrid key must fail where the platform lacks MLKEM768-X25519")
        } catch TinfoilError.configurationError(let failure) {
            XCTAssertTrue(failure.message.contains("MLKEM768-X25519"), failure.message)
        }
        XCTAssertTrue(server.requestStore.requests.isEmpty, "Nothing is sent.")
        let refreshCount = await refreshes.value
        XCTAssertEqual(refreshCount, 0, "The enclave isn't verified again.")
    }

    func testAHybridItemVerifiesUnderEitherTransport() async throws {
        let (tlsNetwork, tls) = try connection("hpke-hybrid", transportMode: .tls)
        let verified = try await tls.ensureUsable()
        XCTAssertEqual(verified.verifiedFacts?.hpkePublicKey, VerificationReport.stubHybridHPKEKey)
        XCTAssertEqual(verified.verifiedFacts?.hpkePublicKeyFormat, VerifiedFacts.CryptoMaterial.mlkem768X25519HPKEFormat)
        XCTAssertEqual(tlsNetwork.urls.count, 1)

        // Whether the platform can seal to it or not, the document verifies
        // for EHBP; only a request sealed to the key can fail.
        let (_, ehbp) = try connection("hpke-hybrid", transportMode: .ehbp)
        _ = try await ehbp.ensureUsable()
    }

    // MARK: - Rejected items

    func testAnHPKEItemInAnUnknownFormatFailsUnderEitherTransport() async throws {
        for transportMode in [TransportMode.tls, .ehbp] {
            let (_, connection) = try connection("hpke-unknown", transportMode: transportMode)
            do {
                _ = try await connection.ensureUsable()
                XCTFail("an hpke item in an unknown format must fail under \(transportMode)")
            } catch TinfoilError.attestationError(let failure) {
                XCTAssertTrue(failure.message.contains("unknown format"), failure.message)
            }
        }
    }

    /// A hybrid hpke key, or an hpke-pq key where the platform would seal
    /// to it, that fails the ML-KEM check fails, and nothing is sent to
    /// either key
    func testAHybridKeyThatFailsTheMLKEMCheckFailsAndNothingIsSent() async throws {
        let verdicts = ["hpke-bad-mlkem"] + (HPKEKeyFormat.platformSupportsMLKEM768X25519 ? ["hpke-pq-bad-mlkem"] : [])
        for verdict in verdicts {
            let (network, connection) = try connection(verdict, transportMode: .ehbp, baseURL: URL(string: server.baseURL)!)
            do {
                _ = try await connection.data(for: post())
                XCTFail("\(verdict): a hybrid key that fails the ML-KEM check must not be sealed to")
            } catch TinfoilError.attestationError(let failure) {
                XCTAssertTrue(failure.message.contains("FIPS 203"), failure.message)
            }
            XCTAssertFalse(network.urls.isEmpty, "\(verdict): the enclave was verified.")
            XCTAssertTrue(server.requestStore.requests.isEmpty, "\(verdict): nothing is sent.")
        }
    }

    // MARK: - The item's checks

    func testTheHPKEItemIsCheckedForItsFormatsSize() {
        let x25519 = VerifiedFacts.CryptoMaterial.x25519HPKEFormat
        let hybrid = VerifiedFacts.CryptoMaterial.mlkem768X25519HPKEFormat
        let rejected: [(String, String)] = [
            (x25519, String(repeating: "42", count: 31)),
            (x25519, String(repeating: "42", count: 33)),
            (x25519, VerificationReport.stubHybridHPKEKey),
            (hybrid, String(repeating: "00", count: 1215)),
            (hybrid, VerificationReport.stubHPKEKey),
            (x25519, "not hex"),
        ]
        for (format, data) in rejected {
            let facts = VerifiedFacts.stub(hpkePublicKey: data, hpkePublicKeyFormat: format)
            XCTAssertThrowsError(try facts.checkHPKEItems(), "\(data.count / 2) bytes in \(format)") { error in
                guard case TinfoilError.attestationError = error else {
                    return XCTFail("expected an attestation error, got \(error)")
                }
            }
        }
        XCTAssertNoThrow(try VerifiedFacts.stub(hpkePublicKey: VerificationReport.stubHPKEKey).checkHPKEItems())
        XCTAssertNoThrow(try VerifiedFacts.stub(hpkePublicKey: VerificationReport.stubHybridHPKEKey).checkHPKEItems())
        XCTAssertNoThrow(try VerifiedFacts.stub(hpkePublicKey: "").checkHPKEItems(), "A TLS-only enclave endorses no HPKE key.")
    }

    func testTheMLKEMCheckRejectsACoefficientNotBelowQ() throws {
        var key = Data(repeating: 0, count: 1216)
        XCTAssertTrue(HPKEKeyFormat.passesMLKEMKeyCheck(key))
        // The second coefficient of the last triple: b1 >> 4 | b2 << 4.
        key[1150] = 0x10
        key[1151] = 0xd0
        XCTAssertEqual(0x01 | 0xd0 << 4, 3329)
        XCTAssertFalse(HPKEKeyFormat.passesMLKEMKeyCheck(key), "q = 3329 itself is out of range.")
        key[1150] = 0x00
        XCTAssertTrue(HPKEKeyFormat.passesMLKEMKeyCheck(key), "3328 is in range.")
        // The X25519 part and the ML-KEM seed bytes after 1152 aren't coefficients.
        key.replaceSubrange(1152..<1216, with: Data(repeating: 0xff, count: 64))
        XCTAssertTrue(HPKEKeyFormat.passesMLKEMKeyCheck(key))
        XCTAssertFalse(HPKEKeyFormat.passesMLKEMKeyCheck(Data(hexString: VerificationReport.stubInvalidHybridHPKEKey)!))

        if #available(macOS 26, iOS 26, tvOS 26, watchOS 26, visionOS 26, *) {
            let generated = try XWingMLKEM768X25519.PrivateKey().publicKey.rawRepresentation
            XCTAssertTrue(HPKEKeyFormat.passesMLKEMKeyCheck(generated))
        }
    }
}

private actor AsyncRefreshCounter {
    private(set) var value = 0

    func increment() {
        value += 1
    }
}
