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
    private func serveDiscoveryAnd(_ answer: @escaping (CapturedHTTPRequest) -> LocalTestServer.Response) {
        let x25519 = Curve25519.KeyAgreement.PrivateKey().publicKey.rawRepresentation
        let config = Data([0x00, 0x00, 0x20]) + x25519 + Data([0x00, 0x04, 0x00, 0x01, 0x00, 0x02])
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
    private func answerSealed(_ reply: Data, open: @escaping (Data) throws -> Data) {
        serveDiscoveryAnd { request in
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

    func testAnHPKEPQItemWithoutAnHPKEItemFails() {
        let facts = VerifiedFacts.stub(hpkePublicKey: "", hpkePQPublicKey: VerificationReport.stubHybridHPKEKey)
        XCTAssertThrowsError(try facts.checkHPKEItems()) { error in
            guard case TinfoilError.attestationError(let failure) = error else {
                return XCTFail("expected an attestation error, got \(error)")
            }
            XCTAssertTrue(failure.message.contains("no hpke item"), failure.message)
        }
    }

    func testAnHPKEPQKeyThatFailsTheMLKEMCheckFailsWithoutFallingBackAndNothingIsSent() async throws {
        let facts = VerifiedFacts.stub(hpkePQPublicKey: VerificationReport.stubInvalidHybridHPKEKey)
        XCTAssertThrowsError(try facts.ehbpPublicKey(sealsMLKEM768X25519: true), "The hpke key is not used in its place.") { error in
            guard case TinfoilError.attestationError(let failure) = error else {
                return XCTFail("expected an attestation error, got \(error)")
            }
            XCTAssertTrue(failure.message.contains("hpke-pq") && failure.message.contains("FIPS 203"), failure.message)
        }
        XCTAssertEqual(try facts.ehbpPublicKey(sealsMLKEM768X25519: false), Data(hexString: VerificationReport.stubHPKEKey),
                       "Without MLKEM768-X25519 the hpke-pq key isn't used, so it isn't checked.")

        guard HPKEKeyFormat.platformSupportsMLKEM768X25519 else {
            return
        }
        let (network, connection) = try connection("hpke-pq-bad-mlkem", transportMode: .ehbp, baseURL: URL(string: server.baseURL)!)
        do {
            _ = try await connection.data(for: post())
            XCTFail("an hpke-pq key that fails the ML-KEM check must not be sealed to")
        } catch TinfoilError.attestationError(let failure) {
            XCTAssertTrue(failure.message.contains("FIPS 203"), failure.message)
        }
        XCTAssertFalse(network.urls.isEmpty, "The enclave was verified.")
        XCTAssertTrue(server.requestStore.requests.isEmpty, "Nothing is sent, to either key.")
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
        serveDiscoveryAnd { request in
            guard let enc = request.headers[EHBPProtocol.encapsulatedKeyHeader].flatMap(Data.init(hexString:)),
                  let recipient = try? HPKE.Recipient(
                      privateKey: key,
                      ciphersuite: .init(kem: .XWingMLKEM768X25519, kdf: .HKDF_SHA256, aead: .AES_GCM_256),
                      info: Data(EHBPConstants.hpkeRequestInfo.utf8),
                      encapsulatedKey: enc
                  ),
                  let secret = try? recipient.exportSecret(
                      context: Data(EHBPConstants.exportLabel.utf8), outputByteCount: EHBPConstants.exportLength
                  ),
                  let body = try? self.sealedResponse(reply, exportedSecret: secret.withUnsafeBytes { Data($0) }, requestEnc: enc) else {
                return .init(statusCode: 400, contentType: "text/plain", body: Data("not sealed to the hybrid key".utf8), includeNonce: false)
            }
            return .init(statusCode: 200, contentType: "application/json", body: body, includeNonce: true)
        }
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

    func testAHybridKeyThatFailsTheMLKEMCheckFailsAndNothingIsSent() async throws {
        let (network, connection) = try connection(
            "hpke-bad-mlkem",
            transportMode: .ehbp,
            baseURL: URL(string: server.baseURL)!
        )
        do {
            _ = try await connection.data(for: post())
            XCTFail("a hybrid key that fails the ML-KEM check must not be sealed to")
        } catch TinfoilError.attestationError(let failure) {
            XCTAssertTrue(failure.message.contains("FIPS 203"), failure.message)
        }
        XCTAssertFalse(network.urls.isEmpty, "The enclave was verified.")
        XCTAssertTrue(server.requestStore.requests.isEmpty, "Nothing is sent.")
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
        XCTAssertThrowsError(try VerifiedFacts.stub(hpkePublicKey: "").checkHPKEItems(), "Every document must carry an hpke item.")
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
