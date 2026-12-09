import XCTest
import CryptoKit
import Foundation
import OpenAI
import EHBP
@testable import Tinfoil

#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

/// An EHBP response that fails EHBP's authentication fails closed with an
/// attestation error, whether the failure is found when the response arrives
/// or while its body is read, and is neither replayed nor verified again. A
/// body that ends early is a network error, and the caller's cancellation and
/// a key rejection keep their own paths.
final class EHBPErrorClassificationTests: XCTestCase {
    private let privateKey = Curve25519.KeyAgreement.PrivateKey()
    private var server: LocalTestServer!
    private var refreshes: RefreshCounter!

    override func setUp() async throws {
        try await super.setUp()
        server = LocalTestServer()
        refreshes = RefreshCounter()
        try server.start()
    }

    override func tearDown() async throws {
        server.stop()
        server = nil
        try await super.tearDown()
    }

    // MARK: - Classification

    func testAuthenticationFailuresAreAttestationErrors() {
        let codes: [EHBPErrorCode] = [
            .missingResponseNonce, .invalidResponseNonce, .duplicateResponseNonce,
            .aeadDecryptFailed, .chunkTooLarge, .sequenceOverflow,
        ]
        for code in codes {
            let classified = classifyEHBP(EHBPError(code, "detail"))
            guard case .attestationError(let details)? = classified as? TinfoilError else {
                return XCTFail("\(code) should be an attestation error, got \(classified)")
            }
            XCTAssertTrue(details.message.contains(code.rawValue), details.message)
            XCTAssertNil(details.verificationError)
        }
    }

    func testATruncatedBodyIsANetworkError() {
        let classified = classifyEHBP(EHBPError(.framingTruncated, "detail"))
        guard case .networkError(let details)? = classified as? TinfoilError else {
            return XCTFail("a truncated body should be a network error, got \(classified)")
        }
        XCTAssertTrue(details.message.contains("FRAMING_TRUNCATED"), details.message)
    }

    func testOtherErrorsAreReturnedAsTheyAre() {
        XCTAssertEqual((classifyEHBP(EHBPError(.keyConfigMismatch, "stale")) as? EHBPError)?.code, .keyConfigMismatch)
        XCTAssertTrue(classifyEHBP(CancellationError()) is CancellationError)
        XCTAssertEqual((classifyEHBP(URLError(.cancelled)) as? URLError)?.code, .cancelled)
        let classified = TinfoilError.configuration("refused")
        XCTAssertEqual(classifyEHBP(classified) as? TinfoilError, classified)
    }

    // MARK: - Failures when the response arrives

    func testAForgedFirstChunkIsAnAttestationErrorOnEveryPath() async throws {
        serve { sealer in
            Self.tamperLastByte(try sealer.frame([Data("{}".utf8)]))
        }

        await assertAttestationError("AEAD_DECRYPT_FAILED") {
            _ = try await self.session().data(for: self.request(), delegate: nil)
        }
        await assertAttestationError("AEAD_DECRYPT_FAILED") {
            _ = try await self.session().recoverableBytes(for: self.request())
        }
        await assertAttestationError("AEAD_DECRYPT_FAILED") {
            _ = try await self.streamingSession().data(for: self.request(), delegate: nil)
        }
        await assertSentOnceEach(3)
    }

    func testAForgedFirstChunkThroughTheOpenAIClientIsAttemptedOnce() async throws {
        serve { sealer in
            Self.tamperLastByte(try sealer.frame([Data("{}".utf8)]))
        }
        let client = try openAIClient()

        await assertAttestationError("AEAD_DECRYPT_FAILED") {
            _ = try await client.chats(query: Self.query)
        }
        await assertSentOnceEach(1)

        await assertAttestationError("AEAD_DECRYPT_FAILED") {
            for try await _ in client.chatsStream(query: Self.query) {
                XCTFail("an unauthenticated response must not be delivered")
            }
        }
        await assertSentOnceEach(2)
    }

    func testAChunkTooLargeIsAnAttestationError() async throws {
        serve { _ in
            Data([0xFF, 0xFF, 0xFF, 0xFF]) + Data(repeating: 0, count: 64)
        }

        await assertAttestationError("CHUNK_TOO_LARGE") {
            _ = try await self.session().recoverableBytes(for: self.request())
        }
        await assertAttestationError("CHUNK_TOO_LARGE") {
            _ = try await self.session().data(for: self.request(), delegate: nil)
        }
        await assertSentOnceEach(2)
    }

    func testASuccessResponseWithoutANonceIsAnAttestationError() async throws {
        serve(includeNonce: false) { _ in Data("{}".utf8) }

        await assertAttestationError("MISSING_RESPONSE_NONCE") {
            _ = try await self.session().data(for: self.request(), delegate: nil)
        }
        await assertAttestationError("MISSING_RESPONSE_NONCE") {
            _ = try await self.session().recoverableBytes(for: self.request())
        }
        await assertSentOnceEach(2)
    }

    func testAnInvalidResponseNonceIsAnAttestationError() async throws {
        server.responseNonce = "not-hex"
        serve { _ in Data("{}".utf8) }

        await assertAttestationError("INVALID_RESPONSE_NONCE") {
            _ = try await self.session().data(for: self.request(), delegate: nil)
        }
        await assertAttestationError("INVALID_RESPONSE_NONCE") {
            _ = try await self.session().recoverableBytes(for: self.request())
        }
        await assertSentOnceEach(2)
    }

    // MARK: - Failures while the body is read

    func testAFailureInALaterChunkIsAnAttestationErrorFromTheBody() async throws {
        let first = Data("data: {\"id\":\"1\",\"object\":\"chat.completion.chunk\",\"created\":0,\"model\":\"m\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"hi\"}}]}\n\n".utf8)
        serve(contentType: "text/event-stream") { sealer in
            Self.tamperLastByte(try sealer.frame([first, Data("data: [DONE]\n\n".utf8)]))
        }

        let recoverable = try await session().recoverableBytes(for: request())
        await assertAttestationError("AEAD_DECRYPT_FAILED") {
            var chunks: [Data] = []
            for try await chunk in recoverable.body {
                chunks.append(chunk)
            }
            XCTAssertEqual(chunks, [first], "only the authenticated chunk is delivered")
        }

        await assertAttestationError("AEAD_DECRYPT_FAILED") {
            for try await _ in try self.openAIClient().chatsStream(query: Self.query) {}
        }
        await assertSentOnceEach(2)
    }

    // MARK: - Other failures keep their own categories

    func testABodyThatEndsEarlyIsANetworkError() async throws {
        serve { sealer in
            try sealer.frame([Data("{}".utf8)]).dropLast(4)
        }

        await assertNetworkError {
            _ = try await self.session().data(for: self.request(), delegate: nil)
        }
        await assertNetworkError {
            _ = try await self.session().recoverableBytes(for: self.request())
        }
        await assertSentOnceEach(2)
    }

    func testTheCallersCancellationIsReturnedAsItIs() async throws {
        serve { sealer in try sealer.frame([Data("{}".utf8)]) }
        let session = session()
        let request = request()

        let task = Task {
            withUnsafeCurrentTask { $0?.cancel() }
            return try await session.data(for: request, delegate: nil)
        }
        do {
            _ = try await task.value
            XCTFail("a cancelled request must not succeed")
        } catch {
            XCTAssertTrue(error is CancellationError, "got \(error)")
        }
    }

    // MARK: - Fixture

    private static let query = ChatQuery(messages: [.user(.init(content: .string("hello")))], model: "m")

    /// Answers every request with the body that build makes from a sealer
    /// for that request
    private func serve(
        includeNonce: Bool = true,
        contentType: String = "application/json",
        _ build: @escaping (ResponseSealer) throws -> Data
    ) {
        server.responseHandler = { [privateKey, server] request in
            do {
                let sealer = try ResponseSealer(request: request, privateKey: privateKey, responseNonce: server!.responseNonce)
                return .init(statusCode: 200, contentType: contentType, body: try build(sealer), includeNonce: includeNonce)
            } catch {
                XCTFail("building the response: \(error)")
                return .init(statusCode: 500, contentType: "text/plain", body: Data(), includeNonce: false)
            }
        }
    }

    private func verifiedState() -> EHBPVerifiedState {
        let refreshes = refreshes!
        let publicKey = privateKey.publicKey.rawRepresentation
        return EHBPVerifiedState(
            endpoint: EHBPVerifiedEndpoint(enclaveURL: server.baseURL, publicKey: publicKey),
            refresh: { stale in
                await refreshes.increment()
                return stale
            }
        )
    }

    private func session() -> EHBPURLSession {
        EHBPURLSession(baseURL: server.baseURL, verifiedState: verifiedState())
    }

    private func streamingSession() -> EHBPStreamingSession {
        EHBPStreamingSession(
            baseURL: server.baseURL,
            verifiedState: verifiedState(),
            networkSession: .ehbp(baseURL: server.baseURL),
            delegate: NoDelegate()
        )
    }

    private func openAIClient() throws -> SealedClient {
        let refreshes = refreshes!
        return try SealedClient(
            apiKey: "test-key",
            baseURL: server.baseURL,
            enclaveURL: server.baseURL,
            hpkePublicKeyHex: privateKey.publicKey.rawRepresentation.hexString,
            refreshEndpoint: { stale in
                await refreshes.increment()
                return stale
            }
        )
    }

    private func request() -> URLRequest {
        var request = URLRequest(url: URL(string: "\(server.baseURL)/v1/chat/completions")!)
        request.httpMethod = "POST"
        request.httpBody = Data("{}".utf8)
        return request
    }

    private static func tamperLastByte(_ body: Data) -> Data {
        var body = body
        body[body.index(before: body.endIndex)] ^= 1
        return body
    }

    /// Asserts that the server received count requests in all, so that none
    /// was replayed, and that no key was verified again.
    private func assertSentOnceEach(_ count: Int, file: StaticString = #filePath, line: UInt = #line) async {
        XCTAssertEqual(server.requestStore.requests.count, count, "a failed response must not be sent again", file: file, line: line)
        let refreshed = await refreshes.value
        XCTAssertEqual(refreshed, 0, "a failed response must not verify the enclave again", file: file, line: line)
    }

    private func assertAttestationError(
        _ code: String,
        file: StaticString = #filePath,
        line: UInt = #line,
        _ operation: @escaping () async throws -> Void
    ) async {
        do {
            try await operation()
            XCTFail("expected an attestation error", file: file, line: line)
        } catch let error as TinfoilError {
            guard case .attestationError(let details) = error else {
                return XCTFail("expected an attestation error, got \(error)", file: file, line: line)
            }
            XCTAssertTrue(details.message.contains(code), details.message, file: file, line: line)
        } catch {
            XCTFail("expected an attestation error, got \(error)", file: file, line: line)
        }
    }

    private func assertNetworkError(
        file: StaticString = #filePath,
        line: UInt = #line,
        _ operation: @escaping () async throws -> Void
    ) async {
        do {
            try await operation()
            XCTFail("expected a network error", file: file, line: line)
        } catch let error as TinfoilError {
            guard case .networkError = error else {
                return XCTFail("expected a network error, got \(error)", file: file, line: line)
            }
        } catch {
            XCTFail("expected a network error, got \(error)", file: file, line: line)
        }
    }
}

/// Seals response chunks to the key of one request, as the enclave does
private struct ResponseSealer {
    let material: ResponseKeyMaterial

    init(request: CapturedHTTPRequest, privateKey: Curve25519.KeyAgreement.PrivateKey, responseNonce: String) throws {
        let encapsulatedKey = try XCTUnwrap(request.headers[EHBPProtocol.encapsulatedKeyHeader].flatMap(Data.init(hexString:)))
        let recipient = try HPKE.Recipient(
            privateKey: privateKey,
            ciphersuite: .init(kem: .Curve25519_HKDF_SHA256, kdf: .HKDF_SHA256, aead: .AES_GCM_256),
            info: Data(EHBPConstants.hpkeRequestInfo.utf8),
            encapsulatedKey: encapsulatedKey
        )
        let secret = try recipient.exportSecret(
            context: Data(EHBPConstants.exportLabel.utf8), outputByteCount: EHBPConstants.exportLength
        )
        // A nonce that isn't valid hex is sent as it is; the body can't
        // matter then, so any nonce derives its keys.
        let nonce = Data(hexString: responseNonce) ?? Data(repeating: 0, count: EHBPConstants.responseNonceLength)
        material = try deriveResponseKeys(
            exportedSecret: secret.withUnsafeBytes { Data($0) },
            requestEnc: encapsulatedKey, responseNonce: nonce
        )
    }

    /// The framed chunks that seal plaintexts, in order
    func frame(_ plaintexts: [Data]) throws -> Data {
        var body = Data()
        for (sequence, plaintext) in plaintexts.enumerated() {
            let ciphertext = try encryptChunk(keyMaterial: material, seq: UInt64(sequence), plaintext: plaintext)
            var length = UInt32(ciphertext.count).bigEndian
            body.append(Data(bytes: &length, count: EHBPConstants.responseLengthPrefixBytes))
            body.append(ciphertext)
        }
        return body
    }
}

private actor RefreshCounter {
    private(set) var value = 0

    func increment() {
        value += 1
    }
}

private final class NoDelegate: URLSessionDataDelegateProtocol, @unchecked Sendable {
    func urlSession(_ session: URLSessionProtocol, task: URLSessionTaskProtocol, didCompleteWithError error: Error?) {}

    func urlSession(
        _ session: URLSession,
        didReceive challenge: URLAuthenticationChallenge,
        completionHandler: @escaping @Sendable (URLSession.AuthChallengeDisposition, URLCredential?) -> Void
    ) {}

    func urlSession(_ session: URLSessionProtocol, dataTask: URLSessionDataTaskProtocol, didReceive data: Data) {}

    func urlSession(
        _ session: URLSessionProtocol,
        dataTask: URLSessionDataTaskProtocol,
        didReceive response: URLResponse,
        completionHandler: @escaping @Sendable (URLSession.ResponseDisposition) -> Void
    ) {
        completionHandler(.allow)
    }
}
