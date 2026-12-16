import XCTest
import Foundation
@testable import Tinfoil

/// How the gateway client prepares a request. The secrets and salts are the
/// ones that the client specification derives from the same root secrets,
/// so that every SDK scopes the prompt cache alike.
final class GatewayRequestTests: XCTestCase {
    private func request(
        _ body: String,
        path: String = "/v1/chat/completions",
        contentType: String = "application/json",
        authorization: String = "Bearer test-key"
    ) -> URLRequest {
        var request = URLRequest(url: URL(string: "https://gw.example\(path)")!)
        request.httpMethod = "POST"
        request.httpBody = Data(body.utf8)
        request.setValue(contentType, forHTTPHeaderField: "Content-Type")
        request.setValue(authorization, forHTTPHeaderField: "Authorization")
        return request
    }

    private func members(_ request: URLRequest) throws -> [String: Any] {
        try XCTUnwrap(JSONSerialization.jsonObject(with: XCTUnwrap(request.httpBody)) as? [String: Any])
    }

    private func assertConfigurationError(
        _ body: () throws -> Any,
        _ message: String,
        file: StaticString = #filePath,
        line: UInt = #line
    ) {
        XCTAssertThrowsError(try body(), file: file, line: line) { error in
            guard case TinfoilError.configurationError(let failure) = error else {
                return XCTFail("expected a configuration error, got \(error)", file: file, line: line)
            }
            XCTAssertEqual(failure.message, message, file: file, line: line)
        }
    }

    // What a body is sent with under the client secret "client-secret"
    private static let clientSecret = "z52FPXbsmHT3YIAv4fxzjMcBtbZfBhi_7iWzPJ0E2c0"
    private static let clientSalt = "XCssFirMmNiP4NUTtAUiE35WFSYYxnReRPCd1o2645I"

    func testTheBodyIsScopedAndEveryOtherMemberKeepsItsBytes() throws {
        let body = #"{"model":"m","prompt_cache_key":"conversation","messages":[{"role":"system","content":"be brief"},{"role":"user","content":"hi"}],"n":12345678901234567890}"#
        let prepared = try GatewayRequest.prepare(request(body), secret: "client-secret")

        XCTAssertEqual(prepared.value(forHTTPHeaderField: GatewayRequest.modelHeader), "m")
        let hints = try XCTUnwrap(prepared.value(forHTTPHeaderField: GatewayRequest.cacheHintsHeader))
        XCTAssertTrue(hints.hasPrefix("v=1; p=ac3365d64d93ca8ca00b511ea6a456cb; k="), hints)
        XCTAssertTrue(hints.hasSuffix("; n=\(body.utf8.count)"), "The size is the body's as the caller gave it: \(hints)")
        let sent = String(decoding: try XCTUnwrap(prepared.httpBody), as: UTF8.self)
        XCTAssertEqual(
            sent,
            #"{"model":"m","prompt_cache_key":"conversation","messages":[{"role":"system","content":"be brief"},{"role":"user","content":"hi"}],"n":12345678901234567890,"user_cache_secret":"\#(Self.clientSecret)","cache_salt":"\#(Self.clientSalt)"}"#,
            "Every member keeps the caller's bytes, a number beyond 2^53 included."
        )
    }

    func testAContentLengthDescribesTheScopedBody() throws {
        var original = request(#"{"model":"m","messages":[]}"#)
        original.setValue("27", forHTTPHeaderField: "Content-Length")
        let prepared = try GatewayRequest.prepare(original, secret: "client-secret")
        XCTAssertEqual(prepared.value(forHTTPHeaderField: "Content-Length"), String(try XCTUnwrap(prepared.httpBody).count))
        XCTAssertNotEqual(prepared.value(forHTTPHeaderField: "Content-Length"), "27")
    }

    func testABodySecretIsTheRootSecretAndNeverLeaves() throws {
        let body = #"{"model":"m","user_cache_secret":"body-secret","instructions":"follow these","input":"x"}"#
        let prepared = try GatewayRequest.prepare(request(body, path: "/v1/responses"), secret: "client-secret")

        let hints = try XCTUnwrap(prepared.value(forHTTPHeaderField: GatewayRequest.cacheHintsHeader))
        XCTAssertTrue(hints.hasPrefix("v=1; p=aeb06ac60366e89c1542c1bbcfdf7dad; "), "The hints are keyed on the body's secret: \(hints)")
        XCTAssertEqual(
            String(decoding: try XCTUnwrap(prepared.httpBody), as: UTF8.self),
            #"{"model":"m","user_cache_secret":"I5sCgwZDIa_CylxDiGvV-0Gd6fwygxiMNGIjg-H2GDE","instructions":"follow these","input":"x","cache_salt":"Ep-1Igsk5nYeVQz5XaEg8w5T5a1kJDKqOLfLGiyvERg"}"#,
            "The secret that is sent takes the place of the caller's."
        )
    }

    func testACallersSaltAndHintsAreReplaced() throws {
        let body = #"{"model":"m","cache_salt":"old","prompt":"just a string"}"#
        var original = request(body, path: "/v1/completions")
        original.setValue("caller-hints", forHTTPHeaderField: GatewayRequest.cacheHintsHeader)
        let prepared = try GatewayRequest.prepare(original, secret: "client-secret")

        XCTAssertTrue(try XCTUnwrap(prepared.value(forHTTPHeaderField: GatewayRequest.cacheHintsHeader)).hasPrefix("v=1; p="))
        XCTAssertEqual(
            String(decoding: try XCTUnwrap(prepared.httpBody), as: UTF8.self),
            #"{"model":"m","cache_salt":"\#(Self.clientSalt)","prompt":"just a string","user_cache_secret":"\#(Self.clientSecret)"}"#
        )
    }

    func testWithoutASecretTheBodyIsUnchanged() throws {
        let body = #"{"model":"m", "messages":[{"role":"user","content":"hi"}]}"#
        var original = request(body)
        original.setValue("caller-hints", forHTTPHeaderField: GatewayRequest.cacheHintsHeader)
        let prepared = try GatewayRequest.prepare(original, secret: "")
        XCTAssertEqual(prepared.httpBody, Data(body.utf8))
        XCTAssertEqual(prepared.value(forHTTPHeaderField: GatewayRequest.cacheHintsHeader), "caller-hints")
        XCTAssertEqual(prepared.value(forHTTPHeaderField: GatewayRequest.modelHeader), "m")
    }

    func testAnEndpointWithoutAPromptCacheIsNotScoped() throws {
        let body = #"{"model":"e","input":"x","user_cache_secret":"s"}"#
        let prepared = try GatewayRequest.prepare(request(body, path: "/v1/embeddings"), secret: "client-secret")
        XCTAssertEqual(prepared.httpBody, Data(body.utf8))
        XCTAssertEqual(prepared.value(forHTTPHeaderField: GatewayRequest.modelHeader), "e")
    }

    func testTheCallersModelHeaderIsKept() throws {
        var original = request(#"{"model":"body-model"}"#)
        original.setValue("header-model", forHTTPHeaderField: GatewayRequest.modelHeader)
        let prepared = try GatewayRequest.prepare(original, secret: "")
        XCTAssertEqual(prepared.value(forHTTPHeaderField: GatewayRequest.modelHeader), "header-model")
    }

    func testRepeatedMembersAreRefused() {
        assertConfigurationError({ try GatewayRequest.prepare(self.request(#"{"model":"a","model":"b"}"#), secret: "") },
                                 #"request body repeats the "model" member"#)
        assertConfigurationError(
            { try GatewayRequest.prepare(self.request(#"{"model":"a","user_cache_secret":"x","cache_salt":"y","user_cache_secret":"z","cache_salt":"w"}"#), secret: "") },
            #"request body repeats the "user_cache_secret", "cache_salt" members"#
        )
    }

    func testOtherBodiesPassThrough() throws {
        for (body, contentType) in [
            (#"[{"model":"m"}]"#, "application/json"),
            (#"{"model":"m",}"#, "application/json"),
            (#"{"model":"m"} {}"#, "application/json"),
            (#"{"model":"m"}"#, "text/plain"),
        ] {
            let original = request(body, contentType: contentType)
            let prepared = try GatewayRequest.prepare(original, secret: "client-secret")
            XCTAssertEqual(prepared, original, body)
        }
        var get = request("")
        get.httpMethod = "GET"
        get.httpBody = nil
        XCTAssertEqual(try GatewayRequest.prepare(get, secret: "client-secret"), get)
    }

    func testAStreamedBodyIsRefused() {
        var original = request("")
        original.httpBody = nil
        original.httpBodyStream = InputStream(data: Data(#"{"model":"m"}"#.utf8))
        assertConfigurationError({ try GatewayRequest.prepare(original, secret: "") },
                                 "the gateway client needs a request's body as httpBody, not a stream")
    }

    func testAStreamedBodyIsRefusedWhateverTheMethod() {
        var original = request("")
        original.httpMethod = "PUT"
        original.httpBody = nil
        original.httpBodyStream = InputStream(data: Data("x".utf8))
        assertConfigurationError({ try GatewayRequest.prepare(original, secret: "") },
                                 "the gateway client needs a request's body as httpBody, not a stream")
    }

    func testABoundaryInsideThePreambleIsNotADelimiter() throws {
        var body = "the parts below are separated by --XyZ lines\r\n"
        body += "--XyZ\r\nContent-Disposition: form-data; name=\"model\"\r\n\r\nwhisper\r\n--XyZ--\r\n"
        let prepared = try GatewayRequest.prepare(
            request(body, path: "/v1/audio/transcriptions", contentType: "multipart/form-data; boundary=XyZ"),
            secret: ""
        )
        XCTAssertEqual(prepared.value(forHTTPHeaderField: GatewayRequest.modelHeader), "whisper")
    }

    // MARK: - Multipart

    private func multipart(_ fields: [(disposition: String, value: String)], boundary: String = "XyZ") -> URLRequest {
        var body = "preamble\r\n"
        for field in fields {
            body += "--\(boundary)\r\nContent-Disposition: \(field.disposition)\r\n\r\n\(field.value)\r\n"
        }
        body += "--\(boundary)--\r\n"
        return request(body, path: "/v1/audio/transcriptions", contentType: "multipart/form-data; boundary=\(boundary)")
    }

    func testAMultipartUploadNamesItsModel() throws {
        let original = multipart([
            ("form-data; name=\"file\"; filename=\"a.wav\"", "RIFF"),
            ("form-data; name=\"model\"", "whisper"),
        ])
        let prepared = try GatewayRequest.prepare(original, secret: "client-secret")
        XCTAssertEqual(prepared.value(forHTTPHeaderField: GatewayRequest.modelHeader), "whisper")
        XCTAssertEqual(prepared.httpBody, original.httpBody, "An upload is sent as it is.")
    }

    func testAMultipartUploadNeedsExactlyOneModelField() {
        let message = "multipart upload must contain exactly one non-empty model field"
        for fields in [
            [(disposition: "form-data; name=\"file\"", value: "x")],
            [("form-data; name=\"model\"", "a"), ("form-data; name=\"model\"", "b")],
            [("form-data; name=\"model\"", "  ")],
            [("form-data; name=\"model\"; filename=\"m\"", "a")],
        ] {
            assertConfigurationError({ try GatewayRequest.prepare(self.multipart(fields), secret: "") }, message)
        }
        assertConfigurationError(
            { try GatewayRequest.prepare(self.request("--x\r\n", contentType: "multipart/form-data"), secret: "") },
            "multipart upload is missing its boundary"
        )
        assertConfigurationError(
            { try GatewayRequest.prepare(self.request("no parts", contentType: "multipart/form-data; boundary=q"), secret: "") },
            "invalid multipart upload"
        )
    }

    func testAnExplicitModelHeaderSkipsParsingAnUpload() throws {
        var original = request("not multipart at all", contentType: "multipart/form-data; boundary=q")
        original.setValue("m", forHTTPHeaderField: GatewayRequest.modelHeader)
        XCTAssertEqual(try GatewayRequest.prepare(original, secret: ""), original)
    }
}
