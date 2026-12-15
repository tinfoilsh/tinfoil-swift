import XCTest
import CryptoKit
import Foundation
@testable import Tinfoil

/// The cache prefix of a gateway request: what it covers, its floor, and the
/// bytes that it is the HMAC of. The vectors are the client specification's
/// and the ones tinfoil-go derives for the same bodies, secret and API key.
final class GatewayCachePrefixTests: XCTestCase {
    private static let secret = "test-secret"
    private static let authorization = "Bearer test-api-key"
    /// The cache salt of `secret` under `authorization`
    private static let salt = "DpKycpNLBpMrAyjpNCVBx66rSpZVwsZJPz5Ty66bBy8"
    private static let chatPath = "/v1/chat/completions"
    private static let specBody = #"{"model":"test-model","prompt_cache_key":"spec","messages":[{"role":"user","content":"hello"}]}"#
    /// The cache prefix of `specBody` under `secret` and `authorization`
    private static let specPrefix = "bb740d0959bbedefd64313c549e35475238b35a15920b0e05745a5e7a1895ec0"
    /// The parts of an access token whose subject is the credential of
    /// `authorization`
    private static let tokenHeader = #"{"alg":"ES256","typ":"at+jwt"}"#
    private static let tokenPayload = #"{"sub":"test-api-key"}"#
    private static let tokenSignature = "c2lnbmF0dXJl"
    private static let long = String(repeating: "x", count: GatewayCachePrefix.minimumPromptBytes)
    private static let tool = #"[{"type":"function","function":{"name":"lookup","parameters":{"type":"object"}}}]"#

    /// The cache salt and the cache prefix that a request with body to path
    /// is sent with.
    private func scope(
        _ body: String,
        path: String = GatewayCachePrefixTests.chatPath,
        secret: String = GatewayCachePrefixTests.secret,
        authorization: String = GatewayCachePrefixTests.authorization,
        file: StaticString = #filePath,
        line: UInt = #line
    ) throws -> (salt: String?, prefix: String?) {
        var request = URLRequest(url: URL(string: "https://gw.example\(path)")!)
        request.httpMethod = "POST"
        request.httpBody = Data(body.utf8)
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.setValue(authorization, forHTTPHeaderField: "Authorization")
        let prepared = try GatewayRequest.prepare(request, secret: secret)
        let sent = try XCTUnwrap(JSONSerialization.jsonObject(with: XCTUnwrap(prepared.httpBody)) as? [String: Any], file: file, line: line)
        XCTAssertNil(sent["user_cache_secret"], "The secret is not sent.", file: file, line: line)
        return (sent["cache_salt"] as? String, prepared.value(forHTTPHeaderField: GatewayRequest.cachePrefixHeader))
    }

    private func prefix(_ body: String, path: String = GatewayCachePrefixTests.chatPath) throws -> String? {
        try scope(body, path: path).prefix
    }

    /// The bytes that the prefix of a chat request with body is the HMAC of
    private func input(_ body: String) throws -> [UInt8]? {
        let members = try XCTUnwrap(JSONObjectMembers(Data(body.utf8)))
        return GatewayCachePrefix.input(path: Self.chatPath, members: members).map { [UInt8]($0) }
    }

    /// text behind its length as a big-endian 32-bit integer
    private func frame(_ text: String) -> [UInt8] {
        frame(Array(text.utf8))
    }

    private func frame(_ bytes: [UInt8]) -> [UInt8] {
        let count = UInt32(bytes.count)
        return [UInt8(count >> 24), UInt8(count >> 16 & 0xff), UInt8(count >> 8 & 0xff), UInt8(count & 0xff)] + bytes
    }

    private func chat(tools: String = GatewayCachePrefixTests.tool, system: String, user: String, rest: String = "") -> String {
        #"{"model":"test-model","tools":\#(tools),"messages":[{"role":"system","content":"\#(system)"},{"role":"user","content":"\#(user)"}\#(rest)]}"#
    }

    private func base64URL(_ data: Data) -> String {
        data.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    /// header and payload, each in unpadded base64url, and a third part that
    /// is taken as it is
    private func token(
        header: String = GatewayCachePrefixTests.tokenHeader,
        payload: String = GatewayCachePrefixTests.tokenPayload,
        signature: String = GatewayCachePrefixTests.tokenSignature
    ) -> String {
        "\(base64URL(Data(header.utf8))).\(base64URL(Data(payload.utf8))).\(signature)"
    }

    /// The cache salt and the cache prefix of `specBody` under `secret` for
    /// identity, derived here and not by the client
    private func specScope(of identity: String) throws -> (salt: String, prefix: String) {
        func derive(_ info: String) -> SymmetricKey {
            HKDF<SHA256>.deriveKey(
                inputKeyMaterial: SymmetricKey(data: Data(Self.secret.utf8)),
                salt: Data(identity.utf8),
                info: Data(info.utf8),
                outputByteCount: SHA256.byteCount
            )
        }
        let bytes = try XCTUnwrap(input(Self.specBody))
        let prefix = HMAC<SHA256>.authenticationCode(for: bytes, using: derive("tinfoil/client-cache-route/v3"))
        return (
            base64URL(derive("tinfoil/client-cache-salt/v2").withUnsafeBytes { Data($0) }),
            prefix.map { String(format: "%02x", $0) }.joined()
        )
    }

    // MARK: - Vectors

    func testTheSpecificationsVector() throws {
        let scoped = try scope(Self.specBody)
        XCTAssertEqual(scoped.salt, Self.salt)
        XCTAssertEqual(scoped.prefix, Self.specPrefix)
        XCTAssertEqual(
            try input(Self.specBody),
            [0, 0, 0, 4] + Array("spec".utf8) + [0, 0, 0, 0] + [0, 0, 0, 0] + [0, 0, 0, 9, 0, 0, 0, 5] + Array("hello".utf8)
        )
    }

    /// Object members go by name, and each name and scalar behind its length.
    func testTheInputFramesEveryNameAndScalar() throws {
        let tools = frame("n") + frame("1.5") + frame("name") + frame("f") + frame("strict") + frame("true")
        XCTAssertEqual(tools.count, 43)
        XCTAssertEqual(
            try input(#"{"prompt_cache_key":"k","tools":[{"strict":true,"name":"f","n":1.5}],"messages":[{"role":"system","content":"sys"}]}"#),
            frame("k") + frame(tools) + frame(frame("sys")) + frame("")
        )
    }

    func testANumberIsItsTokenInTheBody() throws {
        XCTAssertEqual(
            try input(#"{"prompt_cache_key":"k","tools":[{"n":1.50e0,"big":12345678901234567890,"neg":-0.0}]}"#),
            frame("k") + frame(frame("big") + frame("12345678901234567890") + frame("n") + frame("1.50e0") + frame("neg") + frame("-0.0")) + frame("") + frame("")
        )
    }

    func testStringsAreDecodedAndNullsRenderAsNothing() throws {
        XCTAssertEqual(
            try input(#"{"prompt_cache_key":"k","tools":[null,{"a":null,"b":false,"c":[],"d":{}}, "é\n"],"messages":[{"role":"user","content":null},{"role":"user","content":"later"}]}"#),
            frame("k") + frame(frame("a") + frame("b") + frame("false") + frame("c") + frame("d") + frame("\u{e9}\n")) + frame("") + frame(""),
            "The first user message is the user field, even with no content."
        )
    }

    /// The prefixes that tinfoil-go derives for the same requests.
    func testThePrefixesMatchGo() throws {
        XCTAssertEqual(
            try prefix(chat(system: "be brief", user: "first question " + Self.long)),
            "69de42dffa72e09c9554a250da927f8bee88c5dcfb6b55517daa276eb9c3a817"
        )
        XCTAssertEqual(
            try prefix(#"{"model":"test-model","instructions":"be brief","input":[{"role":"user","content":"first \#(Self.long)"}]}"#, path: "/v1/responses"),
            "3e3aefb7ea1dc2374f0675191d852872ada8894fafcdbd0648c43006e848421c"
        )
        XCTAssertEqual(
            try prefix(#"{"model":"test-model","prompt":"first \#(Self.long)"}"#, path: "/v1/completions"),
            "2b40259947b2abd6fb429e35a7dcda2a82563192703ca50f834ec9d711027acd"
        )
    }

    // MARK: - Coverage

    /// A prefix covers the prompt_cache_key, the tools, the system message
    /// and the first user message, as the model router's routing key does.
    func testAPrefixCoversWhatTheRouterKeysOn() throws {
        let user = "first question " + Self.long
        let base = try XCTUnwrap(prefix(chat(system: "be brief", user: user)))

        XCTAssertEqual(
            try prefix(chat(system: "be brief", user: user, rest: #",{"role":"assistant","content":"an answer"},{"role":"user","content":"a second question"}"#)),
            base,
            "Later turns of a conversation keep its prefix."
        )
        XCTAssertEqual(
            try prefix(chat(tools: #"[{"function":{"parameters":{"type":"object"},"name":"lookup"},"type":"function"}]"#, system: "be brief", user: user)),
            base,
            "The order of an object's members changes nothing."
        )
        XCTAssertEqual(
            try prefix(chat(system: "be brief", user: user).replacingOccurrences(of: #""role":"system""#, with: #""role":"developer""#)),
            base,
            "Either role names the system message."
        )
        XCTAssertEqual(
            try prefix(chat(system: "be brief", user: user).replacingOccurrences(of: #""model":"test-model""#, with: #""model":"other-model","temperature":0.5"#)),
            base,
            "What is not prompt is not covered."
        )

        let keyed = { (key: String) in #"{"prompt_cache_key":"\#(key)","# + self.chat(system: "be brief", user: user).dropFirst() }
        let changes = [
            "another first user message": chat(system: "be brief", user: "another question " + Self.long),
            "another system message": chat(system: "be thorough", user: user),
            "other tools": chat(tools: #"[{"type":"function","function":{"name":"search"}}]"#, system: "be brief", user: user),
            "a prompt_cache_key": keyed("tenant-a"),
        ]
        for (change, body) in changes {
            let changed = try XCTUnwrap(prefix(body), change)
            XCTAssertNotEqual(changed, base, change)
        }
        XCTAssertNotEqual(try prefix(keyed("tenant-a")), try prefix(keyed("tenant-b")))
    }

    /// The three fields share one window: a system message that fills it
    /// leaves the first user message out, so the conversations of one
    /// application share a prefix.
    func testTheFieldsShareOneWindow() throws {
        let fills = String(repeating: "s", count: GatewayCachePrefix.windowBytes)
        let half = String(fills.prefix(GatewayCachePrefix.windowBytes / 2))
        XCTAssertEqual(
            try XCTUnwrap(prefix(chat(tools: "null", system: fills, user: "one question " + Self.long))),
            try prefix(chat(tools: "null", system: fills, user: "another question " + Self.long))
        )
        XCTAssertNotEqual(
            try XCTUnwrap(prefix(chat(tools: "null", system: half, user: "one question " + Self.long))),
            try prefix(chat(tools: "null", system: half, user: "another question " + Self.long))
        )
        XCTAssertEqual(
            try XCTUnwrap(prefix(chat(tools: "null", system: "be brief", user: "same start " + Self.long + " one end"))),
            try prefix(chat(tools: "null", system: "be brief", user: "same start " + Self.long + " another end")),
            "What lies past the window changes nothing."
        )
        let window = try XCTUnwrap(input(chat(tools: "null", system: fills, user: Self.long)))
        XCTAssertEqual(
            window,
            frame("") + frame("") + frame(frame(String(fills.prefix(GatewayCachePrefix.windowBytes - 4)))) + frame(""),
            "A frame's length is that of the bytes kept."
        )
    }

    func testEachEndpointHasItsOwnFields() throws {
        let cases: [(path: String, body: String, other: String)] = [
            (
                "/v1/responses",
                #"{"model":"test-model","instructions":"be brief","input":[{"role":"user","content":"first \#(Self.long)"}]}"#,
                #"{"model":"test-model","instructions":"be brief","input":[{"role":"user","content":"other \#(Self.long)"}]}"#
            ),
            (
                "/v1/responses",
                #"{"model":"test-model","instructions":"be brief","input":[{"role":"user","content":"first \#(Self.long)"}]}"#,
                #"{"model":"test-model","instructions":"be thorough","input":[{"role":"user","content":"first \#(Self.long)"}]}"#
            ),
            (
                "/v1/responses",
                #"{"model":"test-model","input":"first \#(Self.long)"}"#,
                #"{"model":"test-model","input":"other \#(Self.long)"}"#
            ),
            (
                "/v1/completions",
                #"{"model":"test-model","prompt":"first \#(Self.long)"}"#,
                #"{"model":"test-model","prompt":"other \#(Self.long)"}"#
            ),
        ]
        for (path, body, other) in cases {
            let derived = try XCTUnwrap(prefix(body, path: path), body)
            XCTAssertNotEqual(try prefix(other, path: path), derived, body)
            XCTAssertEqual(try prefix(#"{"max_tokens":5,"# + body.dropFirst(), path: path), derived, body)
        }
        XCTAssertEqual(
            try XCTUnwrap(prefix(#"{"model":"test-model","instructions":"be brief","input":[{"role":"user","content":"first \#(Self.long)"}]}"#, path: "/v1/responses")),
            try prefix(
                #"{"model":"test-model","instructions":"be brief","input":[{"role":"user","content":"first \#(Self.long)"},{"role":"assistant","content":"answer"}]}"#,
                path: "/v1/responses"
            ),
            "Later input items keep the prefix."
        )
    }

    func testAnotherSecretOrAPIKeyChangesThePrefixAndTheSalt() throws {
        let base = try scope(Self.specBody)
        let bodySecret = try scope(#"{"user_cache_secret":"another-secret","# + Self.specBody.dropFirst())
        let apiKey = try scope(Self.specBody, authorization: "Bearer another-api-key")
        for other in [bodySecret, apiKey] {
            XCTAssertNotNil(other.prefix)
            XCTAssertNotEqual(other.prefix, base.prefix)
            XCTAssertNotEqual(other.salt, base.salt)
        }
    }

    // MARK: - Identity

    /// The cache salt and the cache prefix are derived for the subject of an
    /// access token, so that a renewed token keeps both. The fixed values are
    /// the client specification's.
    func testAnAccessTokensSubjectScopesTheCache() throws {
        let subject = try specScope(of: "test-api-key")
        XCTAssertEqual(subject.salt, Self.salt, "The derivation that these tests repeat is the client's.")
        XCTAssertEqual(subject.prefix, Self.specPrefix)

        let tokens = [
            "the type at+jwt": "eyJhbGciOiJFUzI1NiIsInR5cCI6ImF0K2p3dCJ9.eyJzdWIiOiJ0ZXN0LWFwaS1rZXkiLCJleHAiOjF9.c2lnbmF0dXJl",
            "the type application/AT+JWT, other claims and another signature":
                "eyJhbGciOiJFUzI1NiIsInR5cCI6ImFwcGxpY2F0aW9uL0FUK0pXVCJ9.eyJleHAiOjIsInN1YiI6InRlc3QtYXBpLWtleSJ9.YW5vdGhlciBzaWduYXR1cmU",
            "another signature alone": token(signature: "YW5vdGhlcg"),
        ]
        for (name, token) in tokens {
            let scoped = try scope(Self.specBody, authorization: "Bearer \(token)")
            XCTAssertEqual(scoped.salt, Self.salt, "\(name): the salt of the subject")
            XCTAssertEqual(scoped.prefix, Self.specPrefix, "\(name): the prefix of the subject")
        }

        // The payload of this subject needs both characters that base64url
        // has of its own.
        let other = "org?id>42"
        let otherToken = token(payload: #"{"sub":"\#(other)"}"#)
        XCTAssertTrue(otherToken.contains("-") && otherToken.contains("_"), otherToken)
        let ofKey = try scope(Self.specBody, authorization: "Bearer \(other)")
        let ofToken = try scope(Self.specBody, authorization: "Bearer \(otherToken)")
        XCTAssertNotEqual(ofToken.salt, Self.salt)
        XCTAssertEqual(ofToken.salt, ofKey.salt, "Another subject scopes its own cache.")
        XCTAssertEqual(ofToken.prefix, ofKey.prefix, "Another subject routes on its own prefix.")
    }

    /// A credential that is not an access token is the identity itself,
    /// whatever subject it names.
    func testACredentialThatIsNoAccessTokenScopesTheCacheItself() throws {
        let typedJWT = "eyJhbGciOiJFUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ0ZXN0LWFwaS1rZXkifQ.c2lnbmF0dXJl"
        XCTAssertEqual(
            try scope(Self.specBody, authorization: "Bearer \(typedJWT)").salt,
            "wS6mF4GzU9UiBmthT1fFGDhL0PAgBaPW2pGIs1BID9k",
            "A token of the type JWT is a credential like any other."
        )

        let credentials = [
            "a type that is not at+jwt": typedJWT,
            "an empty third part": token(signature: ""),
            "a third part that is not base64url": token(signature: Self.tokenSignature + "*"),
            "a third part in the standard alphabet": token(signature: "c2ln+/+/"),
            "a padded third part": token(signature: "c2k="),
            "two parts": String(token(signature: "").dropLast()),
            "four parts": token(signature: "\(Self.tokenSignature).\(Self.tokenSignature)"),
            "a header that is not JSON": token(header: "not JSON"),
            "a header without a type": token(header: #"{"alg":"ES256"}"#),
            "a type under another name": token(header: #"{"TYP":"at+jwt"}"#),
            "a type that only starts as at+jwt": token(header: #"{"typ":"at+jwt+more"}"#),
            "a payload without a subject": token(payload: #"{"exp":1}"#),
            "an empty subject": token(payload: #"{"sub":""}"#),
            "a subject that is not a string": token(payload: #"{"sub":7}"#),
            "a payload that is not an object": token(payload: #"["sub"]"#),
        ]
        for (name, credential) in credentials {
            let scoped = try scope(Self.specBody, authorization: "Bearer \(credential)")
            let itself = try specScope(of: credential)
            XCTAssertEqual(scoped.salt, itself.salt, "\(name): the salt of the credential itself")
            XCTAssertEqual(scoped.prefix, itself.prefix, "\(name): the prefix of the credential itself")
            XCTAssertNotEqual(scoped.salt, Self.salt, "\(name): not the salt of the subject")
        }
    }

    // MARK: - Floor

    /// The floor applies to the router's measure of an endpoint's prompt:
    /// the string bytes of tools and of every message's content.
    func testAPrefixNeedsAPromptAtTheFloor() throws {
        // Each body's prompt measures counted bytes more than its filler.
        let cases: [(name: String, path: String, counted: Int, body: (String) -> String)] = [
            ("chat", Self.chatPath, "sys".utf8.count, { filler in
                #"{"model":"test-model","messages":[{"role":"system","content":"sys"},{"role":"user","content":"\#(filler)"}]}"#
            }),
            ("chat with tools and content parts", Self.chatPath, "function".utf8.count + "f".utf8.count + "text".utf8.count, { filler in
                #"{"model":"test-model","tools":[{"type":"function","function":{"name":"f"}}],"messages":[{"role":"user","content":[{"type":"text","text":"\#(filler)"}]}]}"#
            }),
            ("completions", "/v1/completions", "end".utf8.count, { filler in
                #"{"model":"test-model","prompt":["\#(filler)","end"]}"#
            }),
            ("responses", "/v1/responses", "ins".utf8.count, { filler in
                #"{"model":"test-model","instructions":"ins","input":[{"role":"user","content":"\#(filler)"}]}"#
            }),
            ("responses with a text input, under a mounted gateway", "/mount/v1/responses", 0, { filler in
                #"{"model":"test-model","input":"\#(filler)"}"#
            }),
        ]
        for (name, path, counted, body) in cases {
            let floor = GatewayCachePrefix.minimumPromptBytes - counted
            let under = body(String(repeating: "x", count: floor - 1))
            let atFloor = body(String(repeating: "x", count: floor))
            let keyed = #"{"prompt_cache_key":"key","# + under.dropFirst()
            let emptyKey = #"{"prompt_cache_key":"","# + under.dropFirst()
            XCTAssertNil(try prefix(under, path: path), "\(name): a prompt under the floor carries no prefix")
            XCTAssertNotNil(try prefix(atFloor, path: path), "\(name): a prompt at the floor carries one")
            XCTAssertNotNil(try prefix(keyed, path: path), "\(name): so does a request with a prompt_cache_key")
            XCTAssertNil(try prefix(emptyKey, path: path), "\(name): unless the key is empty")
            for scoped in [under, atFloor, keyed, emptyKey] {
                XCTAssertEqual(try scope(scoped, path: path).salt, Self.salt, "\(name): the floor leaves the cache salt")
            }
        }
    }

    func testARequestWithoutACoveredFieldHasNoPrefix() throws {
        XCTAssertNil(
            try prefix(#"{"model":"test-model","prompt":"\#(Self.long)","input":"\#(Self.long)","messages":[{"role":"user","content":"hello"}]}"#),
            "Members of another endpoint's request are not part of the prompt."
        )
        XCTAssertNil(
            try prefix(#"{"model":"test-model","messages":[{"role":"assistant","content":"\#(Self.long)"}]}"#),
            "A long prompt with no tools, system message or user message has no prefix."
        )
        XCTAssertNil(
            try prefix(#"{"model":"test-model","prompt_cache_key":7,"messages":[{"role":"user","content":"hello"}]}"#),
            "A prompt_cache_key that is not a string is no key."
        )
        XCTAssertNil(try scope(Self.specBody, secret: "").prefix, "Without a secret there is no prefix.")
    }
}
