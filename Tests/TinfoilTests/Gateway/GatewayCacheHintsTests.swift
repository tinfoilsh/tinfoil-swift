import XCTest
import CryptoKit
import Foundation
@testable import Tinfoil

/// The cache scope of a request: the secret and the salt that its body is
/// sent with on either route, and the cache hints of a gateway request. The
/// fixtures are the client specification's shared ones, which every SDK
/// runs.
final class GatewayCacheHintsTests: XCTestCase {
    private static let secret = "test-secret"
    private static let chatPath = "/v1/chat/completions"
    /// What a body is sent with under each root secret, and the partition
    /// token of its cache hints
    private static let scopes = [
        "test-secret": (
            secret: "KqdnLRGE_WzkenhJak71wArWVJYxTL01IFGkqxcX3Q4",
            salt: "F2pNViQ1aUPagy4IE_5pVQqz2FJKADsdYuTEsV0tFes",
            partition: "2887dac03c29918ecc3f73d87cbdcb32"
        ),
        "caller-secret": (
            secret: "Jibuw_wNvK28zqAh_9574GMrWImuWxyQlLYeDjiM8io",
            salt: "_hQA1NEVjP6qj5RKjRbMnGLFgtOrjrPfz7_F41FzHZA",
            partition: "96f672e71f7fa02128d81fabc7801905"
        ),
    ]
    // The members that the cache hints have, under `secret`, for the
    // prompt_cache_key "spec", the system field "sys" and the first user
    // message "hello".
    private static let spec = "; k=51bdb59471bd66de059ebb31078d37a3"
    private static let sys = "; s=f182391294f72c108830a4841b5eecc1"
    private static let hello = "; u=547ca5cd239b55d21b629ae556826be4; c=36a2a06026fdd9f98935dbc585c5c944"
    private static let vector = #"{"model":"test-model","prompt_cache_key":"spec","tools":[{"strict":true,"name":"f","n":1.5}],"messages":[{"role":"system","content":"sys"},{"role":"user","content":"hello"}]}"#

    /// One shared fixture: a POST of body to path through a gateway client,
    /// or a router client, whose secret is `secret`.
    private struct Fixture {
        let name: String
        var gateway = true
        var path = GatewayCacheHintsTests.chatPath
        let body: String
        /// The root secret that the body is scoped by, or nil for a request
        /// that is sent as it is
        var root: String? = GatewayCacheHintsTests.secret
        /// The members of the cache hints between the partition token and
        /// the size of the body
        var tokens = ""
    }

    private static let fixtures = [
        Fixture(name: "gateway-all-tokens", body: #"{"model":"test-model","prompt_cache_key":"spec","tools":[{"strict":true,"name":"f","n":1.5}],"messages":[{"role":"system","content":"sys"},{"role":"user","content":"hello"}]}"#, tokens: spec + "; t=6d8e0eab54c5877e6fddf427d0ad6bc0" + sys + hello),
        Fixture(name: "gateway-body-cache-salt", body: #"{"model":"test-model","cache_salt":"caller-salt","messages":[{"role":"user","content":"hello"}]}"#, tokens: hello),
        Fixture(name: "gateway-body-not-an-object", body: #"["hello"]"#, root: nil),
        Fixture(name: "gateway-body-secret-empty", body: #"{"model":"test-model","user_cache_secret":"","messages":[{"role":"user","content":"hello"}]}"#, tokens: hello),
        Fixture(name: "gateway-body-secret-not-a-string", body: #"{"model":"test-model","user_cache_secret":7,"messages":[{"role":"user","content":"hello"}]}"#, tokens: hello),
        Fixture(name: "gateway-body-secret", body: #"{"model":"test-model","user_cache_secret":"caller-secret","messages":[{"role":"user","content":"hello"}]}"#, root: "caller-secret", tokens: "; u=cf5c904624e953db49539030eef33813; c=7be92938aa5fc77e498ab3c437baeb4d"),
        Fixture(name: "gateway-budget-cuts-a-second-frame", path: "/v1/completions", body: #"{"model":"test-model","prompt":["\#(String(repeating: "a", count: 1015))","bc"]}"#, tokens: "; u=01fa846d8884961fdae4000b3b8b2815; c=4afa785becc22f61344180f395279c89"),
        Fixture(name: "gateway-budget-ends-after-a-frame", path: "/v1/completions", body: #"{"model":"test-model","prompt":["\#(String(repeating: "a", count: 1016))","b"]}"#, tokens: "; u=c1584d2666d23298235f9e262f1399b3; c=c79ae848df2f9ea950ece52276a18bf5"),
        Fixture(name: "gateway-cache-key-not-a-string", body: #"{"model":"test-model","prompt_cache_key":7,"messages":[{"role":"user","content":"hello"}]}"#, tokens: hello),
        Fixture(name: "gateway-completions", path: "/v1/completions", body: #"{"model":"test-model","prompt":"hello"}"#, tokens: hello),
        Fixture(name: "gateway-content-parts", body: #"{"model":"test-model","messages":[{"role":"user","content":[{"type":"text","text":"hello"},{"type":"text","text":"world"}]}]}"#, tokens: "; u=04d4348f2e5f386576e3949cadb5ddde; c=a50aa66363ed4b64163da53babd9827e"),
        Fixture(name: "gateway-cut-inside-a-character", body: #"{"model":"test-model","messages":[{"role":"user","content":"\#(String(repeating: "a", count: 1019))éz"}]}"#, tokens: "; u=1c2dbb47c96c6e50f35e5bfe6d8271df; c=9bf179f426972a780936ed6acb634e18"),
        Fixture(name: "gateway-developer-role", body: #"{"model":"test-model","messages":[{"role":"developer","content":"sys"},{"role":"user","content":"hello"}]}"#, tokens: sys + hello),
        Fixture(name: "gateway-embeddings", path: "/v1/embeddings", body: #"{"model":"test-model","input":"hello","user_cache_secret":"caller-secret"}"#, root: nil),
        Fixture(name: "gateway-empty-system-string", body: #"{"model":"test-model","messages":[{"role":"system","content":""},{"role":"user","content":"hello"}]}"#, tokens: "; s=8668325156c9250d544536b60537cfb3" + hello),
        Fixture(name: "gateway-fields-that-flatten-to-nothing", body: #"{"model":"test-model","prompt_cache_key":"","tools":[],"messages":[{"role":"system","content":null},{"role":"user","content":"hello"}]}"#, tokens: hello),
        Fixture(name: "gateway-first-message-only", body: #"{"model":"test-model","messages":[{"role":"user","content":"hello"}]}"#, tokens: hello),
        Fixture(name: "gateway-first-message-past-budget", body: #"{"model":"test-model","messages":[{"role":"user","content":"\#(String(repeating: "word ", count: 400))"}]}"#, tokens: "; u=5e9ba26abd879cd7f132ab411c54cb89; c=b2ba624e9fd5a2fa25182d000a0c3017"),
        Fixture(name: "gateway-later-turn", body: #"{"temperature":0.2,"model":"another-model","prompt_cache_key":"spec","tools":[{"name":"f","n":1.5,"strict":true}],"messages":[{"role":"system","content":"sys"},{"role":"user","content":"hello"},{"role":"assistant","content":"hi"},{"role":"user","content":"and then?"}]}"#, tokens: spec + "; t=6d8e0eab54c5877e6fddf427d0ad6bc0" + sys + hello),
        Fixture(name: "gateway-no-tools", body: #"{"model":"test-model","prompt_cache_key":"spec","messages":[{"role":"system","content":"sys"},{"role":"user","content":"hello"}]}"#, tokens: spec + sys + hello),
        Fixture(name: "gateway-numbers-as-written", body: #"{"model":"test-model","tools":[{"name":"f","ratio":1.50e0,"seed":12345678901234567890}],"messages":[{"role":"user","content":"hello"}]}"#, tokens: "; t=f3e9c604443eeb9fe69f5ac32b0df0dd" + hello),
        Fixture(name: "gateway-partition-only", body: #"{"model":"test-model","messages":[]}"#),
        Fixture(name: "gateway-path-prefix", path: "/proxy/chat/completions", body: #"{"model":"test-model","messages":[{"role":"user","content":"hello"}]}"#, tokens: hello),
        Fixture(name: "gateway-prompt-cache-key-only", body: #"{"model":"test-model","prompt_cache_key":"spec","messages":[]}"#, tokens: spec),
        Fixture(name: "gateway-responses-developer-item", path: "/v1/responses", body: #"{"model":"test-model","input":[{"role":"developer","content":"sys"},{"role":"user","content":"hello"}]}"#, tokens: sys + hello),
        Fixture(name: "gateway-responses-instructions", path: "/v1/responses", body: #"{"model":"test-model","instructions":"sys","input":[{"role":"developer","content":"other"},{"role":"user","content":"hello"}]}"#, tokens: sys + hello),
        Fixture(name: "gateway-responses-string-input", path: "/v1/responses", body: #"{"model":"test-model","input":"hello"}"#, tokens: hello),
        Fixture(name: "gateway-responses-system-item", path: "/v1/responses", body: #"{"model":"test-model","instructions":null,"input":[{"role":"user","content":"hello"},{"role":"system","content":"sys"},{"role":"developer","content":"other"}]}"#, tokens: sys + hello),
        Fixture(name: "gateway-system-only", body: #"{"model":"test-model","messages":[{"role":"system","content":"sys"}]}"#, tokens: sys),
        Fixture(name: "gateway-system-past-budget", body: #"{"model":"test-model","messages":[{"role":"system","content":"\#(String(repeating: "rule ", count: 600))"},{"role":"user","content":"hello"}]}"#, tokens: "; s=33ff153203ddce91f30f3e4de6910541" + hello),
        Fixture(name: "gateway-tools-only", body: #"{"model":"test-model","tools":[{"type":"function","function":{"name":"lookup","description":"Look a word up.","parameters":{"type":"object","properties":{}}}}],"messages":[]}"#, tokens: "; t=9dbdca2a980b22d40987b4c1ffdb2d68"),
        Fixture(name: "gateway-tools-past-budget", body: #"{"model":"test-model","tools":[{"type":"function","function":{"name":"lookup_0","description":"\#(String(repeating: "Look a word up in dictionary 0. ", count: 16))","parameters":{"type":"object","properties":{}}}},{"type":"function","function":{"name":"lookup_1","description":"\#(String(repeating: "Look a word up in dictionary 1. ", count: 16))","parameters":{"type":"object","properties":{}}}},{"type":"function","function":{"name":"lookup_2","description":"\#(String(repeating: "Look a word up in dictionary 2. ", count: 16))","parameters":{"type":"object","properties":{}}}}],"messages":[{"role":"system","content":"sys"},{"role":"user","content":"hello"}]}"#, tokens: "; t=899b9a21877a6d5f7cc47d8fbf068226" + sys + hello),
        Fixture(name: "router-all-fields", gateway: false, body: #"{"model":"test-model","prompt_cache_key":"spec","tools":[{"strict":true,"name":"f","n":1.5}],"messages":[{"role":"system","content":"sys"},{"role":"user","content":"hello"}]}"#),
        Fixture(name: "router-body-secret", gateway: false, body: #"{"model":"test-model","user_cache_secret":"caller-secret","messages":[{"role":"user","content":"hello"}]}"#, root: "caller-secret"),
        Fixture(name: "router-embeddings", gateway: false, path: "/v1/embeddings", body: #"{"model":"test-model","input":"hello"}"#, root: nil),
    ]

    /// What a request of body to path is sent with: its body and its cache
    /// hints.
    private func sent(
        _ body: String,
        path: String = GatewayCacheHintsTests.chatPath,
        secret: String = GatewayCacheHintsTests.secret,
        gateway: Bool = true,
        headers: [String: String] = [:]
    ) throws -> (body: Data, hints: String?) {
        var request = URLRequest(url: URL(string: "https://gw.example\(path)")!)
        request.httpMethod = "POST"
        request.httpBody = Data(body.utf8)
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        for (name, value) in headers {
            request.setValue(value, forHTTPHeaderField: name)
        }
        guard gateway else {
            var unused: [String: String] = [:]
            return (try XCTUnwrap(UserCacheSecret.provision(request: request, headers: &unused, clientSecret: secret)), nil)
        }
        let prepared = try GatewayRequest.prepare(request, secret: secret)
        return (try XCTUnwrap(prepared.httpBody), prepared.value(forHTTPHeaderField: GatewayRequest.cacheHintsHeader))
    }

    /// The members of hints by their letter
    private func tokens(_ body: String, path: String = GatewayCacheHintsTests.chatPath, secret: String = GatewayCacheHintsTests.secret) throws -> [String: String] {
        let hints = try XCTUnwrap(sent(body, path: path, secret: secret).hints)
        return Dictionary(uniqueKeysWithValues: hints.components(separatedBy: "; ").map { member in
            let parts = member.split(separator: "=", maxSplits: 1).map(String.init)
            return (parts[0], parts[1])
        })
    }

    /// text behind its length as a big-endian 32-bit integer
    private func frame(_ text: String) -> [UInt8] {
        let count = UInt32(text.utf8.count)
        return [UInt8(count >> 24), UInt8(count >> 16 & 0xff), UInt8(count >> 8 & 0xff), UInt8(count & 0xff)] + Array(text.utf8)
    }

    private func chat(tools: String = "null", system: String, user: String) -> String {
        #"{"model":"test-model","tools":\#(tools),"messages":[{"role":"system","content":"\#(system)"},{"role":"user","content":"\#(user)"}]}"#
    }

    // MARK: - Fixtures

    func testTheSharedFixtures() throws {
        for fixture in Self.fixtures {
            let (body, hints) = try sent(fixture.body, path: fixture.path, gateway: fixture.gateway)
            guard let root = fixture.root, let scope = Self.scopes[root] else {
                XCTAssertEqual(body, Data(fixture.body.utf8), "\(fixture.name): the body is sent as it is")
                XCTAssertNil(hints, fixture.name)
                continue
            }
            XCTAssertEqual(
                hints,
                fixture.gateway ? "v=1; p=\(scope.partition)\(fixture.tokens); n=\(fixture.body.utf8.count)" : nil,
                fixture.name
            )
            let before = try XCTUnwrap(JSONObjectMembers(Data(fixture.body.utf8)), fixture.name)
            let after = try XCTUnwrap(JSONObjectMembers(body), fixture.name)
            XCTAssertEqual(after.string(UserCacheSecret.bodyField), scope.secret, fixture.name)
            XCTAssertEqual(after.string(UserCacheSecret.saltField), scope.salt, fixture.name)
            let scoped = [UserCacheSecret.bodyField, UserCacheSecret.saltField]
            let kept = { (members: JSONObjectMembers) in
                members.all.filter { !scoped.contains($0.key) }.map { [$0.key, String(decoding: members.raw($0.key) ?? Data(), as: UTF8.self)] }
            }
            XCTAssertEqual(kept(after), kept(before), "\(fixture.name): every other member keeps its bytes")
            XCTAssertFalse(String(decoding: body, as: UTF8.self).contains(root), "\(fixture.name): the root secret is not sent")
        }
    }

    /// Each token is the keyed hash that the client specification defines,
    /// of the input that it names for the body.
    func testEachTokenIsTheKeyedHashOfItsInput() throws {
        let key = HKDF<SHA256>.deriveKey(
            inputKeyMaterial: SymmetricKey(data: Data(Self.secret.utf8)),
            info: Data("tinfoil/client-cache-hints/v1".utf8),
            outputByteCount: SHA256.byteCount
        )
        func token(_ name: String, _ input: [UInt8]) -> String {
            let code = HMAC<SHA256>.authenticationCode(for: Array(name.utf8) + [0] + input, using: key)
            return "\(name)=" + code.prefix(16).map { String(format: "%02x", $0) }.joined()
        }
        let tools = frame("n") + frame("1.5") + frame("name") + frame("f") + frame("strict") + frame("true")
        XCTAssertEqual(tools.count, 43)
        XCTAssertEqual(
            try sent(Self.vector).hints,
            ["v=1", token("p", []), token("k", Array("spec".utf8)), token("t", tools), token("s", frame("sys")), token("u", frame("hello")), token("c", frame("hello")), "n=174"]
                .joined(separator: "; ")
        )

        // A frame ends at the budget: the length is that of the bytes kept.
        let message = String(repeating: "word ", count: 400)
        XCTAssertEqual(
            try sent(#"{"model":"test-model","messages":[{"role":"user","content":"\#(message)"}]}"#).hints,
            ["v=1", token("p", []), token("u", frame(String(message.prefix(GatewayCacheHints.fieldBytes - 4)))), token("c", frame(message)), "n=2064"]
                .joined(separator: "; ")
        )
    }

    // MARK: - Fields

    /// A name and a string count as the text that they encode, however the
    /// body escapes it.
    func testEscapedNamesAndStringsAreDecoded() throws {
        let escaped = #"{"model":"test-model","messages":[{"r\u006fle":"user","content":"h\u0065llo"}]}"#
        let plain = #"{"model":"test-model","messages":[{"role":"user","content":"hello"}]}"#
        XCTAssertEqual(try tokens(escaped).filter { $0.key != "n" }, try tokens(plain).filter { $0.key != "n" })
    }

    /// A token changes with its own field and with nothing else.
    func testATokenFollowsItsOwnField() throws {
        let tool = #"[{"type":"function","function":{"name":"lookup"}}]"#
        let keyed = { (key: String, body: String) in #"{"prompt_cache_key":"\#(key)","# + body.dropFirst() }
        let base = try tokens(keyed("a", chat(tools: tool, system: "be brief", user: "a question")))
        let changes = [
            "k": keyed("b", chat(tools: tool, system: "be brief", user: "a question")),
            "t": keyed("a", chat(tools: #"[{"type":"function","function":{"name":"search"}}]"#, system: "be brief", user: "a question")),
            "s": keyed("a", chat(tools: tool, system: "be thorough", user: "a question")),
            "u": keyed("a", chat(tools: tool, system: "be brief", user: "another question")),
        ]
        for (name, body) in changes {
            let changed = try tokens(body)
            let differing = Set(base.keys.filter { $0 != "n" && base[$0] != changed[$0] })
            XCTAssertEqual(differing, name == "u" ? ["u", "c"] : [name], "another \(name)")
        }
    }

    /// The tools, the system field and the first user message each have a
    /// budget of their own, and one token covers the whole first user
    /// message.
    func testEachFieldHasItsOwnBudget() throws {
        let long = String(repeating: "s", count: 2 * GatewayCacheHints.fieldBytes)
        let one = try tokens(chat(system: long, user: "one question"))
        let other = try tokens(chat(system: long, user: "another question"))
        XCTAssertEqual(one["s"], other["s"])
        XCTAssertNotEqual(one["u"], other["u"], "A long system field takes nothing from the first user message.")
        XCTAssertNotEqual(one["c"], other["c"])

        let start = String(repeating: "u", count: GatewayCacheHints.fieldBytes)
        let first = try tokens(chat(system: "be brief", user: start + " one end"))
        let second = try tokens(chat(system: "be brief", user: start + " another end"))
        XCTAssertEqual(first["u"], second["u"], "What lies past the budget changes nothing.")
        XCTAssertNotEqual(first["c"], second["c"], "The whole message has a token of its own.")
    }

    // MARK: - Secret

    /// Nothing but the root secret enters a derivation: not the credential,
    /// and not the model.
    func testNoCredentialEntersADerivation() throws {
        let plain = try sent(Self.vector)
        let credentials = [
            "Bearer test-api-key",
            "Bearer eyJhbGciOiJFUzI1NiIsInR5cCI6ImF0K2p3dCJ9.eyJzdWIiOiJ0ZXN0LWFwaS1rZXkiLCJleHAiOjF9.c2lnbmF0dXJl",
            "Basic dXNlcjpwYXNz",
        ]
        for authorization in credentials {
            let scoped = try sent(Self.vector, headers: ["Authorization": authorization])
            XCTAssertEqual(scoped.body, plain.body, authorization)
            XCTAssertEqual(scoped.hints, plain.hints, authorization)
        }
        let other = try tokens(Self.vector.replacingOccurrences(of: "test-model", with: "another-model"))
        let same = try tokens(Self.vector)
        XCTAssertEqual(other.filter { $0.key != "n" }, same.filter { $0.key != "n" }, "The model is in no token.")
    }

    /// Another root secret, the body's or the client's, changes every token
    /// and both members of the body.
    func testAnotherSecretChangesEveryTokenAndBothMembers() throws {
        let base = try tokens(Self.vector)
        let baseBody = try XCTUnwrap(JSONObjectMembers(try sent(Self.vector).body))
        let others = [
            (#"{"user_cache_secret":"another-secret","# + Self.vector.dropFirst(), Self.secret),
            (Self.vector, "another-secret"),
        ]
        for (body, secret) in others {
            let changed = try tokens(body, secret: secret)
            for name in ["p", "k", "t", "s", "u", "c"] {
                XCTAssertNotEqual(changed[name], base[name], name)
            }
            let members = try XCTUnwrap(JSONObjectMembers(try sent(body, secret: secret).body))
            for field in [UserCacheSecret.bodyField, UserCacheSecret.saltField] {
                XCTAssertNotEqual(members.string(field), baseBody.string(field), field)
            }
        }
        XCTAssertEqual(
            try tokens(others[0].0).filter { $0.key != "n" },
            try tokens(others[1].0, secret: others[1].1).filter { $0.key != "n" },
            "The body's secret is the root secret."
        )
    }

    // MARK: - Header

    /// A caller's cache hints are replaced on a request that the client
    /// scopes, and kept on any other.
    func testACallersHintsAreReplacedOnlyOnAScopedRequest() throws {
        let callers = [GatewayRequest.cacheHintsHeader: "v=1; p=caller; n=1"]
        XCTAssertEqual(try sent(Self.vector, headers: callers).hints, try sent(Self.vector).hints)
        XCTAssertEqual(try sent(#"{"model":"test-model","input":"hello"}"#, path: "/v1/embeddings", headers: callers).hints, callers[GatewayRequest.cacheHintsHeader])
        XCTAssertEqual(try sent(#"["hello"]"#, headers: callers).hints, callers[GatewayRequest.cacheHintsHeader])
        XCTAssertNil(try sent(Self.vector, secret: "").hints, "Without a secret nothing is scoped.")
    }

    /// The header and the members of the body hold values derived from the
    /// secret, and never the secret.
    func testTheSecretIsInNoHeaderAndNotInTheBody() throws {
        var request = URLRequest(url: URL(string: "https://gw.example\(Self.chatPath)")!)
        request.httpMethod = "POST"
        request.httpBody = Data(Self.vector.utf8)
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        let prepared = try GatewayRequest.prepare(request, secret: Self.secret)
        let scope = try XCTUnwrap(Self.scopes[Self.secret])
        for value in (prepared.allHTTPHeaderFields ?? [:]).values {
            for hidden in [Self.secret, scope.secret, scope.salt] {
                XCTAssertFalse(value.contains(hidden), value)
            }
        }
        XCTAssertFalse(String(decoding: try XCTUnwrap(prepared.httpBody), as: UTF8.self).contains(Self.secret))
    }
}
