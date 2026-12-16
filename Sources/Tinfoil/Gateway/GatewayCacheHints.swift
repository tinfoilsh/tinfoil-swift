import CryptoKit
import Foundation

/// The cache hints of a gateway request, which tell a gateway which requests
/// share a prompt prefix without telling it what they say: a token for the
/// cache partition and one for each field that the prefix is made of, each a
/// keyed hash under a key derived from the root secret, and the size of the
/// body.
enum GatewayCacheHints {
    private static let keyLabel = "tinfoil/client-cache-hints/v1"
    private static let version = "v=1"
    /// What leads the size of the body, the value's last member
    static let sizeMember = "; n="
    private static let tokenBytes = 16
    /// How much of the tools, of the system field and of the first user
    /// message a token covers, each for itself. One more token covers the
    /// whole first user message.
    static let fieldBytes = 1024
    private static let promptCacheKeyField = "prompt_cache_key"
    private static let toolsField = "tools"
    private static let messagesField = "messages"
    private static let promptField = "prompt"
    private static let instructionsField = "instructions"
    private static let inputField = "input"
    /// The members of a message that name its role and hold its content
    private static let roleName = Array("role".utf8)
    private static let contentName = Array("content".utf8)
    private static let chatCompletionsSuffix = "/chat/completions"
    private static let completionsSuffix = "/completions"
    private static let responsesSuffix = "/responses"
    private static let systemRoles = ["system", "developer"]
    private static let userRoles = ["user"]
    /// The size of the length that leads every frame
    private static let lengthBytes = MemoryLayout<UInt32>.size

    /// A JSON value as a request body writes it. Strings and names are
    /// decoded to their UTF-8 bytes; a number keeps its token, so that a
    /// token does not depend on how a language prints a number.
    indirect enum Value: Equatable {
        case string([UInt8])
        case number([UInt8])
        case bool(Bool)
        case null
        case array([Value])
        /// A repeated name keeps its last value
        case object([[UInt8]: Value])
    }

    /// The hints of a request to path whose body has members and, as the
    /// caller gave it, size bytes, under secret, the root secret. A token is
    /// left out when the body has nothing for it.
    static func value(secret: String, path: String, members: JSONObjectMembers, size: Int) -> String {
        // A member that is absent or null is missing.
        func member(_ name: String) -> Value? {
            guard let parsed = members.raw(name).flatMap(Value.init(json:)), parsed != .null else {
                return nil
            }
            return parsed
        }
        var promptCacheKey: [UInt8] = []
        if case .string(let text)? = member(promptCacheKeyField) {
            promptCacheKey = text
        }
        var system: Value?
        var user: Value?
        if path.hasSuffix(chatCompletionsSuffix) {
            if case .array(let list)? = member(messagesField) {
                system = firstContent(list, roles: systemRoles)
                user = firstContent(list, roles: userRoles)
            }
        } else if path.hasSuffix(completionsSuffix) {
            user = member(promptField)
        } else if path.hasSuffix(responsesSuffix) {
            system = member(instructionsField)
            let items = member(inputField)
            switch items {
            case .string:
                user = items
            case .array(let list):
                user = firstContent(list, roles: userRoles)
                system = system ?? firstContent(list, roles: systemRoles)
            default:
                break
            }
        }
        let key = UserCacheSecret.derive(secret, label: keyLabel)
        func token(_ name: String, _ input: [UInt8]) -> String {
            let code = HMAC<SHA256>.authenticationCode(for: Array(name.utf8) + [0] + input, using: key)
            return "; \(name)=" + code.prefix(tokenBytes).map { String(format: "%02x", $0) }.joined()
        }
        let fields = [
            ("k", promptCacheKey),
            ("t", flatten(member(toolsField), budget: fieldBytes)),
            ("s", flatten(system, budget: fieldBytes)),
            ("u", flatten(user, budget: fieldBytes)),
            ("c", flatten(user, budget: .max)),
        ]
        var hints = version + token("p", [])
        for (name, input) in fields where !input.isEmpty {
            hints += token(name, input)
        }
        return hints + sizeMember + String(size)
    }

    /// The content of the first message whose role is one of roles, or nil
    private static func firstContent(_ messages: [Value], roles: [String]) -> Value? {
        for message in messages {
            guard case .object(let members) = message,
                  case .string(let role)? = members[roleName],
                  roles.contains(where: { Array($0.utf8) == role })
            else {
                continue
            }
            let content = members[contentName]
            return content == .null ? nil : content
        }
        return nil
    }

    /// value rendered into at most budget bytes that depend on nothing but
    /// the value: object members in the byte order of their names, and every
    /// name and scalar behind its length, so that no boundary can shift. A
    /// missing value renders as nothing.
    private static func flatten(_ value: Value?, budget: Int) -> [UInt8] {
        var buffer: [UInt8] = []
        if let value, budget > 0 {
            append(value, to: &buffer, budget: budget)
        }
        return buffer
    }

    private static func append(_ value: Value, to buffer: inout [UInt8], budget: Int) {
        guard buffer.count < budget else {
            return
        }
        switch value {
        case .string(let content), .number(let content):
            appendFrame(content, to: &buffer, budget: budget)
        case .bool(let flag):
            appendFrame(Array((flag ? "true" : "false").utf8), to: &buffer, budget: budget)
        case .null:
            break
        case .array(let elements):
            for element in elements {
                append(element, to: &buffer, budget: budget)
            }
        case .object(let members):
            for name in members.keys.sorted(by: { $0.lexicographicallyPrecedes($1) }) {
                appendFrame(name, to: &buffer, budget: budget)
                if let member = members[name] {
                    append(member, to: &buffer, budget: budget)
                }
            }
        }
    }

    /// Appends content behind its length, cut so that the frame ends within
    /// budget. The length is that of the bytes kept: what lies past the
    /// budget changes nothing, so a prompt that grows keeps its token.
    private static func appendFrame(_ content: [UInt8], to buffer: inout [UInt8], budget: Int) {
        let room = budget - buffer.count - lengthBytes
        guard room > 0 else {
            return
        }
        buffer += framed(Array(content.prefix(room)))
    }

    /// content behind its length as a big-endian 32-bit integer
    private static func framed(_ content: [UInt8]) -> [UInt8] {
        withUnsafeBytes(of: UInt32(content.count).bigEndian) { Array($0) } + content
    }
}

extension GatewayCacheHints.Value {
    /// The value that json holds, or nil when json is not one JSON value
    init?(json: Data) {
        var parser = Parser(bytes: [UInt8](json))
        guard let value = parser.value() else {
            return nil
        }
        UserCacheSecret.skipWhitespace(in: parser.bytes, index: &parser.index)
        guard parser.index == parser.bytes.count else {
            return nil
        }
        self = value
    }

    private struct Parser {
        /// The bytes that a number token is written with
        private static let numberBytes = Array("+-.eE0123456789".utf8)

        let bytes: [UInt8]
        var index = 0

        /// Reads the value at index, and leaves index behind it.
        mutating func value() -> GatewayCacheHints.Value? {
            UserCacheSecret.skipWhitespace(in: bytes, index: &index)
            guard index < bytes.count else {
                return nil
            }
            switch bytes[index] {
            case UInt8(ascii: "\""):
                return string().map { .string($0) }
            case UInt8(ascii: "["):
                return array()
            case UInt8(ascii: "{"):
                return object()
            case UInt8(ascii: "t"):
                return literal("true", .bool(true))
            case UInt8(ascii: "f"):
                return literal("false", .bool(false))
            case UInt8(ascii: "n"):
                return literal("null", .null)
            default:
                let start = index
                while index < bytes.count, Self.numberBytes.contains(bytes[index]) {
                    index += 1
                }
                return index > start ? .number(Array(bytes[start..<index])) : nil
            }
        }

        /// The UTF-8 bytes of the string at index
        private mutating func string() -> [UInt8]? {
            guard let end = UserCacheSecret.stringEnd(in: bytes, from: index),
                  let text = try? JSONSerialization.jsonObject(with: Data(bytes[index..<end]), options: .fragmentsAllowed) as? String
            else {
                return nil
            }
            index = end
            return Array(text.utf8)
        }

        private mutating func literal(_ text: String, _ value: GatewayCacheHints.Value) -> GatewayCacheHints.Value? {
            guard bytes[index...].starts(with: text.utf8) else {
                return nil
            }
            index += text.utf8.count
            return value
        }

        private mutating func array() -> GatewayCacheHints.Value? {
            index += 1
            var elements: [GatewayCacheHints.Value] = []
            UserCacheSecret.skipWhitespace(in: bytes, index: &index)
            if index < bytes.count, bytes[index] == UInt8(ascii: "]") {
                index += 1
                return .array(elements)
            }
            while true {
                guard let element = value() else {
                    return nil
                }
                elements.append(element)
                guard let closed = separator(closing: UInt8(ascii: "]")) else {
                    return nil
                }
                if closed {
                    return .array(elements)
                }
            }
        }

        private mutating func object() -> GatewayCacheHints.Value? {
            index += 1
            var members: [[UInt8]: GatewayCacheHints.Value] = [:]
            UserCacheSecret.skipWhitespace(in: bytes, index: &index)
            if index < bytes.count, bytes[index] == UInt8(ascii: "}") {
                index += 1
                return .object(members)
            }
            while true {
                UserCacheSecret.skipWhitespace(in: bytes, index: &index)
                guard let name = string() else {
                    return nil
                }
                UserCacheSecret.skipWhitespace(in: bytes, index: &index)
                guard index < bytes.count, bytes[index] == UInt8(ascii: ":") else {
                    return nil
                }
                index += 1
                guard let member = value() else {
                    return nil
                }
                members[name] = member
                guard let closed = separator(closing: UInt8(ascii: "}")) else {
                    return nil
                }
                if closed {
                    return .object(members)
                }
            }
        }

        /// Reads what follows an element: true for the container's closing
        /// byte, false for a comma, and nil for anything else.
        private mutating func separator(closing: UInt8) -> Bool? {
            UserCacheSecret.skipWhitespace(in: bytes, index: &index)
            guard index < bytes.count, bytes[index] == closing || bytes[index] == UInt8(ascii: ",") else {
                return nil
            }
            index += 1
            return bytes[index - 1] == closing
        }
    }
}
