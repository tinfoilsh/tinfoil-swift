import Foundation

/// What a request's cache prefix is the HMAC of. A prefix covers what
/// Tinfoil's inference router keys a request on, under the router's bounds,
/// so that a gateway keeps together the requests that a router keeps
/// together: the `prompt_cache_key`, and the tools, the system message and
/// the first user message within one window between the three. As with the
/// router, only a prompt of at least `minimumPromptBytes`, or a request with
/// a `prompt_cache_key`, has one.
enum GatewayCachePrefix {
    static let windowBytes = 1024
    static let minimumPromptBytes = 4096
    static let promptCacheKeyField = "prompt_cache_key"
    private static let toolsField = "tools"
    private static let messagesField = "messages"
    private static let promptField = "prompt"
    private static let instructionsField = "instructions"
    private static let inputField = "input"
    /// The members of a message that name its role and hold its content
    private static let roleName = Array("role".utf8)
    private static let contentName = Array("content".utf8)
    static let chatCompletionsSuffix = "/chat/completions"
    static let completionsSuffix = "/completions"
    static let responsesSuffix = "/responses"
    private static let systemRoles = ["system", "developer"]
    private static let userRoles = ["user"]
    /// The size of the length that leads every frame
    private static let lengthBytes = MemoryLayout<UInt32>.size

    /// A JSON value as a request body writes it. Strings and names are
    /// decoded to their UTF-8 bytes; a number keeps its token, so that a
    /// prefix does not depend on how a language prints a number.
    indirect enum Value: Equatable {
        case string([UInt8])
        case number([UInt8])
        case bool(Bool)
        case null
        case array([Value])
        /// A repeated name keeps its last value
        case object([[UInt8]: Value])
    }

    /// The bytes that the cache prefix of a request to path is the HMAC of,
    /// and nil for a request that carries no prefix.
    static func input(path: String, members: JSONObjectMembers) -> Data? {
        // A member that is absent or null is missing.
        func value(_ name: String) -> Value? {
            guard let parsed = members.raw(name).flatMap(Value.init(json:)), parsed != .null else {
                return nil
            }
            return parsed
        }
        var key: [UInt8] = []
        if case .string(let text)? = value(promptCacheKeyField) {
            key = text
        }
        let tools = value(toolsField)
        var system: Value?
        var user: Value?
        var promptBytes = size(tools)
        if path.hasSuffix(chatCompletionsSuffix) {
            let messages = value(messagesField)
            if case .array(let list)? = messages {
                system = firstContent(list, roles: systemRoles)
                user = firstContent(list, roles: userRoles)
            }
            promptBytes += contentSize(messages)
        } else if path.hasSuffix(completionsSuffix) {
            user = value(promptField)
            promptBytes += size(user)
        } else if path.hasSuffix(responsesSuffix) {
            system = value(instructionsField)
            let items = value(inputField)
            switch items {
            case .string:
                user = items
            case .array(let list):
                user = firstContent(list, roles: userRoles)
            default:
                break
            }
            promptBytes += size(system) + contentSize(items)
        }
        if key.isEmpty, promptBytes < minimumPromptBytes || (tools == nil && system == nil && user == nil) {
            return nil
        }
        var framedFields = framed(key)
        var budget = windowBytes
        for field in [tools, system, user] {
            let flat = flatten(field, budget: budget)
            budget -= flat.count
            framedFields += framed(flat)
        }
        return Data(framedFields)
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

    /// The sum of `size` over the content of each message of a list, and
    /// the size of any other value
    private static func contentSize(_ value: Value?) -> Int {
        guard case .array(let list)? = value else {
            return size(value)
        }
        return list.reduce(0) { total, message in
            guard case .object(let members) = message else {
                return total
            }
            return total + size(members[contentName])
        }
    }

    /// The bytes of the strings reachable from value
    private static func size(_ value: Value?) -> Int {
        switch value {
        case .string(let text):
            return text.count
        case .array(let elements):
            return elements.reduce(0) { $0 + size($1) }
        case .object(let members):
            return members.values.reduce(0) { $0 + size($1) }
        default:
            return 0
        }
    }

    /// value rendered into at most budget bytes that depend on nothing but
    /// the value: object members in the byte order of their names, and every
    /// name and scalar behind its length, so that no boundary can shift. A
    /// missing value renders as nothing.
    static func flatten(_ value: Value?, budget: Int) -> [UInt8] {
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
    /// budget changes nothing, so a prompt that grows keeps its prefix.
    private static func appendFrame(_ content: [UInt8], to buffer: inout [UInt8], budget: Int) {
        let room = budget - buffer.count - lengthBytes
        guard room > 0 else {
            return
        }
        buffer += framed(Array(content.prefix(room)))
    }

    /// content behind its length as a big-endian 32-bit integer
    static func framed(_ content: [UInt8]) -> [UInt8] {
        withUnsafeBytes(of: UInt32(content.count).bigEndian) { Array($0) } + content
    }
}

extension GatewayCachePrefix.Value {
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
        mutating func value() -> GatewayCachePrefix.Value? {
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

        private mutating func literal(_ text: String, _ value: GatewayCachePrefix.Value) -> GatewayCachePrefix.Value? {
            guard bytes[index...].starts(with: text.utf8) else {
                return nil
            }
            index += text.utf8.count
            return value
        }

        private mutating func array() -> GatewayCachePrefix.Value? {
            index += 1
            var elements: [GatewayCachePrefix.Value] = []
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

        private mutating func object() -> GatewayCachePrefix.Value? {
            index += 1
            var members: [[UInt8]: GatewayCachePrefix.Value] = [:]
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
