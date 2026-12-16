import Foundation

#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

/// How the gateway client prepares a request before routing it: the model it
/// names goes in a header, and on an endpoint whose prompts are cached the
/// body gets its cache secret and salt and the request its cache hints.
enum GatewayRequest {
    static let modelHeader = "X-Tinfoil-Model"
    static let cacheHintsHeader = "X-Tinfoil-Cache-Hints"
    static let sealHeader = "X-Tinfoil-Seal"
    static let maximumMultipartBytes = 64 << 20
    /// What the path of a request for the model list ends with
    static let modelsSuffix = "/models"

    /// Returns request ready to route. A POST with a JSON object body gets the
    /// model header from its `model` member, unless the caller set one, and,
    /// on an endpoint whose prompts are cached, the `user_cache_secret` and
    /// `cache_salt` members that are derived from its root secret, which
    /// itself is not sent, with the cache hints header, by which a gateway
    /// keeps a conversation on one replica.
    /// A multipart upload without a model header must carry exactly one
    /// `model` field. Other requests are returned unchanged.
    static func prepare(_ request: URLRequest, secret: String) throws -> URLRequest {
        // A streamed body, which every sealing path would drop, is refused
        // whatever the method.
        guard request.httpBodyStream == nil else {
            throw TinfoilError.configuration("the gateway client needs a request's body as httpBody, not a stream")
        }
        guard request.httpMethod?.uppercased() == "POST" else {
            return request
        }
        guard let body = request.httpBody, !body.isEmpty,
              let (mediaType, parameters) = mediaType(request.value(forHTTPHeaderField: "Content-Type"))
        else {
            return request
        }
        var prepared = request
        if mediaType == "multipart/form-data" {
            // An explicit model header keeps the upload as it is.
            if request.value(forHTTPHeaderField: modelHeader) != nil {
                return request
            }
            let model = try multipartModel(body, boundary: parameters["boundary"] ?? "")
            prepared.setValue(model, forHTTPHeaderField: modelHeader)
            return prepared
        }
        guard mediaType == "application/json" else {
            return request
        }
        let scoped = UserCacheSecret.isEligible(method: request.httpMethod, path: request.url?.path ?? "", body: body)
        guard let members = JSONObjectMembers(body) else {
            return request
        }
        try refuseRepeatedMembers(members)
        if request.value(forHTTPHeaderField: modelHeader) == nil,
           let model = members.string("model"), !model.isEmpty {
            prepared.setValue(model, forHTTPHeaderField: modelHeader)
        }
        if scoped, let (scopedBody, root) = UserCacheSecret.scope(members, clientSecret: secret) {
            let hints = GatewayCacheHints.value(secret: root, path: request.url?.path ?? "", members: members, size: body.count)
            prepared.setValue(hints, forHTTPHeaderField: cacheHintsHeader)
            prepared.httpBody = scopedBody
            if prepared.value(forHTTPHeaderField: "Content-Length") != nil {
                prepared.setValue(String(scopedBody.count), forHTTPHeaderField: "Content-Length")
            }
        }
        return prepared
    }

    /// Whether request asks for the model list: a GET without a body whose
    /// path ends with `/models`. It names no model to select a replica of
    /// and has nothing to seal, and the gateway answers it itself.
    static func listsModels(_ request: URLRequest) -> Bool {
        guard (request.httpMethod ?? "GET").uppercased() == "GET",
              request.httpBody?.isEmpty ?? true, request.httpBodyStream == nil,
              let url = request.url
        else {
            return false
        }
        return url.path(percentEncoded: false).hasSuffix(modelsSuffix)
    }

    /// Refuses a body that repeats a member the client reads. A server may
    /// read a different repeat from the one the client read, so the model it
    /// verified, or the cache scope it derived, could differ from the one used.
    private static func refuseRepeatedMembers(_ members: JSONObjectMembers) throws {
        let repeated = ["model", UserCacheSecret.bodyField, UserCacheSecret.saltField].filter(members.repeats)
        guard !repeated.isEmpty else {
            return
        }
        let names = repeated.map { "\"\($0)\"" }.joined(separator: ", ")
        throw TinfoilError.configuration("request body repeats the \(names) member\(repeated.count > 1 ? "s" : "")")
    }

    /// The media type, lowercased, and its parameters, or nil for a header
    /// that doesn't parse
    static func mediaType(_ header: String?) -> (String, [String: String])? {
        guard let header else {
            return nil
        }
        var parts = header.split(separator: ";", omittingEmptySubsequences: false)
            .map { $0.trimmingCharacters(in: .whitespaces) }
        let type = parts.removeFirst().lowercased()
        guard type.split(separator: "/").count == 2 else {
            return nil
        }
        var parameters: [String: String] = [:]
        for part in parts where !part.isEmpty {
            guard let equals = part.firstIndex(of: "=") else {
                return nil
            }
            var value = String(part[part.index(after: equals)...]).trimmingCharacters(in: .whitespaces)
            if value.count >= 2, value.hasPrefix("\""), value.hasSuffix("\"") {
                value = String(value.dropFirst().dropLast())
            }
            parameters[part[..<equals].trimmingCharacters(in: .whitespaces).lowercased()] = value
        }
        return (type, parameters)
    }

    /// The upload's one non-empty `model` field.
    static func multipartModel(_ body: Data, boundary: String) throws -> String {
        guard !boundary.isEmpty else {
            throw TinfoilError.configuration("multipart upload is missing its boundary")
        }
        guard body.count <= maximumMultipartBytes else {
            throw TinfoilError.configuration("multipart upload exceeds \(maximumMultipartBytes) bytes")
        }
        guard let parts = MultipartParts(body, boundary: boundary) else {
            throw TinfoilError.configuration("invalid multipart upload")
        }
        let models = parts.all.filter { $0.name == "model" }
        guard models.count == 1, !models[0].isFile,
              let model = String(data: models[0].content, encoding: .utf8),
              !model.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        else {
            throw TinfoilError.configuration("multipart upload must contain exactly one non-empty model field")
        }
        return model
    }
}

/// The top-level members of a body that is exactly one JSON object, with the
/// byte ranges of their values as the caller wrote them
struct JSONObjectMembers {
    struct Member {
        let key: String
        /// The key as written, quotes included
        let rawKey: Range<Int>
        let value: Range<Int>
    }

    let body: Data
    let all: [Member]
    private let bytes: [UInt8]

    init?(_ body: Data) {
        guard (try? JSONSerialization.jsonObject(with: body)) is [String: Any],
              !UserCacheSecret.containsTrailingComma(in: body)
        else {
            return nil
        }
        let bytes = [UInt8](body)
        var index = 0
        UserCacheSecret.skipWhitespace(in: bytes, index: &index)
        guard index < bytes.count, bytes[index] == UInt8(ascii: "{") else {
            return nil
        }
        index += 1
        var members: [Member] = []
        UserCacheSecret.skipWhitespace(in: bytes, index: &index)
        if index < bytes.count, bytes[index] == UInt8(ascii: "}") {
            index += 1
        } else {
            while true {
                UserCacheSecret.skipWhitespace(in: bytes, index: &index)
                guard let keyEnd = UserCacheSecret.stringEnd(in: bytes, from: index),
                      let key = try? JSONSerialization.jsonObject(with: Data(bytes[index..<keyEnd]), options: .fragmentsAllowed) as? String
                else {
                    return nil
                }
                let rawKey = index..<keyEnd
                index = keyEnd
                UserCacheSecret.skipWhitespace(in: bytes, index: &index)
                guard index < bytes.count, bytes[index] == UInt8(ascii: ":") else {
                    return nil
                }
                index += 1
                UserCacheSecret.skipWhitespace(in: bytes, index: &index)
                guard let valueEnd = Self.valueEnd(bytes, from: index) else {
                    return nil
                }
                members.append(Member(key: key, rawKey: rawKey, value: index..<valueEnd))
                index = valueEnd
                UserCacheSecret.skipWhitespace(in: bytes, index: &index)
                guard index < bytes.count else {
                    return nil
                }
                index += 1
                if bytes[index - 1] == UInt8(ascii: "}") {
                    break
                }
                guard bytes[index - 1] == UInt8(ascii: ",") else {
                    return nil
                }
            }
        }
        UserCacheSecret.skipWhitespace(in: bytes, index: &index)
        guard index == bytes.count else {
            return nil
        }
        self.body = body
        self.bytes = bytes
        self.all = members
    }

    /// The value of the last member named name, as written
    func raw(_ name: String) -> Data? {
        all.last { $0.key == name }.map { Data(bytes[$0.value]) }
    }

    /// The value of the last member named name, if it is a string
    func string(_ name: String) -> String? {
        raw(name).flatMap { try? JSONSerialization.jsonObject(with: $0, options: .fragmentsAllowed) as? String }
    }

    /// Whether the object has more than one member named name
    func repeats(_ name: String) -> Bool {
        all.filter { $0.key == name }.count > 1
    }

    /// The object with each member that values names set to its value there,
    /// and those that the object lacks added at the end, in the order of
    /// values. Every other member keeps its key and value as written.
    func setting(_ values: [(name: String, value: Data)]) -> Data {
        var written = all.map { member in
            Data(bytes[member.rawKey]) + Data(":".utf8) + (values.first { $0.name == member.key }?.value ?? Data(bytes[member.value]))
        }
        for (name, value) in values where !all.contains(where: { $0.key == name }) {
            written.append(Data("\"\(name)\":".utf8) + value)
        }
        return Data("{".utf8) + Data(written.joined(separator: Data(",".utf8))) + Data("}".utf8)
    }

    /// Where the value starting at start ends: a string or container by
    /// matching its delimiters, a scalar at the next delimiter or whitespace
    private static func valueEnd(_ bytes: [UInt8], from start: Int) -> Int? {
        guard start < bytes.count else {
            return nil
        }
        switch bytes[start] {
        case UInt8(ascii: "\""), UInt8(ascii: "{"), UInt8(ascii: "["):
            return UserCacheSecret.valueEnd(in: bytes, from: start)
        default:
            var index = start
            while index < bytes.count, !",}] \t\n\r".utf8.contains(bytes[index]) {
                index += 1
            }
            return index > start ? index : nil
        }
    }
}

/// The parts of a multipart/form-data body, enough to find its form fields
struct MultipartParts {
    struct Part {
        let name: String?
        let isFile: Bool
        let content: Data
    }

    let all: [Part]

    init?(_ body: Data, boundary: String) {
        let delimiter = Data("--\(boundary)".utf8)
        let crlf = Data("\r\n".utf8)
        // The first delimiter opens the body or starts a line after the
        // preamble; a "--boundary" inside a preamble line is not one.
        let first = body.starts(with: delimiter)
            ? body.startIndex..<(body.startIndex + delimiter.count)
            : body.range(of: crlf + delimiter).map { ($0.lowerBound + 2)..<$0.upperBound }
        guard var cursor = first?.upperBound else {
            return nil
        }
        var parts: [Part] = []
        while true {
            if body[cursor...].starts(with: Data("--".utf8)) {
                break
            }
            // Transport padding may follow the delimiter.
            while cursor < body.endIndex, body[cursor] == 0x20 || body[cursor] == 0x09 {
                cursor += 1
            }
            guard body[cursor...].starts(with: crlf) else {
                return nil
            }
            cursor += 2
            guard let headersEnd = body.range(of: Data("\r\n\r\n".utf8), in: cursor..<body.endIndex),
                  let next = body.range(of: crlf + delimiter, in: headersEnd.upperBound..<body.endIndex)
            else {
                return nil
            }
            let headers = String(decoding: body[cursor..<headersEnd.lowerBound], as: UTF8.self)
            parts.append(Self.part(headers: headers, content: body[headersEnd.upperBound..<next.lowerBound]))
            cursor = next.upperBound
        }
        all = parts
    }

    private static func part(headers: String, content: Data) -> Part {
        for line in headers.components(separatedBy: "\r\n") {
            guard let colon = line.firstIndex(of: ":"),
                  line[..<colon].trimmingCharacters(in: .whitespaces).caseInsensitiveCompare("Content-Disposition") == .orderedSame,
                  let (disposition, parameters) = GatewayRequest.mediaType(
                      // The disposition has the media type's grammar but no slash.
                      "x/" + line[line.index(after: colon)...].trimmingCharacters(in: .whitespaces)
                  ),
                  disposition == "x/form-data"
            else {
                continue
            }
            return Part(name: parameters["name"], isFile: parameters["filename"] != nil, content: Data(content))
        }
        return Part(name: nil, isFile: false, content: Data(content))
    }
}
