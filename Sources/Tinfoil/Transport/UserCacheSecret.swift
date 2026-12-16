import CryptoKit
import Foundation
import Security

/// Provisions the per-user prompt-cache secret defined by the secure prompt
/// caching contract. The enclave derives the request's prefix-cache namespace
/// from it: requests carrying the same secret (under the same API identity)
/// share cached prompt prefixes, requests carrying different secrets cannot
/// observe each other's cache timing.
///
/// A client of Tinfoil's inference routes, `RouterHTTPClient` or
/// `GatewayHTTPClient`, resolves a request's root secret in this order:
///
///  1. a non-empty per-request `user_cache_secret` field in the body, e.g.
///     set via `ChatQuery.extraBody`,
///  2. the client's `userCacheSecret` option; the drop-in
///     `OpenAIClient(apiKey:…)` sets none, so for it only steps 1 and 3
///     apply,
///  3. a random secret generated in memory once per process, which every
///     client in the process shares.
///
/// A client of an enclave that the caller names adds none, and sends request
/// bodies as they are.
///
/// The SDK reads no environment variable or file for the secret. The
/// generated secret lasts only as long as the process, so an application that
/// wants a stable secret across processes or devices passes `userCacheSecret`
/// itself.
///
/// The root secret never leaves the client: the body carries a secret and a
/// salt derived from it, which are set before the body is sealed, so that
/// they are only ever visible to the verified enclave.
internal enum UserCacheSecret {
    /// The request-body field of the secret. A non-empty string scopes the
    /// prompt cache to that secret.
    static let bodyField = "user_cache_secret"
    /// The request-body field of the cache salt, which an enclave that does
    /// not read `bodyField` scopes the prompt cache by
    static let saltField = "cache_salt"
    // The labels under which the secret and the salt that a body carries are
    // derived from the root secret, as every SDK derives them.
    private static let secretLabel = "tinfoil/client-cache-secret/v1"
    private static let saltLabel = "tinfoil/client-cache-salt/v2"

    /// OpenAI-compatible endpoints whose bodies carry the field. Matched by
    /// suffix with no `/v1` prefix required, so custom base URLs
    /// (path-prefixed proxies or `/v1`-less roots) still qualify. Other
    /// endpoints (embeddings, audio, files) are excluded: their engines do
    /// not prefix-cache and may reject unknown fields.
    static let eligiblePathSuffixes = [
        "/chat/completions",
        "/completions",
        "/responses",
    ]

    // MARK: - Resolution

    /// Resolves the client-level secret: the explicit `userCacheSecret`
    /// parameter when it is non-empty, and otherwise the process's secret,
    /// which `process` generates on first use. Throws `SecureRandomError`
    /// when the secret has to be generated and the system generator fails.
    static func resolve(explicit: String?, process: ProcessSecret = processSecret) throws -> String {
        if let explicit, !explicit.isEmpty {
            return explicit
        }
        return try process.value()
    }

    /// The 256-bit random secret, hex-encoded, that every client in the
    /// process shares when none is given. Generated on first use and never
    /// persisted.
    static let processSecret = ProcessSecret()

    /// Fills its argument with random bytes, returning `errSecSuccess` or
    /// the status of the failure, as `SecRandomCopyBytes` does.
    typealias RandomSource = @Sendable (inout [UInt8]) -> OSStatus

    /// The system's secure random number generator
    static let systemRandom: RandomSource = { bytes in
        SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes)
    }

    /// Returns a fresh 256-bit random secret, hex-encoded. Never falls back
    /// to a weak generator: if the generator fails, it throws
    /// `SecureRandomError` with the generator's status rather than return a
    /// predictable value.
    static func generate(using random: RandomSource = systemRandom) throws -> String {
        var bytes = [UInt8](repeating: 0, count: 32)
        let status = random(&bytes)
        guard status == errSecSuccess else {
            throw SecureRandomError(status: status)
        }
        return bytes.map { String(format: "%02x", $0) }.joined()
    }

    /// A secret that is generated on first use and then kept. A generation
    /// that fails stores nothing, so that the next use tries again.
    final class ProcessSecret: @unchecked Sendable {
        private let lock = NSLock()
        private let random: RandomSource
        private var secret: String?

        init(random: @escaping RandomSource = UserCacheSecret.systemRandom) {
            self.random = random
        }

        /// The secret, generating it when no earlier call has; throws
        /// `SecureRandomError` when that generation fails.
        func value() throws -> String {
            lock.lock()
            defer { lock.unlock() }
            if let secret {
                return secret
            }
            let generated = try UserCacheSecret.generate(using: random)
            secret = generated
            return generated
        }
    }

    // MARK: - Injection

    /// Applies the client-level secret to an outgoing request, returning the
    /// body to hand to the sealing client: the injected bytes when the
    /// request is eligible, the caller's original bytes otherwise. When the
    /// body changes, any Content-Length entry in `headers` is updated to
    /// describe the injected bytes.
    static func provision(
        request: URLRequest,
        headers: inout [String: String],
        clientSecret: String
    ) -> Data? {
        guard !clientSecret.isEmpty,
              let body = request.httpBody,
              isEligible(method: request.httpMethod, path: request.url?.path ?? "", body: body),
              let members = JSONObjectMembers(body),
              !members.repeats(bodyField),
              let injected = scope(members, clientSecret: clientSecret)?.body
        else {
            return request.httpBody
        }
        for key in headers.keys where key.caseInsensitiveCompare("Content-Length") == .orderedSame {
            headers[key] = String(injected.count)
        }
        return injected
    }

    /// Reports whether the request can carry the field: a POST with a body
    /// to one of the supported endpoints.
    static func isEligible(method: String?, path: String, body: Data?) -> Bool {
        guard method?.uppercased() == "POST", let body, !body.isEmpty else {
            return false
        }
        return eligiblePathSuffixes.contains { path.hasSuffix($0) }
    }

    /// The body that members make once its `user_cache_secret` and
    /// `cache_salt` are the secret and the salt derived from root, the
    /// body's root secret: its own non-empty string `user_cache_secret`, and
    /// otherwise clientSecret. Every other member keeps the caller's bytes.
    /// Returns nil without a root secret.
    static func scope(_ members: JSONObjectMembers, clientSecret: String) -> (body: Data, root: String)? {
        let own = members.string(bodyField) ?? ""
        let root = own.isEmpty ? clientSecret : own
        guard !root.isEmpty else {
            return nil
        }
        let derived = [(bodyField, secretLabel), (saltField, saltLabel)].map { field, label in
            let value = derive(root, label: label).withUnsafeBytes { Data($0) }.base64EncodedString()
                .replacingOccurrences(of: "+", with: "-")
                .replacingOccurrences(of: "/", with: "_")
                .replacingOccurrences(of: "=", with: "")
            return (field, Data("\"\(value)\"".utf8))
        }
        return (members.setting(derived), root)
    }

    /// The key that label derives from root, a root secret, alone: no
    /// credential and no model enters a derivation.
    static func derive(_ root: String, label: String) -> SymmetricKey {
        HKDF<SHA256>.deriveKey(
            inputKeyMaterial: SymmetricKey(data: Data(root.utf8)),
            info: Data(label.utf8),
            outputByteCount: SHA256.byteCount
        )
    }

    static func skipWhitespace(in bytes: [UInt8], index: inout Int) {
        while index < bytes.count,
              bytes[index] == 0x20 || bytes[index] == 0x09
                || bytes[index] == 0x0A || bytes[index] == 0x0D {
            index += 1
        }
    }

    static func stringEnd(in bytes: [UInt8], from start: Int) -> Int? {
        guard start < bytes.count, bytes[start] == UInt8(ascii: "\"") else {
            return nil
        }
        var index = start + 1
        var escaped = false
        while index < bytes.count {
            let byte = bytes[index]
            if escaped {
                escaped = false
            } else if byte == UInt8(ascii: "\\") {
                escaped = true
            } else if byte == UInt8(ascii: "\"") {
                return index + 1
            }
            index += 1
        }
        return nil
    }

    static func valueEnd(in bytes: [UInt8], from start: Int) -> Int? {
        guard start < bytes.count else {
            return nil
        }
        if bytes[start] == UInt8(ascii: "\"") {
            return stringEnd(in: bytes, from: start)
        }
        if bytes[start] == UInt8(ascii: "{") || bytes[start] == UInt8(ascii: "[") {
            var index = start
            var depth = 0
            var inString = false
            var escaped = false
            while index < bytes.count {
                let byte = bytes[index]
                if inString {
                    if escaped {
                        escaped = false
                    } else if byte == UInt8(ascii: "\\") {
                        escaped = true
                    } else if byte == UInt8(ascii: "\"") {
                        inString = false
                    }
                } else if byte == UInt8(ascii: "\"") {
                    inString = true
                } else if byte == UInt8(ascii: "{") || byte == UInt8(ascii: "[") {
                    depth += 1
                } else if byte == UInt8(ascii: "}") || byte == UInt8(ascii: "]") {
                    depth -= 1
                    if depth == 0 {
                        return index + 1
                    }
                }
                index += 1
            }
            return nil
        }

        var index = start
        while index < bytes.count,
              bytes[index] != UInt8(ascii: ","),
              bytes[index] != UInt8(ascii: "}") {
            index += 1
        }
        var end = index
        while end > start,
              bytes[end - 1] == 0x20 || bytes[end - 1] == 0x09
                || bytes[end - 1] == 0x0A || bytes[end - 1] == 0x0D {
            end -= 1
        }
        return end > start ? end : nil
    }

    /// `JSONSerialization` accepts trailing commas on some platforms even
    /// though they are not valid JSON.
    static func containsTrailingComma(in body: Data) -> Bool {
        let bytes = [UInt8](body)
        var inString = false
        var escaped = false
        for index in bytes.indices {
            let byte = bytes[index]
            if inString {
                if escaped {
                    escaped = false
                } else if byte == UInt8(ascii: "\\") {
                    escaped = true
                } else if byte == UInt8(ascii: "\"") {
                    inString = false
                }
            } else if byte == UInt8(ascii: "\"") {
                inString = true
            } else if byte == UInt8(ascii: "}") || byte == UInt8(ascii: "]") {
                var previous = index
                while previous > bytes.startIndex {
                    previous -= 1
                    let candidate = bytes[previous]
                    if candidate == UInt8(ascii: ",") {
                        return true
                    }
                    if candidate != 0x20 && candidate != 0x09 && candidate != 0x0A && candidate != 0x0D {
                        break
                    }
                }
            }
        }
        return false
    }
}
