import Foundation

/// Errors that can occur when using the Tinfoil clients, in three
/// categories: configuration, network and attestation. Each case carries a
/// struct of details, as `DecodingError` does, so a detail can be added
/// without breaking callers. Errors from the inference API itself keep their
/// own types.
public enum TinfoilError: Error, Equatable {
    /// The caller's arguments or client configuration are invalid, as is a
    /// request the client refuses to send, such as one leaving the verified
    /// enclave. Retrying will not help.
    case configurationError(Configuration)
    /// A request failed on the network: the attestation material couldn't be
    /// fetched, a response wasn't HTTP, or an EHBP response's body ended early.
    case networkError(Network)
    /// The enclave's evidence, the policy or the channel binding was rejected,
    /// including by a `verificationCheck` callback, or an EHBP response failed
    /// EHBP's authentication.
    case attestationError(Attestation)

    /// Details of a configuration error
    public struct Configuration: Equatable, Sendable {
        public let message: String
    }

    /// Details of a network error
    public struct Network: Equatable, Sendable {
        public let message: String
        /// Set when the request failed in transit, as when offline or timed
        /// out. Neither this nor `status` is set when the SDK refused the
        /// response itself, as for one too large or a redirect off HTTPS.
        public let urlError: URLError?
        /// Set when the server answered with an HTTP error status
        public let status: Int?
    }

    /// Details of an attestation error
    public struct Attestation: Equatable, Sendable {
        public let message: String
        /// The cause of the error when the verifier rejected the attestation
        /// document with a report: the verifier's error, with the layer that
        /// rejected the document and the report that shows the step that
        /// failed and the facts that the steps before it established. It is
        /// nil for every other attestation error, whose message alone says
        /// what failed: expired verified facts, a rejection by a
        /// `verificationCheck`, a channel-binding failure, an EHBP response
        /// that failed EHBP's authentication, or a rejection that the
        /// verifier reported without a report, whose message leads with the
        /// layer, as in "quote: <detail>". It is diagnostic: choose what to
        /// do from the category, not from the report.
        public let verificationError: VerificationError?
    }

    /// The error's message, whatever its category
    public var message: String {
        switch self {
        case .configurationError(let details):
            return details.message
        case .networkError(let details):
            return details.message
        case .attestationError(let details):
            return details.message
        }
    }
}

/// Shorthand the SDK throws with, each building its case's details: for
/// example, `.attestation("rejected")` is
/// `.attestationError(Attestation(message: "rejected", verificationError: nil))`.
extension TinfoilError {
    static func configuration(_ message: String) -> TinfoilError {
        .configurationError(Configuration(message: message))
    }

    static func network(_ message: String, urlError: URLError? = nil, status: Int? = nil) -> TinfoilError {
        .networkError(Network(message: message, urlError: urlError, status: status))
    }

    static func attestation(
        _ message: String,
        verificationError: VerificationError? = nil
    ) -> TinfoilError {
        .attestationError(Attestation(message: message, verificationError: verificationError))
    }
}

extension TinfoilError {
    /// The same error, with host on the report that its `verificationError`
    /// carries, if it carries one
    func withReportHost(_ host: String) -> TinfoilError {
        guard case .attestationError(let failure) = self, let rejected = failure.verificationError else {
            return self
        }
        return .attestation(
            failure.message,
            verificationError: VerificationError(layer: rejected.layer, message: rejected.message, report: rejected.report.withHost(host))
        )
    }
}

/// A layer of the verifier: one step of a `VerificationReport`, and the layer
/// that a `VerificationError` names as having rejected the document. More
/// layers may be added, so match the ones you handle and tolerate any other.
public struct VerificationLayer: RawRepresentable, Hashable, Sendable, Codable, CustomStringConvertible {
    /// A document that can't be parsed or isn't bound to the request
    public static let envelope = VerificationLayer(rawValue: "envelope")
    /// Reference values that fail to authenticate
    public static let provenance = VerificationLayer(rawValue: "provenance")
    /// Hardware evidence that isn't authentic
    public static let quote = VerificationLayer(rawValue: "quote")
    /// Authentic evidence that doesn't satisfy the policy
    public static let policy = VerificationLayer(rawValue: "policy")

    public let rawValue: String

    public init(rawValue: String) {
        self.rawValue = rawValue
    }

    public var description: String { rawValue }
}

/// Gives `localizedDescription` and `description` the category and the
/// message, as in "configuration error: no API key was given", rather than
/// Foundation's generic "The operation couldn't be completed" with an enum
/// case number. `message` alone omits the category.
extension TinfoilError: LocalizedError, CustomStringConvertible {
    /// The category's name, as it leads the error's description:
    /// "configuration error", "network error" or "attestation error"
    public var category: String {
        switch self {
        case .configurationError: "configuration error"
        case .networkError: "network error"
        case .attestationError: "attestation error"
        }
    }

    public var errorDescription: String? {
        description
    }

    public var description: String {
        "\(category): \(message)"
    }
}
