import Foundation

/// Default configuration constants for Tinfoil
enum TinfoilConstants {
    /// Default GitHub repository for the inference proxy
    static let defaultGithubRepo = "tinfoilsh/confidential-model-router"

    // Tinfoil owns the router's name in both namespaces.
    static let routerPin = Pin(repo: defaultGithubRepo, project: defaultGithubRepo)

    /// Name this SDK reports in attestation requests and verification records
    static let sdkName = "tinfoil-swift"

    /// Version of this SDK. The release workflow requires the release tag to be
    /// `v` followed by this value.
    static let sdkVersion = "0.9.0-rc.8"

    /// Serves a candidate router together with its attestation document, at
    /// `router-attestation` under it, when no router source is configured
    internal static let routerAttestationBaseURL = URL(string: "https://atc.tinfoil.sh")!

    /// The response header that names the router whose document a router
    /// attestation fetch returns
    internal static let routerHostHeader = "Tinfoil-Router-Host"

    /// The largest attestation document that a client accepts, however it
    /// was obtained
    internal static let maximumDocumentBytes = 32 << 20

    /// Router used when no discovered router verifies
    internal static let fallbackEnclave = "inference.tinfoil.sh"

    /// Error domain for URL parsing errors
    internal static let urlHelpersErrorDomain = "sh.tinfoil.url-helpers"

    /// Error code for invalid URL
    internal static let invalidURLErrorCode = 1001

    /// X25519 public keys used by EHBP are always 32 bytes.
    internal static let hpkePublicKeyByteCount = 32
}
