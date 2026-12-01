import Foundation

#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

/// A client for one of Tinfoil's routers, which forwards requests to the
/// enclaves serving each model. It picks and verifies a router before its
/// initializer returns, then sends only to that router, verifying it again
/// once the verification expires or the router rejects its key.
///
/// It exists only while the router is Tinfoil's default route. For inference
/// that doesn't depend on the route, use `OpenAIClient(apiKey:…)`.
public final class RouterHTTPClient: Sendable {
    let connection: EnclaveConnection

    /// Picks the first candidate router that verifies, and otherwise the
    /// fallback router, `inference.tinfoil.sh`, and verifies it. Candidates
    /// come from `https://atc.tinfoil.sh/router-attestation`, or from the
    /// `fetchRouterAttestation` option, each together with its attestation
    /// document for a fresh nonce; a candidate that fails verification is
    /// excluded from the next fetch. A fetch that fails ends discovery with
    /// the fallback, as do 30 seconds of discovery. When the caller is
    /// cancelled, this throws `CancellationError` rather than fall back.
    /// Each call discovers again, whatever the options; the client then
    /// verifies the router that it chose again by itself, without
    /// discovery. The configuration is checked before any network I/O.
    /// Without a non-empty `userCacheSecret`, the client uses the secret that
    /// is generated once per process; when it can't be generated, this
    /// throws `SecureRandomError`, before any network I/O.
    ///
    /// - Parameter options: The client's options; each one's default applies
    ///   when it is not set
    public convenience init(options: RouterOptions = RouterOptions()) async throws {
        try options.fetchAttestation?.relayURL.map { try EnclaveConnection.validateRelayURL($0) }
        try options.fetchRouterAttestation?.relayURL.map { try EnclaveConnection.validateRelayURL($0) }
        try await self.init(verifying: EnclaveConnection.router(
            attestor: Attestor(
                verifier: try GoAttestationVerifier(trust: nil, policy: options.policy),
                verificationCheck: options.verificationCheck,
                fetchAttestation: options.fetchAttestation,
                fetchRouterAttestation: options.fetchRouterAttestation ?? .tinfoil
            ),
            transportMode: options.transport.mode,
            baseURL: options.transport.proxyURL,
            userCacheSecret: options.userCacheSecret,
            onVerificationAttempt: options.onVerificationAttempt
        ))
    }

    /// Verifies connection before the client is handed out. Discovery leaves
    /// its fallback router unverified, so this verifies it.
    init(verifying connection: EnclaveConnection) async throws {
        try await connection.ensureUsable()
        self.connection = connection
    }

    /// Closes the client: later requests and verifications fail with
    /// `TinfoilError.configurationError`, from this client and from any
    /// OpenAI client built over it, and a verification in progress is
    /// cancelled. Requests already sent finish. Closing again does nothing.
    public func close() async {
        await connection.close()
    }

    /// How the client protects its requests
    public var transport: Transport { connection.transport }

    /// The URL that requests are sent to: the EHBP proxy URL, or the
    /// router's own origin when the client connects directly. Relative URLs
    /// passed to `data(for:)` resolve against it.
    public var baseURL: URL { connection.baseURL }

    /// The host of the router the client chose. It stays the router's host
    /// when requests go through a proxy.
    public var enclave: String { connection.enclave }

    /// The report of the verification that the client's requests are bound
    /// to now, the chosen router's, without I/O: the latest successful
    /// verification while it is fresh, before its verified facts'
    /// `freshnessExpiresAt`, and has not been discarded. It is nil before
    /// the first successful verification, after a failure discarded the
    /// verification, such as a `reverify()` that failed with
    /// `TinfoilError.attestationError` or the router's rejection of the
    /// verified key, and once the verification has expired, until a later
    /// verification succeeds. A `reverify()` that
    /// fails in any other way, such as with a `TinfoilError.networkError`,
    /// leaves it unchanged while it is fresh, though `lastVerificationAttempt`
    /// then returns the failure.
    ///
    /// The client doesn't verify again in the background, so after expiry it
    /// is nil until the next request or `ensureVerified()` verifies again.
    /// It holds at the time of the call: the verification can expire right
    /// after. Use `ensureVerified()` to check that requests can be sent,
    /// verifying when needed.
    public var currentVerification: VerificationReport? {
        get async { await connection.currentVerification }
    }

    /// The outcome of the client's most recent attempt to verify the router
    /// that it chose, without I/O, or nil before the first: the attempt's
    /// report if it passed, and otherwise the error that the client reported
    /// for it.
    /// When the verifier rejected the document, the error is
    /// `TinfoilError.attestationError`, whose `verificationError` carries the
    /// report that shows the step that failed; an attempt that failed before
    /// the verifier ran, such as a failed fetch, or that the
    /// `verificationCheck` rejected, has none. Every attempt counts: the first
    /// verification, retries, and every verification again, so a failure
    /// replaces an earlier success.
    ///
    /// It doesn't check freshness, so a report that it returns may have
    /// expired or been discarded since; `currentVerification` is the
    /// verification that requests are bound to now.
    public var lastVerificationAttempt: Result<VerificationReport, TinfoilError>? {
        get async { await connection.lastVerificationAttempt }
    }

    /// Returns the report of a verification that is valid now, verifying
    /// first only if the cached one has expired. A returned report means
    /// requests can be sent.
    @discardableResult
    public func ensureVerified() async throws -> VerificationReport {
        try await connection.ensureVerified()
    }

    /// Verifies the router again, even if the cached verification is still
    /// valid. It stays with the router chosen at creation.
    ///
    /// If the new verification fails with `TinfoilError.attestationError`,
    /// this throws it and the client discards its cached verification, even
    /// one that is still valid: no later request is sent under it,
    /// `currentVerification` is nil, and the next request verifies again,
    /// failing while the problem persists. Other failures, such as a
    /// `TinfoilError.networkError` or a cancellation, keep a cached
    /// verification that is still valid, which `currentVerification` still
    /// returns. Requests already in flight finish. Either way, the failed
    /// attempt becomes `lastVerificationAttempt`. It returns the new report.
    /// Cancelling the call ends only its own wait: the verification that it
    /// started or joined still finishes, and its outcome becomes
    /// `lastVerificationAttempt`.
    @discardableResult
    public func reverify() async throws -> VerificationReport {
        try await connection.reverify()
    }

    /// Loads a request from the router, as `URLSession.data(for:)` does. See
    /// `EnclaveHTTPClient.data(for:)`; the same rules apply.
    public func data(for request: URLRequest) async throws -> (Data, HTTPURLResponse) {
        try await connection.data(for: request)
    }

    /// Loads a URL from the router, as `URLSession.data(from:)` does.
    public func data(from url: URL) async throws -> (Data, HTTPURLResponse) {
        try await connection.data(from: url)
    }

    /// Sends a request to the router and returns its response with the body
    /// still streaming and its session recovery token. See
    /// `EnclaveHTTPClient.recoverableBytes(for:)`; the same rules apply.
    public func recoverableBytes(for request: URLRequest) async throws -> RecoverableResponse {
        try await connection.recoverableBytes(for: request)
    }
}
