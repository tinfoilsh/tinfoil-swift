import Foundation

/// The SDK's half of attestation: it fetches each document with its own
/// networking and hands the bytes to the TinfoilGo verifier, which makes every
/// trust decision. It keeps no state; callers decide when to attest again.
struct Attestor: Sendable {
    typealias Fetch = @Sendable (URL) async throws -> Data

    /// A router that discovery verified, and the host that its router
    /// attestation fetch named
    struct DiscoveredRouter: Sendable {
        let host: String
        let report: VerificationReport
    }

    private let verifier: any AttestationVerifier
    private let fetch: Fetch
    private let retryDelay: TimeInterval
    private let discoveryTimeout: TimeInterval
    private let now: @Sendable () -> ContinuousClock.Instant
    private let verificationCheck: VerificationCheck?
    /// The caller's way of obtaining documents, in place of `fetch`
    private let fetchAttestation: AttestationFetcher?
    /// How discovery obtains each candidate router and its document
    private let fetchRouterAttestation: RouterAttestationFetcher

    /// - Parameters:
    ///   - retryDelay: Wait before the one retry of a failed fetch or
    ///     verification
    ///   - discoveryTimeout: How long fetching and verifying candidate
    ///     routers may take together before the fallback router is used
    ///   - now: The monotonic clock the discovery deadline is measured on, so
    ///     a change to the wall clock cannot move it.
    ///   - verificationCheck: The caller's check on each enclave whose evidence
    ///     verifies.
    ///   - fetchAttestation: How documents are obtained; nil fetches them with
    ///     `fetch`, directly from each enclave.
    ///   - fetchRouterAttestation: How discovery obtains each candidate
    ///     router together with its document; Tinfoil's endpoint by default.
    init(
        verifier: any AttestationVerifier,
        fetch: @escaping Fetch = { try await DocumentFetcher().fetch($0) },
        retryDelay: TimeInterval = 1,
        discoveryTimeout: TimeInterval = 30,
        now: @escaping @Sendable () -> ContinuousClock.Instant = { .now },
        verificationCheck: VerificationCheck? = nil,
        fetchAttestation: AttestationFetcher? = nil,
        fetchRouterAttestation: RouterAttestationFetcher = .tinfoil
    ) {
        self.verifier = verifier
        self.fetch = fetch
        self.retryDelay = retryDelay
        self.discoveryTimeout = discoveryTimeout
        self.now = now
        self.verificationCheck = verificationCheck
        self.fetchAttestation = fetchAttestation
        self.fetchRouterAttestation = fetchRouterAttestation
    }

    /// Throws the configuration error that every verification against pin
    /// would end in, without any I/O.
    func checkPinVerifiability(_ pin: Pin) throws {
        try verifier.checkPinVerifiability(pin)
    }

    /// Verifies host against pin, fetching through relay when it is not nil.
    /// A failed fetch or verification is retried once against fresh evidence;
    /// a configuration error is not. The failed attempt that is retried is
    /// passed to `retried` before the retry starts; the outcome of the last
    /// attempt is the result.
    func attest(
        host: String,
        relay: String?,
        pin: Pin,
        retried: @Sendable (TinfoilError) async -> Void = { _ in }
    ) async throws -> VerificationReport {
        let verified: VerificationReport
        do {
            verified = try await verifyOnce(host: host, relay: relay, pin: pin)
        } catch let error as TinfoilError where error.isRetryable {
            await retried(error)
            try await Task.sleep(nanoseconds: UInt64(retryDelay * 1_000_000_000))
            verified = try await verifyOnce(host: host, relay: relay, pin: pin)
        }
        return try accepted(verified, host: host)
    }

    /// A fresh random challenge for a document that the caller obtains
    /// itself and passes to `attest(document:nonce:host:pin:)`
    func newNonce() -> Data {
        verifier.newNonce()
    }

    /// Verifies document, which the caller obtained for nonce as the document
    /// of host, against pin, with the steps that `attest(host:relay:pin:)`
    /// runs on a document that it fetched itself. It makes one attempt: a
    /// retry would need a new document that answers a new nonce.
    func attest(document: Data, nonce: Data, host: String, pin: Pin) throws -> VerificationReport {
        try accepted(verify(document: document, nonce: nonce, host: host, pin: pin), host: host)
    }

    /// Returns the host and report of the first candidate router that
    /// verifies against the router pin, or nil when none does. The caller
    /// then uses the fallback router, which it verifies itself.
    ///
    /// Each candidate comes from `fetchRouterAttestation` with a fresh nonce
    /// and the hosts that discovery has rejected so far, and its document is
    /// verified against that nonce as the document of the host that the
    /// fetch named, once, without a retry. A rejected candidate is excluded
    /// from the next fetch. A fetch that fails in any way ends discovery with
    /// the fallback, as does reaching discoveryTimeout, which bounds every
    /// fetch and verification together. The caller's cancellation is thrown,
    /// rather than falling back.
    ///
    /// - Parameters:
    ///   - requiresHPKEKey: Whether a candidate is rejected when its verified
    ///     facts endorse no usable HPKE key, as one for EHBP is.
    ///   - onVerificationAttempt: Called with each candidate that is verified
    ///     and the outcome of its attempt, the chosen router included. An
    ///     attempt that the deadline or the caller cancelled is not reported.
    func discoverRouter(
        requiresHPKEKey: Bool = false,
        onVerificationAttempt: VerificationCallback? = nil
    ) async throws -> DiscoveredRouter? {
        let discovered = await firstVerifiedRouter(
            pin: TinfoilConstants.routerPin,
            requiresHPKEKey: requiresHPKEKey,
            onVerificationAttempt: onVerificationAttempt
        )
        try Task.checkCancellation()
        return discovered
    }

    /// The first candidate that verifies before discoveryTimeout, or nil.
    /// Reaching the deadline cancels the fetch in flight, and discovery
    /// returns then even if a caller's fetcher ignores the cancellation.
    private func firstVerifiedRouter(
        pin: Pin,
        requiresHPKEKey: Bool,
        onVerificationAttempt: VerificationCallback?
    ) async -> DiscoveredRouter? {
        let deadline = now().advanced(by: .seconds(discoveryTimeout))
        let discovered = try? await untilDeadline(discoveryTimeout) { () -> DiscoveredRouter? in
            var excluded: [String] = []
            // The deadline can pass before the timer cancels this task, as
            // when a fetch's own timeout ends with it.
            while !Task.isCancelled, now() < deadline {
                let nonce = verifier.newNonce()
                guard let candidate = try? await fetchRouterAttestation(nonce: nonce, exclude: excluded) else {
                    return nil
                }
                let (host, document) = candidate
                // This runs in a task of its own, outside any actor, so the
                // callback can call the client. Once the deadline or the
                // caller has cancelled discovery, a candidate that is still
                // being fetched or verified is abandoned, so it isn't
                // reported.
                guard !Task.isCancelled else {
                    return nil
                }
                do {
                    let verified = try verifyCandidate(document: document, nonce: nonce, host: host, pin: pin, requiresHPKEKey: requiresHPKEKey)
                    guard !Task.isCancelled else {
                        return nil
                    }
                    onVerificationAttempt?(host, .success(verified))
                    return DiscoveredRouter(host: host, report: verified)
                } catch let error as TinfoilError {
                    guard !Task.isCancelled else {
                        return nil
                    }
                    onVerificationAttempt?(host, .failure(error))
                }
                excluded.append(host)
            }
            return nil
        }
        return discovered ?? nil
    }

    /// Verifies document, which a router attestation fetch returned for
    /// nonce, as the document of host, with the steps that every attempt
    /// runs: the verifier, the verification check, and, when
    /// requiresHPKEKey, the HPKE key that EHBP seals to.
    private func verifyCandidate(document: Data, nonce: Data, host: String, pin: Pin, requiresHPKEKey: Bool) throws -> VerificationReport {
        let verified = try attest(document: document, nonce: nonce, host: host, pin: pin)
        // A document without the key that the transport binds to can't
        // carry requests, so the candidate is rejected.
        if requiresHPKEKey {
            _ = try verified.passedFacts().ehbpPublicKey()
        }
        return verified
    }

    private func verifyOnce(host: String, relay: String?, pin: Pin) async throws -> VerificationReport {
        let nonce = verifier.newNonce()
        let document: Data
        if let fetchAttestation {
            document = try await fetchAttestation(host: host, nonce: nonce)
        } else {
            document = try await fetch(verifier.attestationURL(host: host, relay: relay, nonce: nonce))
        }
        return try verify(document: document, nonce: nonce, host: host, pin: pin)
    }

    /// Runs the verifier on document, fetched for host with nonce. Every
    /// attempt runs the verifier here, so this is where its report, and the
    /// report that a rejection carries, gets the host that was contacted: the
    /// verifier, and the bridge under it, know only the document.
    private func verify(document: Data, nonce: Data, host: String, pin: Pin) throws -> VerificationReport {
        do {
            return try verifier.verify(document: document, nonce: nonce, pin: pin).withHost(host)
        } catch let error as TinfoilError {
            throw error.withReportHost(host)
        }
    }

    /// A rejection is a decision about this evidence, so callers check it
    /// outside any retry; during discovery the router is excluded instead.
    /// The check sees only the verified facts, never a report.
    private func accepted(_ report: VerificationReport, host: String) throws -> VerificationReport {
        let facts = try report.passedFacts()
        // HPKE key items that no platform could seal to fail under either
        // transport, before the caller's check sees them.
        try facts.checkHPKEItems()
        guard let verificationCheck else {
            return report
        }
        do {
            try verificationCheck(facts)
        } catch {
            throw TinfoilError.attestation("verification check rejected \(host): \(error)")
        }
        return report
    }
}

private extension TinfoilError {
    var isRetryable: Bool {
        switch self {
        case .networkError, .attestationError:
            return true
        default:
            return false
        }
    }
}
