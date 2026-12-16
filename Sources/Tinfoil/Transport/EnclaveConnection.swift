import Foundation

#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

/// One enclave's connection, shared by `EnclaveHTTPClient` and
/// `RouterHTTPClient`: its verification handle and the transport that ties
/// requests to the verified keys. Creating one does no network I/O; the
/// public clients verify it with `ensureUsable()` before they return.
final class EnclaveConnection: Sendable {
    /// How the client protects its requests
    let transportMode: TransportMode
    /// Where requests go through, when not directly to the enclave
    let proxyURL: URL?

    /// How the client protects its requests, and the proxy that it sends through
    var transport: Transport {
        transportMode == .ehbp ? .ehbp(proxyURL: proxyURL) : .tls
    }
    /// The URL requests are sent to: the `baseURL` the client was created
    /// with, or the enclave's own origin. Relative URLs passed to
    /// `data(for:)` resolve against it.
    let baseURL: URL

    /// The host of the enclave the connection verifies: the one named, or
    /// the router discovery chose. It stays the enclave's host when `baseURL`
    /// is a proxy.
    var enclave: String { handle.enclave }

    /// The pin the enclave is verified against
    var pin: Pin { handle.pin }

    let handle: EnclaveHandle
    /// The prompt-cache secret that eligible request bodies are scoped by,
    /// already resolved; empty scopes none.
    let userCacheSecret: String
    /// The EHBP sessions, sealing to one shared verified key; nil in TLS mode.
    let ehbp: EHBPChannel?
    private let send: PinnedTLS.Send
    private let stream: PinnedTLS.Stream

    /// A connection to the first router that discovery verifies, and
    /// otherwise to the fallback router, which is left unverified for the
    /// caller to verify. Discovery always runs. An unset `userCacheSecret`
    /// falls back to the process's generated secret, since this is Tinfoil's
    /// router; when that secret can't be generated, this throws
    /// `SecureRandomError` before any network I/O.
    static func router(
        attestor: Attestor,
        transportMode: TransportMode,
        baseURL: URL?,
        userCacheSecret: String?,
        processSecret: UserCacheSecret.ProcessSecret = UserCacheSecret.processSecret,
        onVerificationAttempt: VerificationCallback?
    ) async throws -> EnclaveConnection {
        // Checked before discovery, so a misconfiguration costs no network I/O.
        if let baseURL {
            try validateBaseURL(baseURL, transportMode: transportMode)
        }
        let secret = try UserCacheSecret.resolve(explicit: userCacheSecret, process: processSecret)
        // Discovery reports each router that it verifies, the chosen one
        // included, and rejects one whose keys the transport can't use.
        let discovered = try await attestor.discoverRouter(
            requiresHPKEKey: transportMode == .ehbp,
            onVerificationAttempt: onVerificationAttempt
        )
        return try EnclaveConnection(
            handle: EnclaveHandle(
                enclave: discovered?.host ?? TinfoilConstants.fallbackEnclave,
                pin: TinfoilConstants.routerPin,
                attestationRelay: nil,
                attestor: attestor,
                initial: discovered?.report,
                onVerificationAttempt: onVerificationAttempt,
                requiresHPKEKey: transportMode == .ehbp
            ),
            initial: discovered?.report,
            transportMode: transportMode,
            baseURL: baseURL,
            userCacheSecret: secret
        )
    }

    /// - Parameters:
    ///   - initial: The handle's initial verification, if it has one, so EHBP
    ///     need not wait on the handle to seal the first request.
    init(
        handle: EnclaveHandle,
        initial: VerificationReport? = nil,
        transportMode: TransportMode,
        baseURL: URL?,
        userCacheSecret: String,
        send: @escaping PinnedTLS.Send = { try await PinnedTLS.send($0, expecting: $1) },
        stream: @escaping PinnedTLS.Stream = { try await PinnedTLS.stream($0, expecting: $1) }
    ) throws {
        guard let enclaveOrigin = URL(string: "https://\(handle.enclave)/"), enclaveOrigin.host != nil else {
            throw TinfoilError.configuration("cannot form a URL for the enclave \(handle.enclave)")
        }
        let base = baseURL ?? enclaveOrigin
        try Self.validateBaseURL(base, transportMode: transportMode)
        let origin = URLHelpers.origin(from: base.absoluteString)
        self.handle = handle
        self.transportMode = transportMode
        self.proxyURL = origin == URLHelpers.origin(from: enclaveOrigin.absoluteString) ? nil : base
        self.baseURL = base
        self.userCacheSecret = userCacheSecret
        self.send = send
        self.stream = stream
        self.ehbp = transportMode == .ehbp
            ? EHBPChannel(origin: origin, enclaveURL: "https://\(handle.enclave)", handle: handle, initial: initial, userCacheSecret: userCacheSecret)
            : nil
    }

    /// Refuses an EHBP proxy URL on the enclave's own origin, which would send
    /// requests directly to the enclave under the name of a proxy.
    static func refuseEnclaveOriginProxy(_ proxyURL: URL, enclave: String) throws {
        let enclaveOrigin = URLHelpers.origin(from: "https://\(enclave)/")
        guard URLHelpers.origin(from: proxyURL.absoluteString) != enclaveOrigin else {
            throw TinfoilError.configuration(
                "invalid proxy URL: \(enclaveOrigin) is the enclave's own origin; leave the proxy URL nil to connect directly"
            )
        }
    }

    /// Refuses a relay URL under the rules of an EHBP proxy URL: HTTPS, or
    /// HTTP to a loopback host, with a host and without credentials, a query
    /// or a fragment.
    static func validateRelayURL(_ url: URL) throws {
        do {
            try validateBaseURL(url, transportMode: .ehbp)
        } catch let error as TinfoilError {
            throw TinfoilError.configuration("invalid relay URL: \(error.message)")
        }
    }

    /// Refuses a base URL that isn't HTTPS, which would expose request
    /// headers, or that has no host, carries credentials, or has a query or
    /// a fragment, even an empty one, since request paths join under it.
    /// Under EHBP, HTTP is accepted when the host as written is localhost or
    /// a loopback IP address, whose traffic never leaves the machine, as for
    /// a local development proxy or a sidecar.
    static func validateBaseURL(_ url: URL, transportMode: TransportMode) throws {
        // A query or fragment, even an empty one, would not survive joining a
        // request path under the base URL. The message doesn't echo the URL,
        // whose query may hold a secret.
        guard !url.absoluteString.contains(where: { $0 == "?" || $0 == "#" }) else {
            throw TinfoilError.configuration("invalid base URL: a base URL must not carry a query or a fragment")
        }
        let scheme = url.scheme?.lowercased()
        guard scheme == "https" || scheme == "http", url.host != nil, url.user == nil, url.password == nil else {
            throw TinfoilError.configuration(
                "invalid base URL \(url.absoluteString): it must be HTTPS, to protect request headers, and carry no credentials"
            )
        }
        guard scheme == "https" || (transportMode == .ehbp && URLHelpers.hasLoopbackHost(url)) else {
            throw TinfoilError.configuration(
                transportMode == .ehbp
                    ? "invalid base URL \(url.absoluteString): HTTPS is required to protect request headers; HTTP is allowed only for localhost or a loopback IP address"
                    : "invalid base URL \(url.absoluteString): the TLS transport requires HTTPS"
            )
        }
    }

    /// Refuses every later request and verification, from the HTTP client
    /// and any OpenAI client over it, and cancels a verification in progress.
    /// Requests already sent finish.
    func close() async {
        // EHBP stops sealing first, so no request is admitted while the
        // handle closes.
        await ehbp?.state.close()
        await handle.close()
    }

    /// The report of the verification that requests are bound to now,
    /// without I/O. See `EnclaveHTTPClient.currentVerification`.
    var currentVerification: VerificationReport? {
        get async { await handle.currentVerification }
    }

    /// The outcome of the most recent attempt to verify the enclave, without
    /// I/O, or nil before the first. See
    /// `EnclaveHTTPClient.lastVerificationAttempt`.
    var lastVerificationAttempt: Result<VerificationReport, TinfoilError>? {
        get async { await handle.lastVerificationAttempt }
    }

    /// Returns the report of a verification that is valid now, verifying
    /// first only if the cached one has expired or there is none. A returned
    /// report means requests can be sent.
    @discardableResult
    func ensureVerified() async throws -> VerificationReport {
        try await handle.ensureVerified()
    }

    /// Verifies the enclave again, even if the cached verification is still
    /// valid.
    ///
    /// If the new verification fails with `TinfoilError.attestationError`,
    /// this throws it and the client discards its cached verification, even
    /// one that is still valid: no later request is sent under it, and the
    /// next request verifies again, failing while the problem persists.
    /// Other failures, such as a `TinfoilError.networkError` or a
    /// cancellation, keep a cached verification that is still valid. Requests
    /// already in flight finish.
    @discardableResult
    func reverify() async throws -> VerificationReport {
        try await handle.reverify()
    }

    /// Verifies the enclave, as the public clients do before they return. In
    /// EHBP mode the enclave must also endorse an HPKE key, which every
    /// request is sealed to.
    @discardableResult
    func ensureUsable() async throws -> VerificationReport {
        let verified = try await handle.ensureVerified()
        if ehbp != nil {
            _ = try EHBPVerifiedEndpoint(enclaveURL: "https://\(enclave)", verification: verified)
        }
        return verified
    }

    /// Loads a request from the enclave, as `URLSession.data(for:)` does,
    /// protected by the client's transport mode. A URL without a host resolves
    /// against `baseURL`; an absolute URL must be on `baseURL`'s origin, and
    /// in TLS mode so must any redirect, so credentials never leave it. That
    /// origin is HTTPS unless an EHBP base URL is HTTP on a loopback host.
    /// The request uses a valid verification, verifying first if needed.
    ///
    /// In TLS mode, if the enclave presents a key that the attestation does
    /// not endorse, the client discards that verification; if the request
    /// hadn't been sent, it verifies again and retries once, and otherwise,
    /// or if it happens again, it fails with `TinfoilError.attestationError`.
    /// Under EHBP, a rejected key's verification is discarded, and the
    /// request replayed under a refreshed key in the same way. Either way the
    /// same request goes out again, headers included; cancelling the task
    /// before the resend prevents it.
    func data(for request: URLRequest) async throws -> (Data, HTTPURLResponse) {
        var resolved = request
        resolved.url = try resolve(request.url)
        if let ehbp {
            let (data, response) = try await ehbp.session.data(for: resolved, delegate: nil)
            guard let response = response as? HTTPURLResponse else {
                throw TinfoilError.network("\(resolved.url?.absoluteString ?? "the request") returned a response that is not HTTP")
            }
            return (data, response)
        }
        return try await pinned(provisioned(resolved)) { request, fingerprint in
            try await self.send(request, fingerprint)
        }
    }

    /// Sends a request as `data(for:)` does in TLS mode, returning once the
    /// response's headers arrive with its body still streaming. The OpenAI
    /// client's TLS sessions send through it.
    func open(_ request: URLRequest) async throws -> (AsyncThrowingStream<Data, Error>, URLResponse) {
        guard ehbp == nil else {
            throw TinfoilError.configuration("open(_:) sends with pinned TLS; this connection uses EHBP")
        }
        var resolved = request
        resolved.url = try resolve(request.url)
        let (body, response) = try await pinned(provisioned(resolved)) { request, fingerprint in
            try await self.stream(request, fingerprint)
        }
        return (body, response)
    }

    /// The request with its body scoped by the client's prompt-cache secret
    /// where it applies
    private func provisioned(_ request: URLRequest) -> URLRequest {
        var provisioned = request
        var headers = provisioned.allHTTPHeaderFields ?? [:]
        provisioned.httpBody = UserCacheSecret.provision(request: provisioned, headers: &headers, clientSecret: userCacheSecret)
        provisioned.allHTTPHeaderFields = headers
        return provisioned
    }

    /// Loads a URL from the enclave, as `URLSession.data(from:)` does. See
    /// `data(for:)`.
    func data(from url: URL) async throws -> (Data, HTTPURLResponse) {
        try await data(for: URLRequest(url: url))
    }

    /// Sends a request as `data(for:)` does under EHBP, returning once the
    /// response headers arrive with the body still streaming and the request's
    /// session recovery token. TLS mode has no token, so it is refused.
    func recoverableBytes(for request: URLRequest) async throws -> RecoverableResponse {
        guard let ehbp else {
            throw TinfoilError.configuration(
                "session recovery tokens need the EHBP transport; pinned TLS has none"
            )
        }
        var resolved = request
        resolved.url = try resolve(request.url)
        return try await ehbp.session.recoverableBytes(for: resolved)
    }

    /// Sends request over connections pinned to the verified TLS key, with
    /// `transmit`. A key that the enclave presents in place of the verified
    /// one discards that verification; if the request hadn't left, the
    /// enclave is verified again and the request retried once.
    private func pinned<Result>(
        _ request: URLRequest,
        transmit: (URLRequest, String) async throws -> Result
    ) async throws -> Result {
        var attempt = 0
        while true {
            // After a rejection, the verification is discarded, so this
            // verifies again, unless a concurrent request already has.
            let verification = try await handle.ensureVerified()
            // A caller that cancelled before a retry, as on signing out, must
            // not have its request, credentials included, sent again.
            try Task.checkCancellation()
            do {
                return try await transmit(request, verification.passedFacts().tlsPublicKeyFingerprint)
            } catch let rejection as PinnedTLS.Rejection {
                // The enclave doesn't hold the verified key, perhaps because
                // it rotated the key, so no request may use that verification
                // again, even if verifying again fails for another reason.
                await handle.discard(verification)
                attempt += 1
                // Replaying is safe only if the request never left: a rejection
                // on a later connection, as after a redirect, may follow one
                // that reached the enclave.
                guard attempt < 2, !rejection.requestMayHaveBeenSent else {
                    throw TinfoilError.attestation(rejection.description)
                }
            }
        }
    }

    /// The URL to request: a URL without a host resolves against `baseURL`,
    /// and the result, however it was written, must be on its origin: HTTPS,
    /// or HTTP only when `baseURL` is.
    private func resolve(_ url: URL?) throws -> URL {
        try Self.resolve(url, against: baseURL, for: "the verified enclave \(enclave)")
    }

    /// The URL to request of a client that sends to baseURL for destination,
    /// as `resolve(_:)` describes.
    static func resolve(_ url: URL?, against baseURL: URL, for destination: String) throws -> URL {
        guard let url else {
            throw TinfoilError.configuration("the request has no URL")
        }
        let target = url.host == nil ? URL(string: url.relativeString, relativeTo: baseURL)?.absoluteURL : url
        // A URL with a scheme but no "//", such as "https:other.example/x",
        // parses with a nil host and "other.example/x" as its path, so it
        // takes the relative branch above. Having a scheme makes it an
        // absolute reference (RFC 3986 §5.2), so resolving it against the
        // base returns it unchanged. URLSession is more lenient and reads it
        // as "https://other.example/x", connecting to other.example.
        // Requiring a host refuses it explicitly, rather than relying on the
        // origin check below failing because URLHelpers.origin cannot parse it.
        // An HTTP base URL was accepted only on a loopback host under EHBP.
        let schemes = baseURL.scheme?.lowercased() == "http" ? ["https", "http"] : ["https"]
        guard let target, target.host != nil, schemes.contains(target.scheme?.lowercased() ?? "") else {
            throw TinfoilError.configuration("requests to the enclave must be HTTPS URLs with a host, not \(url.absoluteString)")
        }
        // URLSession would send them as an Authorization header. The message
        // names only the host, so the credentials aren't echoed into logs.
        guard target.user == nil, target.password == nil else {
            throw TinfoilError.configuration("request URLs must not carry credentials, as one for \(target.host ?? "the enclave") does")
        }
        let origin = URLHelpers.origin(from: baseURL.absoluteString)
        guard !origin.isEmpty, URLHelpers.origin(from: target.absoluteString) == origin else {
            throw TinfoilError.configuration(
                "requests go only to \(origin) for \(destination), not \(target.host ?? target.absoluteString)"
            )
        }
        return target
    }
}

/// The EHBP sessions of one client: a regular and a streaming session sealing
/// to one shared verified key, refreshed through the client's handle.
struct EHBPChannel: Sendable {
    let state: EHBPVerifiedState
    let session: EHBPURLSession
    let streamingFactory: EHBPURLSessionFactory

    init(origin: String, enclaveURL: String, handle: EnclaveHandle, initial: VerificationReport?, userCacheSecret: String) {
        // Without a verification yet, the state starts expired, so the first
        // request takes its key from the handle.
        let endpoint = initial.flatMap { try? EHBPVerifiedEndpoint(enclaveURL: enclaveURL, verification: $0) }
            ?? EHBPVerifiedEndpoint(enclaveURL: enclaveURL, publicKey: Data(), expiresAt: .distantPast)
        state = EHBPVerifiedState(
            endpoint: endpoint,
            // A key that the enclave rejected discards its verification, so
            // that no request is sealed to it again, even if verifying again
            // fails for another reason.
            discard: { rejected in
                if let source = rejected.verification {
                    await handle.discard(source)
                }
            },
            refresh: { stale in
                // The stale endpoint's own verification still being usable
                // means that it expired, so verify again. Otherwise the handle
                // has a newer one, as one made by ensureVerified() before the
                // first request, or discarded it, as after a key rejection,
                // and ensureVerified() returns a valid one, verifying again
                // if it has none.
                let verified: VerificationReport
                if let source = stale.verification, await handle.usable == source {
                    verified = try await handle.reverify()
                } else {
                    verified = try await handle.ensureVerified()
                }
                return try EHBPVerifiedEndpoint(enclaveURL: enclaveURL, verification: verified)
            },
            // A key stops sealing new requests once its verification is no
            // longer the handle's usable one, as when a failed
            // re-verification discards it.
            endorses: { endpoint in
                guard let source = endpoint.verification else {
                    return true
                }
                return await handle.usable == source
            }
        )
        session = EHBPURLSession(baseURL: origin, verifiedState: state, userCacheSecret: userCacheSecret)
        streamingFactory = EHBPURLSessionFactory(baseURL: origin, verifiedState: state, userCacheSecret: userCacheSecret)
    }
}
