import Foundation

#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

/// A client for Tinfoil inference through the gateway. Each request is sealed
/// with EHBP to a verified replica of the model it names: the gateway sees the
/// method, URL and headers, and protocol upgrades, such as WebSockets, are
/// refused. A JSON object body that repeats its `model`, `user_cache_secret`
/// or `cache_salt` member is refused with `TinfoilError.configurationError`
/// before it is sent, since a server could read a different repeat from the
/// one that the client routed on. A request that names no model, other than
/// one for the model list, is refused with `TinfoilError.configurationError`
/// before the gateway is asked for a replica.
///
/// The gateway selects a request's replica. The client remembers one replica
/// for each model and value of the `X-Tinfoil-Cache-Hints` header without
/// its size member, or for the model alone when a request has no such
/// header, and for at most 1024 of them, the least recently used given up
/// first. It asks the gateway for a replica when it remembers none, verifies
/// the attestation document that comes with the answer under its own policy
/// before it seals anything, and follows the gateway when it names another
/// replica for a request. The credential is no part of what it remembers a
/// replica by. With the `catalog` option, the client selects among the
/// catalog's hosts instead. Every request to the gateway carries the SDK's
/// name and version in `Tinfoil-SDK` and `Tinfoil-SDK-Version`.
///
/// When the gateway refuses to select a replica for a request, for example
/// with `404` for a model that it does not serve or with `503` for one
/// without a healthy replica, its answer is the request's response, as its
/// refusal of a sealed request is: nothing is verified or sealed, and no
/// enclave authenticates the answer. An `OpenAIClient` reports it as an API
/// error. The refusal does not replace the failure of a replica that the
/// gateway selected for the request before: that request fails with the
/// replica's `TinfoilError.attestationError`. `ensureVerified(model:)` and
/// `reverify(model:)`, which have no response, report a `404` as a
/// `TinfoilError.configurationError` and any other error status as a
/// `TinfoilError.networkError`.
///
/// A `GET` without a body whose path ends with `/models` asks for the
/// gateway's model list, which names no model: it is sent to the gateway as
/// it is, not sealed, and the gateway's answer is returned unchanged. The
/// list is not attested, and whether it lists a model changes nothing in how
/// a request for the model is served.
///
/// Experimental: the gateway route is new, and this API may change or be
/// removed in a later release.
public final class GatewayHTTPClient: Sendable {
    /// Tinfoil's gateway, at its origin. The OpenAI client adds the API
    /// path, `/v1/` by default, under it.
    public static let defaultURL = URL(string: "https://inference-gateway.tinfoil.sh/")!

    let router: GatewayRouter

    /// Creates a client, checking its configuration, without any network
    /// I/O: a model's replica is selected and verified on the model's first
    /// request, so an unreachable gateway fails there, and the pins may name
    /// models that the gateway doesn't serve. Without a non-empty
    /// `userCacheSecret`, the client uses the secret that is generated once
    /// per process; when it can't be generated, this throws
    /// `SecureRandomError`.
    ///
    /// - Parameter options: The client's options; each one's default applies
    ///   when it is not set
    public convenience init(options: GatewayOptions) throws {
        try self.init(options: options, get: nil, verifier: { try GoAttestationVerifier(trust: nil, policy: $0) })
    }

    /// - Parameters:
    ///   - get: Fetches the gateway's answers that name a replica and the
    ///     replicas' relayed attestation documents; nil fetches them over
    ///     the network
    ///   - configuration: Configures the session that sends a request for
    ///     the model list, which follows redirects only within the gateway's
    ///     origin; nil sends it with the session that EHBP requests to that
    ///     origin share
    ///   - verifier: The verifier for a policy
    ///   - processSecret: The process's secret, which is used when
    ///     `userCacheSecret` is unset or empty
    convenience init(
        options: GatewayOptions,
        get: GatewaySelector.Get?,
        configuration: URLSessionConfiguration? = nil,
        verifier: @escaping (Policy) throws -> any AttestationVerifier,
        processSecret: UserCacheSecret.ProcessSecret = UserCacheSecret.processSecret
    ) throws {
        let verificationCheck = options.verificationCheck
        let onVerificationAttempt = options.onVerificationAttempt
        let base = Self.directory(options.url ?? Self.defaultURL)
        try EnclaveConnection.validateBaseURL(base, transportMode: .ehbp)
        guard base.scheme?.lowercased() == "https" else {
            throw TinfoilError.configuration("invalid gateway URL: the gateway URL must use HTTPS")
        }
        let secret = try UserCacheSecret.resolve(explicit: options.userCacheSecret, process: processSecret)
        // Attestation documents are relayed through the gateway, under the
        // URL that it is mounted at.
        let relay = AttestationFetcher.relay(base, get: { url in
            if let get {
                return try await get(url, [:]).body
            }
            return try await DocumentFetcher().fetch(url)
        })
        let attestor = { (policy: Policy) throws -> Attestor in
            Attestor(verifier: try verifier(policy), verificationCheck: verificationCheck, fetchAttestation: relay)
        }
        let policy = try GatewayPolicy(
            pins: Dictionary(uniqueKeysWithValues: options.modelPins.map { model, pin in
                (model, (reference: try pin.reference(model: model), attestor: try pin.policy.map { try attestor($0) }))
            }),
            attestor: attestor(options.policy)
        )
        let source: GatewayRouter.Source
        if let catalog = options.catalog {
            source = .catalog(catalog)
        } else {
            let ask = get ?? GatewaySelector.get()
            source = .gateway { caller, nonce, exclude in
                try await GatewaySelector.select(at: base, for: caller, nonce: nonce, exclude: exclude, get: ask)
            }
        }
        let origin = URLHelpers.origin(from: base.absoluteString)
        let session = configuration.map {
            URLSession(configuration: $0, delegate: EHBPRedirectPolicy(origin: origin), delegateQueue: nil)
        } ?? .ehbp(baseURL: base.absoluteString)
        self.init(router: GatewayRouter(
            baseURL: base,
            policy: policy,
            source: source,
            forward: { try await GatewayHTTPClient.forward($0, baseURL: base, session: session) },
            secret: secret,
            makeReplica: { replica, attestor in
                let pin = GatewayCatalog.pin(replica.reference)
                try attestor.checkPinVerifiability(pin)
                return try EnclaveConnection(
                    handle: EnclaveHandle(
                        enclave: replica.host,
                        pin: pin,
                        attestationRelay: nil,
                        attestor: attestor,
                        onVerificationAttempt: onVerificationAttempt,
                        requiresHPKEKey: true
                    ),
                    transportMode: .ehbp,
                    baseURL: base,
                    // The router derives the cache scope itself.
                    userCacheSecret: ""
                )
            }
        ))
    }

    /// url with a trailing slash on its path, so that request paths join
    /// under it rather than replace its last segment
    static func directory(_ url: URL) -> URL {
        guard !url.path.isEmpty, !url.absoluteString.hasSuffix("/"),
              !url.absoluteString.contains(where: { $0 == "?" || $0 == "#" })
        else {
            return url
        }
        return URL(string: url.absoluteString + "/") ?? url
    }

    init(router: GatewayRouter) {
        self.router = router
    }

    /// Sends request, which asks for the model list, to the gateway at
    /// baseURL as it is: without routing headers, a seal or EHBP. session
    /// follows redirects only within the gateway's origin, and a redirect
    /// that leads elsewhere is refused.
    static func forward(_ request: URLRequest, baseURL: URL, session: URLSession) async throws -> RecoverableResponse {
        let (data, response) = try await session.data(for: request)
        guard let response = response as? HTTPURLResponse else {
            throw TinfoilError.network("\(request.url?.absoluteString ?? "the request") returned a response that is not HTTP")
        }
        if let refusal = refusedRedirect(response, origin: baseURL.absoluteString) {
            throw refusal
        }
        return RecoverableResponse(response: response, recoveryToken: nil, body: AsyncThrowingStream { continuation in
            continuation.yield(data)
            continuation.finish()
        })
    }

    /// Reads the catalog of the gateway at host, from `https://{host}/catalog`,
    /// keeping only the models whose replicas run a bare `tinfoilsh/`
    /// repository or `tinfoil-inference/` project, without a tag or digest.
    /// The client itself doesn't fetch it: pass it as the `catalog` option to
    /// have the client select replicas among its hosts.
    public static func fetchCatalog(host: String) async throws -> Catalog {
        try await GatewayCatalog.fetch(host: host)
    }

    /// The gateway's URL, which requests are sent to: the `url` option, with
    /// a trailing slash on its path, or Tinfoil's gateway. It is the
    /// gateway's origin, or the URL that the gateway is mounted under, never
    /// the API path: relative URLs passed to `data(for:)` resolve against
    /// it, so name the API path in them, as in `v1/chat/completions`.
    public var baseURL: URL { router.baseURL }

    /// Returns the report of a verification that is valid now of a replica
    /// serving model, verifying replicas only if needed. When the gateway
    /// selects, the replica is the one that the client remembers for the
    /// model alone, which the gateway is asked for without a credential.
    @discardableResult
    public func ensureVerified(model: String) async throws -> VerificationReport {
        try await router.ensureVerified(model: model)
    }

    /// Verifies again the replica that `ensureVerified(model:)` would
    /// return, even if its cached verification is still valid, and returns
    /// the new report. It tries the model's replicas in the order that
    /// `ensureVerified(model:)` tries them, verifying each again, and stops
    /// at the first that passes, or that fails but keeps a valid
    /// verification, which requests for model still use; it then throws that
    /// failure. Each failure follows the rule that
    /// `EnclaveHTTPClient.reverify()` describes, for its replica: a
    /// `TinfoilError.attestationError` discards the replica's cached
    /// verification, so that `reverify(model:)` moves on to the next replica,
    /// as `ensureVerified(model:)` then does, and a failure of any other
    /// category keeps it while it is still valid. When no replica passes or
    /// keeps a valid verification, it throws the last failure. A model that
    /// the client doesn't serve fails with `TinfoilError.configurationError`,
    /// and no replica is verified.
    @discardableResult
    public func reverify(model: String) async throws -> VerificationReport {
        try await router.reverify(model: model)
    }

    /// One entry for each replica that the client keeps and has tried to
    /// verify, once the attempt has finished, failed replicas included,
    /// sorted by host, or by the label that the gateway names a replica by,
    /// without I/O. The client keeps at most 256 replicas: for one more, it
    /// gives up the replica that it used least recently, which a later
    /// request verifies again. An entry's `current` follows the rule of
    /// `EnclaveHTTPClient.currentVerification` for that replica: the report
    /// of the replica's verification while it is fresh and has not been
    /// discarded, and otherwise nil. Its `lastAttempt` holds the replica's
    /// most recent attempt, as `EnclaveHTTPClient.lastVerificationAttempt`
    /// describes: a failed attempt replaces an earlier success there, though
    /// `current` keeps that success while the failure leaves it valid. A
    /// discarded replica's next request verifies it again.
    public var replicas: [ReplicaVerification] {
        get async { await router.replicaVerifications }
    }

    /// Closes the client: later requests and verifications fail with
    /// `TinfoilError.configurationError`, from this client and from any
    /// OpenAI client built over it. Requests already sent finish. Closing
    /// again does nothing.
    public func close() async {
        await router.close()
    }

    /// Loads a request through the gateway, as `URLSession.data(for:)` does,
    /// sealed to a verified replica of the model the request names: in the
    /// `X-Tinfoil-Model` header, the `model` member of a JSON body, or the
    /// `model` field of a multipart upload. A URL without a host resolves
    /// against `baseURL`; an absolute URL must be on its origin. The body
    /// must be `httpBody`, not a stream.
    ///
    /// A replica that fails verification is skipped for the next replica of
    /// the model. If the gateway routes the request to another replica, that
    /// one is verified and the request sent again, sealed to it; so is the
    /// request after a rejected key, once. Cancelling the task before a
    /// resend prevents it. A request for the model list is not sealed; see
    /// `GatewayHTTPClient`.
    public func data(for request: URLRequest) async throws -> (Data, HTTPURLResponse) {
        let response = try await router.open(request)
        var data = Data()
        for try await chunk in response.body {
            data.append(chunk)
        }
        return (data, response.response)
    }

    /// Sends a request as `data(for:)` does, returning once the response
    /// headers arrive with the body still streaming and the request's session
    /// recovery token. As with `EnclaveHTTPClient.recoverableBytes(for:)`, a
    /// sealed response below 400 is returned only once its first chunk has
    /// authenticated.
    public func recoverableBytes(for request: URLRequest) async throws -> RecoverableResponse {
        try await router.open(request)
    }

    /// Sends a request as `data(for:)` does, returning once the headers
    /// arrive. The OpenAI client's sessions send through it.
    func open(_ request: URLRequest) async throws -> (AsyncThrowingStream<Data, Error>, URLResponse) {
        let response = try await router.open(request)
        return (response.body, response.response)
    }
}

/// Configures a `GatewayHTTPClient`. Every option is optional, and the
/// default value of each one selects its default.
///
/// Experimental: the gateway route is new, and this API may change or be
/// removed in a later release.
public struct GatewayOptions: Sendable {
    /// The gateway's URL, which requests are sent to; nil selects Tinfoil's
    /// gateway, `https://inference-gateway.tinfoil.sh/`. It is the gateway's
    /// origin, or the URL that the gateway is mounted under, not the API
    /// path: the request for a replica (`{url}/replica-attestation`), the
    /// attestation relay (`{url}/.well-known/tinfoil-attestation`) and an
    /// `OpenAIClient`'s API path join under it, whether or not it ends with
    /// a slash. It must be HTTPS, and is treated as a directory: a path
    /// without a trailing slash gets one. Request paths join under it, so a
    /// URL with credentials, a query or a fragment, even an empty one, is
    /// refused.
    public var url: URL?
    /// Pins models to `tinfoil-inference/` config registry projects, or,
    /// deprecated, to `tinfoilsh/` repositories, which a pinned model's
    /// replicas are verified against alone, never against the other
    /// namespace under the same name. A model without a pin is served only
    /// from the `tinfoil-inference` config registry project that the gateway,
    /// or the catalog, names for it, which its replicas are verified against;
    /// a request for a model without a pin that they name anything else for,
    /// or for a model that the catalog lacks, fails with
    /// `TinfoilError.configurationError` before anything is verified or
    /// sealed.
    public var modelPins: [String: ModelPin]
    /// The verification policy for models without a pin and for pins that
    /// set none; a pin's own policy replaces it entirely. It is checked when
    /// the client is created even if every pin sets its own. The default
    /// policy keeps every default.
    public var policy: Policy
    /// The default prompt-cache scope of the client's requests; nil or empty
    /// uses a random secret that is generated once per process and that its
    /// clients share, so cache hits aren't shared across processes; pass one
    /// to keep it stable. A non-empty `user_cache_secret` string in a
    /// request's JSON body overrides it, so that a server can scope the cache
    /// to each end user. The secret itself is not sent: in a request with an
    /// `application/json` object body to an endpoint whose prompts are
    /// cached, the client sets `user_cache_secret` and `cache_salt` to values
    /// derived from it alone, and sends cache hints that are keyed on it; any
    /// other body is sent as written, sealed to the verified replica. No
    /// credential enters a derivation, so give one secret only to callers
    /// that may share a cache. Use an opaque random value, not a raw user ID
    /// or API key: the gateway sees the cache hints, and could test guesses
    /// of a guessable secret and then of the prompt.
    public var userCacheSecret: String?
    /// Called with each replica's verified facts before its keys are used;
    /// throw to reject it, and the next
    /// replica of the model is tried.
    public var verificationCheck: VerificationCheck?
    /// Called once for every attempt to verify a replica, failed attempts
    /// included, with the replica's host and the attempt's report or error.
    /// It only observes. `VerificationCallback` describes when it runs.
    public var onVerificationAttempt: VerificationCallback?
    /// When set, read on every request: the client selects each request's
    /// replica among the hosts that the catalog lists for the model, for
    /// every credential, and never asks the gateway to select. With nil the
    /// gateway selects: the client asks it for a replica, which comes with
    /// its attestation document, when it remembers none for a request.
    public var catalog: (@Sendable () -> Catalog)?

    public init(
        modelPins: [String: ModelPin] = [:],
        url: URL? = nil,
        policy: Policy = Policy(),
        userCacheSecret: String? = nil,
        verificationCheck: VerificationCheck? = nil,
        onVerificationAttempt: VerificationCallback? = nil,
        catalog: (@Sendable () -> Catalog)? = nil
    ) {
        self.url = url
        self.modelPins = modelPins
        self.policy = policy
        self.userCacheSecret = userCacheSecret
        self.verificationCheck = verificationCheck
        self.onVerificationAttempt = onVerificationAttempt
        self.catalog = catalog
    }
}
