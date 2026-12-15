import CryptoKit
import Foundation

#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

/// Pins a gateway model to a config registry project of Tinfoil's,
/// `tinfoil-inference/name[@revision][@sha256:digest]`, with
/// `init(project:policy:)`. The model's replicas are verified against the
/// complete project reference, as `Trust.project(_:)` without registry IDs
/// verifies it, under the pin's policy.
///
/// A pin can instead name a GitHub repository,
/// `tinfoilsh/name[@tag][@sha256:digest]`, with the deprecated
/// `init(repo:policy:)`. Neither kind of pin is satisfied by collateral for
/// the other namespace, even under the same name, since the two namespaces
/// have unrelated owners.
///
/// Experimental: the gateway route is new, and this API may change or be
/// removed in a later release.
public struct ModelPin: Sendable {
    /// The `tinfoil-inference/name[@revision][@sha256:digest]` config
    /// registry project that the model's replicas must run, or empty for a
    /// repository pin
    public let project: String
    private let repository: String
    /// The pin's verification policy: nil inherits the gateway client's; a
    /// policy replaces it entirely, so an unset field takes the SDK's
    /// default rather than the gateway client's.
    public let policy: Policy?

    /// The `tinfoilsh/name[@tag][@sha256:digest]` GitHub repository that the
    /// model's replicas must run, or empty for a project pin
    @available(*, deprecated, message: "Repository pins match only v2 collateral, and Tinfoil's model enclaves attest through tinfoil-inference/ config registry projects. Use project; repository pins will be removed along with v2 collateral.")
    public var repo: String { repository }

    /// Pins a model to a `tinfoil-inference/` config registry project.
    public init(project: String, policy: Policy? = nil) {
        self.init(project: project, repository: "", policy: policy)
    }

    /// Pins a model to a `tinfoilsh/` GitHub repository. Its replicas are
    /// verified against that repository alone.
    @available(*, deprecated, message: "Repository pins match only v2 collateral, and Tinfoil's model enclaves attest through tinfoil-inference/ config registry projects. Use init(project:policy:); repository pins will be removed along with v2 collateral.")
    public init(repo: String, policy: Policy? = nil) {
        self.init(project: "", repository: repo, policy: policy)
    }

    /// A pin with either reference, or both or neither, which the public
    /// initializers can't express and the gateway client refuses
    init(project: String, repository: String, policy: Policy?) {
        self.project = project
        self.repository = repository
        self.policy = policy
    }

    /// The pinned project or repository, checked to name exactly one of
    /// them, a project of Tinfoil's config registry namespace or a
    /// repository of Tinfoil's
    func reference(model: String) throws -> String {
        switch (project.isEmpty, repository.isEmpty) {
        case (false, false):
            throw TinfoilError.configuration("model pin \"\(model)\" names both a project and a repository; name one")
        case (true, true):
            throw TinfoilError.configuration("model pin \"\(model)\" names neither a project nor a repository")
        case (false, true):
            guard project.hasPrefix(GatewayCatalog.trustedProjectNamespace) else {
                throw TinfoilError.configuration(
                    "model pin \"\(model)\" project \"\(project)\" must belong to \(GatewayCatalog.trustedProjectNamespace)"
                )
            }
            return project
        case (true, false):
            guard repository.hasPrefix(GatewayCatalog.trustedRepoOwner) else {
                throw TinfoilError.configuration(
                    "model pin \"\(model)\" repository \"\(repository)\" must belong to \(GatewayCatalog.trustedRepoOwner)"
                )
            }
            return repository
        }
    }
}

/// A gateway replica that the client has tried to verify: its host, the
/// models requested through it, its trusted reference and pinned model, the
/// report of the verification that its requests are bound to now
/// (`current`), and its last attempt at verification (`lastAttempt`).
///
/// Experimental: the gateway route is new, and this API may change or be
/// removed in a later release.
public struct ReplicaVerification: Sendable, Equatable {
    /// The replica's host in a catalog, or the label that the gateway names
    /// the replica by, which is not a host to connect to
    public let host: String
    /// The model names requests to the replica gave, sorted. They are what
    /// the caller asked for, not attested identities.
    public let models: [String]
    /// The repository or project the replica was verified against
    public let reference: String
    /// The model whose pin the replica was verified under, or the model
    /// without a pin that it was verified for
    public let pinnedModel: String
    /// The report of the replica's verification that requests are bound to
    /// now, following the rule of `EnclaveHTTPClient.currentVerification`
    /// for this replica: set while that verification is fresh and has not
    /// been discarded, and nil otherwise.
    public let current: VerificationReport?
    /// The replica's most recent attempt at verification: its report if it
    /// passed, and otherwise the error that the client reported for it, whose
    /// `verificationError` carries the report when the verifier rejected the
    /// replica's document. A failed attempt replaces an earlier success here,
    /// though `current` keeps that success while a failure other than
    /// `TinfoilError.attestationError` leaves it valid. A report may have
    /// expired or been discarded since.
    public let lastAttempt: Result<VerificationReport, TinfoilError>
}

/// One replica's verification and sealed transport, as the router uses it.
/// `EnclaveConnection` is the production one.
protocol GatewayReplica: Sendable {
    /// A verification that is valid now, with an HPKE key to seal to
    func usableVerification() async throws -> VerificationReport
    /// Verifies the replica again, even if its verification is still valid
    func reverify() async throws -> VerificationReport
    /// Verifies the replica from document, its attestation document for
    /// nonce, which came with the gateway's answer that named the replica
    func verify(document: Data, nonce: Data) async throws -> VerificationReport
    /// Sends a request sealed to the replica, returning once its headers
    /// arrive
    func open(_ request: URLRequest) async throws -> RecoverableResponse
    /// The report of the replica's verification that requests are bound to
    /// now, if any
    var currentVerification: VerificationReport? { get async }
    /// The outcome of the replica's last attempt at verification
    var lastVerificationAttempt: Result<VerificationReport, TinfoilError>? { get async }
    func close() async
}

extension EnclaveConnection: GatewayReplica {
    func usableVerification() async throws -> VerificationReport {
        try await ensureUsable()
    }

    func verify(document: Data, nonce: Data) async throws -> VerificationReport {
        try await handle.verify(document: document, nonce: nonce)
    }

    func open(_ request: URLRequest) async throws -> RecoverableResponse {
        try await recoverableBytes(for: request)
    }
}

/// The pinned models and the project or repository and trust policy that each
/// one's replicas are verified against, and the policy for the other models,
/// which are served from the trusted projects that their entries name. A
/// model's entry is the caller's catalog's, or the project and repository of
/// the gateway's answer that names a replica.
struct GatewayPolicy: Sendable {
    struct Pin: Sendable {
        /// A `tinfoil-inference/` project or a `tinfoilsh/` repository, with
        /// any revision, tag or digest
        let reference: String
        let attestor: Attestor

        var isProject: Bool {
            reference.hasPrefix(GatewayCatalog.trustedProjectNamespace)
        }

        /// The reference without its revision, tag or digest, as the catalog
        /// names it
        var name: String {
            reference.split(separator: "@", maxSplits: 1).first.map(String.init) ?? reference
        }
    }

    let pins: [String: Pin]
    /// The policy for models without a pin
    let attestor: Attestor

    /// - Parameters:
    ///   - pins: Each pinned model's `tinfoil-inference/` project or
    ///     `tinfoilsh/` repository and its own policy, or nil to inherit
    ///     `attestor`
    ///   - attestor: The policy for models without a pin and for the pins
    ///     that set none
    init(pins: [String: (reference: String, attestor: Attestor?)], attestor: Attestor) throws {
        var checked: [String: Pin] = [:]
        for (model, pin) in pins {
            let pinAttestor = pin.attestor ?? attestor
            guard !model.trimmingCharacters(in: .whitespaces).isEmpty else {
                throw TinfoilError.configuration("model pin \"\(model)\" must name a model")
            }
            guard pin.reference.hasPrefix(GatewayCatalog.trustedProjectNamespace)
                || pin.reference.hasPrefix(GatewayCatalog.trustedRepoOwner)
            else {
                throw TinfoilError.configuration(
                    "model pin \"\(model)\" reference \"\(pin.reference)\" must belong to \(GatewayCatalog.trustedProjectNamespace) or \(GatewayCatalog.trustedRepoOwner)"
                )
            }
            do {
                try pinAttestor.checkPinVerifiability(GatewayCatalog.pin(pin.reference))
            } catch let error as TinfoilError {
                throw TinfoilError.configuration("model \"\(model)\": \(error.message)")
            }
            checked[model] = Pin(reference: pin.reference, attestor: pinAttestor)
        }
        self.pins = checked
        self.attestor = attestor
    }

    /// The hosts that serve model and the replica, without its host, that a
    /// request for it is verified as
    func resolve(_ model: String, in catalog: Catalog) throws -> (hosts: [String], replica: GatewayRouter.Replica) {
        guard let pin = pins[model] else {
            guard let entry = catalog[model], entry.hasTrustedProject else {
                throw TinfoilError.configuration(
                    "model \"\(model)\" is not pinned and has no valid bare \(GatewayCatalog.trustedProjectNamespace) project with replicas in the gateway catalog"
                )
            }
            return (entry.hosts, GatewayRouter.Replica(host: "", reference: entry.project, pinnedModel: model))
        }
        if pin.isProject {
            guard let entry = catalog[model], entry.hasTrustedProject else {
                throw TinfoilError.configuration(
                    "model \"\(model)\" has no valid bare \(GatewayCatalog.trustedProjectNamespace) project with replicas in the gateway catalog"
                )
            }
            guard entry.project == pin.name else {
                throw TinfoilError.attestation("model \"\(model)\": expected project \"\(pin.name)\", gateway offered \"\(entry.project)\"")
            }
            return (entry.hosts, GatewayRouter.Replica(host: "", reference: pin.reference, pinnedModel: model))
        }
        guard let entry = catalog[model], entry.hasTrustedRepo else {
            throw TinfoilError.configuration(
                "model \"\(model)\" has no valid bare \(GatewayCatalog.trustedRepoOwner) repository with replicas in the gateway catalog"
            )
        }
        guard entry.repo == pin.name else {
            throw TinfoilError.attestation("model \"\(model)\": expected repository \"\(pin.name)\", gateway offered \"\(entry.repo)\"")
        }
        return (entry.hosts, GatewayRouter.Replica(host: "", reference: pin.reference, pinnedModel: model))
    }

    /// The policy that a replica is verified under: the policy of its pin,
    /// or the gateway's without one
    func attestor(for replica: GatewayRouter.Replica) -> Attestor {
        pins[replica.pinnedModel]?.attestor ?? attestor
    }
}

/// Seals each request to a verified replica of the model it names. Cache
/// prefixes keep a conversation on one replica across requests.
actor GatewayRouter {
    /// A replica as verified: its host, or the label that a gateway names it
    /// by, the pinned project or repository or the entry's project, and the
    /// model whose policy applies. One host can be verified under several
    /// pins, and each is verified independently.
    struct Replica: Hashable, Sendable {
        var host: String
        let reference: String
        let pinnedModel: String
    }

    /// Where a model's replicas come from
    enum Source: Sendable {
        /// The caller's catalog, read on every request: the router selects
        /// each request's replica among the hosts of the model's entry.
        case catalog(@Sendable () -> Catalog)
        /// The gateway, which the router asks for a replica when it knows
        /// none for a caller, and whose answers it then follows
        case gateway(Select)
    }

    typealias MakeReplica = @Sendable (Replica, Attestor) throws -> any GatewayReplica
    /// Asks the gateway for a replica for caller's request with prefix,
    /// leaving out the replicas labeled in exclude, and returns its answer
    /// for nonce.
    typealias Select = @Sendable (_ caller: GatewayCaller, _ prefix: String, _ nonce: Data, _ exclude: [String]) async throws -> GatewaySelection
    /// Sends a request to the gateway as it is, neither sealed nor routed.
    typealias Forward = @Sendable (URLRequest) async throws -> RecoverableResponse

    static let maximumSealRedirects = 3
    static let maximumRerouted = 1024
    /// How many replicas the router keeps a transport and a verification
    /// for, whichever callers they belong to
    static let maximumReplicas = 256
    /// How many replicas a request asks the gateway for while each one fails
    /// verification
    static let maximumSelections = 3

    nonisolated let baseURL: URL
    private let policy: GatewayPolicy
    private let source: Source
    private let forward: Forward
    private let secret: String
    private let maximumReplicas: Int
    private let makeReplica: MakeReplica
    /// The replicas that the router keeps, each with the models requested
    /// through it and the count of uses at its last one
    private var replicas: [Replica: (replica: any GatewayReplica, models: Set<String>, used: UInt64)] = [:]
    /// Counts the uses of replicas, which tells the one used least recently
    private var uses: UInt64 = 0
    /// What the gateway has named for each caller, when it selects
    private var selected = GatewayCallerReplicas()
    /// Cache prefix to the host the gateway last routed it to
    private var rerouted: [String: String] = [:]
    private var closed = false

    init(
        baseURL: URL,
        policy: GatewayPolicy,
        source: Source,
        forward: @escaping Forward,
        secret: String,
        maximumReplicas: Int = GatewayRouter.maximumReplicas,
        makeReplica: @escaping MakeReplica
    ) {
        self.baseURL = baseURL
        self.policy = policy
        self.source = source
        self.forward = forward
        self.secret = secret
        self.maximumReplicas = maximumReplicas
        self.makeReplica = makeReplica
    }

    func close() async {
        closed = true
        for entry in replicas.values {
            await entry.replica.close()
        }
    }

    private func checkOpen() throws {
        if closed {
            throw TinfoilError.configuration("the client is closed")
        }
    }

    /// The report of a verification that is valid now of a replica serving
    /// model. From a catalog, replicas are tried in a fixed order for the
    /// model, so repeated calls verify the same replica while it stays valid.
    /// When the gateway selects, the replica is one that it named for a
    /// caller without a credential.
    func ensureVerified(model: String) async throws -> VerificationReport {
        try checkOpen()
        guard case .catalog(let catalog) = source else {
            let transport = try await candidate(verifyingFor: GatewayCaller(model: model, authorization: "")).transport
            let verification = try await transport.usableVerification()
            try checkOpen()
            return verification
        }
        let (hosts, base) = try policy.resolve(model, in: catalog())
        return try await firstVerified(base, on: Self.rank(hosts, prefix: model, first: "")).verification
    }

    /// Verifies again the replica that `ensureVerified(model:)` would return.
    /// It tries the replicas in that order, verifying each again, and stops
    /// at the first that passes, or that fails but keeps a valid
    /// verification, which requests for model still use; it then throws that
    /// failure. A replica whose verification the failure discarded, or that
    /// had none, is passed over, as `ensureVerified(model:)` passes it over.
    func reverify(model: String) async throws -> VerificationReport {
        try checkOpen()
        guard case .catalog(let catalog) = source else {
            return try await reverifySelected(model: model)
        }
        let (hosts, base) = try policy.resolve(model, in: catalog())
        var failure: Error?
        for host in Self.rank(hosts, prefix: model, first: "") {
            try Task.checkCancellation()
            let replica: any GatewayReplica
            do {
                replica = try replicaTransport(for: base.on(host))
            } catch {
                try checkOpen()
                failure = error
                continue
            }
            do {
                let report = try await replica.reverify()
                try checkOpen()
                return report
            } catch {
                try checkOpen()
                // A failure that keeps a valid verification leaves requests
                // for model on this replica, so it is the outcome to report.
                if await replica.currentVerification != nil {
                    throw error
                }
                failure = error
            }
        }
        throw failure ?? TinfoilError.configuration("model \"\(model)\" has no replicas")
    }

    /// `reverify(model:)` when the gateway selects: a replica that loses its
    /// verification is given up for the next that the gateway names.
    private func reverifySelected(model: String) async throws -> VerificationReport {
        let caller = GatewayCaller(model: model, authorization: "")
        var failure: Error?
        for _ in 0..<Self.maximumSelections {
            let (replica, transport) = try await candidate(verifyingFor: caller)
            do {
                let report = try await transport.reverify()
                try checkOpen()
                return report
            } catch {
                try checkOpen()
                try Task.checkCancellation()
                if await transport.currentVerification != nil {
                    throw error
                }
                failure = error
                selected.forget(replica, for: caller.key)
            }
        }
        throw failure ?? TinfoilError.configuration("model \"\(model)\" has no replicas")
    }

    /// An entry for each replica that the router keeps and has tried to
    /// verify, failed ones included, without verifying anything
    var replicaVerifications: [ReplicaVerification] {
        get async {
            var results: [ReplicaVerification] = []
            for (key, entry) in replicas {
                // Read current first: an attempt that completes in between
                // then shows as the last attempt, which can only be newer.
                let current = await entry.replica.currentVerification
                if let attempt = await entry.replica.lastVerificationAttempt {
                    results.append(ReplicaVerification(
                        host: key.host,
                        models: entry.models.sorted(),
                        reference: key.reference,
                        pinnedModel: key.pinnedModel,
                        current: current,
                        lastAttempt: attempt
                    ))
                }
            }
            return results.sorted {
                ($0.host, $0.reference, $0.pinnedModel) < ($1.host, $1.reference, $1.pinnedModel)
            }
        }
    }

    /// Prepares request, picks a verified replica of the model it names, and
    /// sends it sealed to that replica, following the gateway to another
    /// replica, verified first, when it answers that it routed the request
    /// elsewhere. A request for the model list is sent to the gateway as it
    /// is instead. When the gateway refuses to select a replica for the
    /// request, its answer is the response. Returns once the response's
    /// headers arrive.
    func open(_ request: URLRequest) async throws -> RecoverableResponse {
        try checkOpen()
        // Each replica makes the same checks; making them here refuses a
        // request before the gateway is asked for a replica or one verified,
        // and keeps a request that no replica receives on the gateway.
        try refuseUnsealedTraffic(request)
        var resolved = request
        resolved.url = try EnclaveConnection.resolve(request.url, against: baseURL, for: "the gateway")
        if GatewayRequest.listsModels(resolved) {
            return try await forward(resolved)
        }
        let prepared = try GatewayRequest.prepare(resolved, secret: secret)
        let model = prepared.value(forHTTPHeaderField: GatewayRequest.modelHeader) ?? ""
        let caller = GatewayCaller(
            model: model,
            authorization: prepared.value(forHTTPHeaderField: GatewaySelector.credentialHeader) ?? ""
        )
        let prefix = prepared.value(forHTTPHeaderField: GatewayRequest.cachePrefixHeader) ?? ""
        var replica: Replica
        var transport: any GatewayReplica
        do {
            (replica, transport) = try await candidate(for: caller, prefix: prefix)
        } catch let refusal as GatewayRefusal {
            // The gateway's refusal to select a replica for the request is
            // its answer to the request, as its refusal of a sealed request
            // is.
            return refusal.answer(to: prepared)
        }

        var redirects = 0
        while true {
            var sealed = prepared
            sealed.setValue(replica.host, forHTTPHeaderField: GatewayRequest.sealHeader)
            replicas[replica]?.models.insert(model)
            let response = try await transport.open(sealed)
            let routed = response.response.value(forHTTPHeaderField: GatewayRequest.sealHeader) ?? ""
            guard response.response.statusCode == 412, !routed.isEmpty, routed != replica.host else {
                return response
            }
            // A caller that cancelled must not have its request sent again.
            try Task.checkCancellation()
            guard redirects < Self.maximumSealRedirects else {
                throw TinfoilError.network("gateway kept routing away from the enclave the request was sealed to (last: \(routed))")
            }
            redirects += 1
            guard GatewaySelector.isLabel(routed) else {
                throw TinfoilError.configuration(
                    "following gateway route to enclave \(quotedRouterHost(routed)): the gateway named the replica by an invalid label"
                )
            }
            replica = replica.on(routed)
            do {
                transport = try await verified(replica).transport
            } catch let error as TinfoilError {
                throw error.prefixed("following gateway route to enclave \(routed)")
            }
            remember(prefix, routed)
            if case .gateway = source {
                selected.learn(replica, for: caller.key)
            }
        }
    }

    /// A verified replica for caller's request with prefix, and its
    /// transport. From a catalog it is the first of the model's hosts, in
    /// the prefix's order, that verifies. When the gateway selects, it is
    /// the first that verifies of the replicas that the gateway has named
    /// for caller, in the same order, and with none of those the replica
    /// that the gateway selects.
    private func candidate(for caller: GatewayCaller, prefix: String) async throws -> (replica: Replica, transport: any GatewayReplica) {
        // No replica serves a request that names no model, and a gateway
        // that is asked for one answers as for a model that it does not
        // serve.
        guard !caller.model.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            throw TinfoilError.configuration("request names no model")
        }
        switch source {
        case .catalog(let catalog):
            let (hosts, base) = try policy.resolve(caller.model, in: catalog())
            let found = try await firstVerified(base, on: Self.rank(hosts, prefix: prefix, first: rerouted[prefix] ?? ""))
            return (found.replica, found.transport)
        case .gateway(let select):
            for replica in Self.order(selected.of(caller.key), prefix: prefix, first: rerouted[prefix] ?? "") {
                try Task.checkCancellation()
                do {
                    return (replica, try await verified(replica).transport)
                } catch {
                    try checkOpen()
                    try Task.checkCancellation()
                    selected.forget(replica, for: caller.key)
                }
            }
            return try await selectedReplica(for: caller, prefix: prefix, select: select)
        }
    }

    /// `candidate(for:prefix:)` for a verification that no request started.
    /// No request asked for the replica, so the gateway's refusal is no
    /// answer to one: it is thrown as the error that it amounts to.
    private func candidate(verifyingFor caller: GatewayCaller) async throws -> (replica: Replica, transport: any GatewayReplica) {
        do {
            return try await candidate(for: caller, prefix: "")
        } catch let refusal as GatewayRefusal {
            throw refusal.error
        }
    }

    /// The first of hosts on which base, a model's replica without its host,
    /// verifies, with its transport and verification. With none it throws
    /// the last failure.
    private func firstVerified(
        _ base: Replica,
        on hosts: [String]
    ) async throws -> (replica: Replica, transport: any GatewayReplica, verification: VerificationReport) {
        var failure: Error?
        for host in hosts {
            try Task.checkCancellation()
            do {
                let replica = base.on(host)
                let (transport, verification) = try await verified(replica)
                return (replica, transport, verification)
            } catch {
                try checkOpen()
                failure = error
            }
        }
        throw failure ?? TinfoilError.configuration("model \"\(base.pinnedModel)\" has no replicas")
    }

    /// Asks the gateway for a replica for caller's request with prefix and
    /// returns it once its attestation document, which comes with the
    /// answer, verifies under the policy resolved for the model from the
    /// answer's project and repository. A replica that fails is left out of
    /// the next answer, up to `maximumSelections` answers.
    private func selectedReplica(
        for caller: GatewayCaller,
        prefix: String,
        select: Select
    ) async throws -> (replica: Replica, transport: any GatewayReplica) {
        var exclude: [String] = []
        var failure: Error?
        for _ in 0..<Self.maximumSelections {
            try Task.checkCancellation()
            let nonce = policy.attestor.newNonce()
            let selection: GatewaySelection
            do {
                selection = try await select(caller, prefix, nonce, exclude)
            } catch let refusal as GatewayRefusal {
                // The gateway's refusal to select another replica does not
                // replace the failure of the one that it selected before.
                throw failure ?? refusal
            }
            try checkOpen()
            let replica = try policy.resolve(caller.model, in: [caller.model: selection.entry]).replica.on(selection.label)
            let transport = try replicaTransport(for: replica)
            // A replica that another caller's requests verified needs no more.
            if await transport.currentVerification == nil {
                do {
                    _ = try await transport.verify(document: selection.document, nonce: nonce)
                    try checkOpen()
                } catch {
                    try checkOpen()
                    try Task.checkCancellation()
                    failure = error
                    exclude.append(selection.label)
                    continue
                }
            }
            selected.learn(replica, for: caller.key)
            return (replica, transport)
        }
        throw failure ?? TinfoilError.network("the gateway selected no replica for model \"\(caller.model)\"")
    }

    /// replica's transport once it verifies, so that a caller can fall over
    /// to another replica before sealing anything to it
    private func verified(_ replica: Replica) async throws -> (transport: any GatewayReplica, verification: VerificationReport) {
        let transport = try replicaTransport(for: replica)
        let verification = try await transport.usableVerification()
        try checkOpen()
        return (transport, verification)
    }

    /// replica's transport, made on first use. The router keeps at most
    /// `maximumReplicas` replicas, those that failed verification included:
    /// for one more, it gives up the replica that it used least recently.
    private func replicaTransport(for replica: Replica) throws -> any GatewayReplica {
        try checkOpen()
        uses += 1
        if let existing = replicas[replica] {
            replicas[replica]?.used = uses
            return existing.replica
        }
        let transport = try makeReplica(replica, policy.attestor(for: replica))
        if replicas.count >= maximumReplicas, let oldest = replicas.min(by: { $0.value.used < $1.value.used })?.key {
            giveUp(oldest)
        }
        replicas[replica] = (transport, [], uses)
        return transport
    }

    /// Stops keeping replica: its transport and its verification are let go,
    /// and no caller has it any more, so a later request for it verifies it
    /// again. Requests that its transport already carries finish.
    private func giveUp(_ replica: Replica) {
        replicas[replica] = nil
        selected.forget(replica)
    }

    private func remember(_ prefix: String, _ host: String) {
        guard !prefix.isEmpty else {
            return
        }
        if rerouted.count >= Self.maximumRerouted {
            rerouted = [:]
        }
        rerouted[prefix] = host
    }

    /// replicas in the order that `rank` gives their hosts, each once, so
    /// that two replicas that one label names under different entries are
    /// both tried
    static func order(_ replicas: [Replica], prefix: String, first: String) -> [Replica] {
        var remaining = replicas
        return rank(replicas.map(\.host), prefix: prefix, first: first).compactMap { host in
            remaining.firstIndex { $0.host == host }.map { remaining.remove(at: $0) }
        }
    }

    /// hosts ordered by rendezvous score for a cache prefix, with first, if
    /// it is one of them, ahead of the rest; in random order without a prefix
    static func rank(_ hosts: [String], prefix: String, first: String) -> [String] {
        guard !prefix.isEmpty else {
            return hosts.shuffled()
        }
        func score(_ host: String) -> UInt64 {
            SHA256.hash(data: Data((prefix + "\u{0}" + host).utf8)).prefix(8).reduce(0) { $0 << 8 | UInt64($1) }
        }
        var ranked = hosts.sorted { score($0) > score($1) }
        if let index = ranked.firstIndex(of: first), index > 0 {
            ranked.remove(at: index)
            ranked.insert(first, at: 0)
        }
        return ranked
    }
}

extension GatewayRouter.Replica {
    func on(_ host: String) -> Self {
        var replica = self
        replica.host = host
        return replica
    }
}

extension TinfoilError {
    /// The same error, its message led by context
    func prefixed(_ context: String) -> TinfoilError {
        switch self {
        case .configurationError(let failure):
            .configuration("\(context): \(failure.message)")
        case .networkError(let failure):
            .network("\(context): \(failure.message)", urlError: failure.urlError, status: failure.status)
        case .attestationError(let failure):
            .attestation("\(context): \(failure.message)", verificationError: failure.verificationError)
        }
    }
}
