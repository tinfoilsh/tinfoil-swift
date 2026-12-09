import Foundation

/// A gateway catalog entry: the repository or config registry project a
/// model's replicas run and the replicas' hosts. The gateway is not trusted:
/// each replica is verified against the repository or the project before a
/// request is sealed to it.
///
/// Experimental: the gateway route is new, and this API may change or be
/// removed in a later release.
public struct CatalogEntry: Sendable, Equatable, Codable {
    /// The `owner/name` repository that the model's replicas run, as the
    /// gateway reports it, or empty
    public let repo: String
    /// The `org/name` config registry project that the model's replicas run,
    /// as the gateway reports it, or empty
    public let project: String
    /// The replicas' hosts, each with an optional port
    public let hosts: [String]

    public init(repo: String = "", project: String = "", hosts: [String]) {
        self.repo = repo
        self.project = project
        self.hosts = hosts
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        repo = try container.decodeIfPresent(String.self, forKey: .repo) ?? ""
        project = try container.decodeIfPresent(String.self, forKey: .project) ?? ""
        hosts = try container.decode([String].self, forKey: .hosts)
    }

    /// Whether the entry can be routed to: a bare repository or project of
    /// Tinfoil's, without a tag or digest, and at least one replica
    var isTrusted: Bool {
        hasTrustedRepo || hasTrustedProject
    }

    var hasTrustedRepo: Bool {
        GatewayCatalog.isBare(repo, under: GatewayCatalog.trustedRepoOwner) && !hosts.isEmpty
    }

    var hasTrustedProject: Bool {
        GatewayCatalog.isBare(project, under: GatewayCatalog.trustedProjectNamespace) && !hosts.isEmpty
    }
}

/// A gateway catalog: model names to untrusted repository and replica
/// entries.
///
/// Experimental: the gateway route is new, and this API may change or be
/// removed in a later release.
public typealias Catalog = [String: CatalogEntry]

enum GatewayCatalog {
    static let trustedRepoOwner = "tinfoilsh/"
    /// The config registry namespace of Tinfoil's model enclaves, which the
    /// client trusts without a pin
    static let trustedProjectNamespace = "tinfoil-inference/"
    static let path = "/catalog"
    static let fetchTimeout: TimeInterval = 10
    static let maximumBytes = 2 << 20
    // The gateway lists only replicas passing its health checks and reloads
    // its config every 10 seconds, so a client refreshes as often.
    static let refreshInterval: Duration = .seconds(10)

    /// Checks repository syntax with the framework's reference parser; a
    /// framework that can't build a default verifier trusts no entry.
    static let referenceSyntax: GoAttestationVerifier? = try? GoAttestationVerifier()

    /// The pin that a replica running reference is verified against: a
    /// `tinfoil-inference/` project, the catalog's for a model without a pin
    /// or a project pin's, or otherwise the pinned repository alone. Neither
    /// is widened to the other namespace under the same name, since the two
    /// namespaces have unrelated owners.
    static func pin(_ reference: String) -> Pin {
        if reference.hasPrefix(trustedProjectNamespace) {
            return Pin(project: reference)
        }
        return Pin(repo: reference)
    }

    /// Whether reference is a name of owner's, without a tag or digest
    static func isBare(_ reference: String, under owner: String) -> Bool {
        guard reference.hasPrefix(owner), !reference.contains("@"), let syntax = referenceSyntax else {
            return false
        }
        return (try? syntax.checkPinVerifiability(pin(reference))) != nil
    }

    /// The catalog fetch's default GET, bounded in time and size
    static let defaultFetch: @Sendable (URL) async throws -> Data = {
        try await DocumentFetcher(timeout: fetchTimeout, maximumBodyBytes: maximumBytes).fetch($0)
    }

    /// Reads the catalog of the gateway at host, `https://{host}/catalog`,
    /// keeping only the entries that can be routed to.
    static func fetch(
        host: String,
        fetch: @Sendable (URL) async throws -> Data = defaultFetch
    ) async throws -> Catalog {
        // host is an authority: a host with an optional port, nothing else.
        guard !host.isEmpty, !host.contains(where: { "/?#@".contains($0) }),
              let url = URL(string: "https://\(host)\(path)"), url.host != nil, url.path == path
        else {
            throw TinfoilError.configuration("the gateway host must be a host with an optional port, not \(host)")
        }
        return try await self.fetch(url: url, fetch: fetch)
    }

    /// Reads the catalog at url, keeping only the entries that can be routed
    /// to.
    static func fetch(
        url: URL,
        fetch: @Sendable (URL) async throws -> Data = defaultFetch
    ) async throws -> Catalog {
        let body = try await fetch(url)
        let catalog: Catalog
        do {
            catalog = try JSONDecoder().decode(Catalog.self, from: body)
        } catch {
            throw TinfoilError.network("decoding gateway catalog: \(error)")
        }
        return catalog.filter { $0.value.isTrusted }
    }
}

/// Fetches the catalog on first use and refreshes it on use once the refresh
/// interval has passed. Callers share one fetch. Until a fetch succeeds,
/// callers wait for it, and a failure is retried on the next use. After that
/// callers never wait: the last catalog is returned while a refresh runs, and
/// a failed refresh keeps it for another interval.
actor CatalogCache {
    private let fetch: @Sendable () async throws -> Catalog
    private let now: @Sendable () -> ContinuousClock.Instant
    private var catalog: Catalog?
    private var refreshAt: ContinuousClock.Instant
    private var loading: Task<Catalog, Error>?

    init(
        fetch: @escaping @Sendable () async throws -> Catalog,
        now: @escaping @Sendable () -> ContinuousClock.Instant = { .now }
    ) {
        self.fetch = fetch
        self.now = now
        self.refreshAt = now()
    }

    func get() async throws -> Catalog {
        if let catalog {
            if now() >= refreshAt, loading == nil {
                // Moving the deadline now keeps later callers from starting
                // another refresh; load sets it again when it finishes.
                refreshAt = now() + GatewayCatalog.refreshInterval
                loading = Task { try await self.load() }
            }
            return catalog
        }
        let task = loading ?? Task { try await self.load() }
        loading = task
        return try await waitForSharedTask(task)
    }

    private func load() async throws -> Catalog {
        defer { loading = nil }
        do {
            let fetched = try await fetch()
            catalog = fetched
            refreshAt = now() + GatewayCatalog.refreshInterval
            return fetched
        } catch {
            if catalog != nil {
                refreshAt = now() + GatewayCatalog.refreshInterval
            }
            throw error
        }
    }
}
