import Foundation

#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

/// Obtains the attestation document of an enclave for a challenge nonce, in
/// place of the client's direct fetch from the enclave. Create one with
/// `AttestationFetcher.relay(_:)`, which fetches through a relay on another
/// origin, or with `init(_:)` and a closure of your own.
///
/// The client verifies whatever a fetcher returns as it verifies a document
/// that it fetched itself, so a fetcher is not trusted: it can make
/// verification fail, but it can't make an enclave pass that wouldn't pass
/// otherwise.
///
/// A client uses its fetcher for every verification that fetches a document:
/// when it is created, whenever it verifies again after an expiry or a key
/// rotation, and, on the router route, for the fallback. On the router route,
/// the documents of the candidates that discovery tries come from the router
/// attestation fetch instead (see `RouterAttestationFetcher`).
public struct AttestationFetcher: Sendable {
    /// Fetches the document of `host`, a host with an optional port, for
    /// `nonce`, the fresh challenge that the document must answer
    typealias Fetch = @Sendable (_ host: String, _ nonce: Data) async throws -> Data

    let fetch: Fetch
    /// The relay's URL, checked when a client is created; nil for a closure
    let relayURL: URL?

    /// A fetcher that calls `fetch` with the enclave's host, with an optional
    /// port, and the challenge nonce that the document must answer, and
    /// returns the document's bytes.
    ///
    /// It runs for at most 30 seconds; a verification that several callers
    /// share is not any one caller's, so a caller's cancellation ends only
    /// that caller's wait. An error that it throws is reported as
    /// `TinfoilError.networkError`, unless it already is a `TinfoilError`,
    /// which keeps its case. It may be called concurrently.
    public init(_ fetch: @escaping @Sendable (_ host: String, _ nonce: Data) async throws -> Data) {
        self.fetch = fetch
        self.relayURL = nil
    }

    private init(relayURL: URL, fetch: @escaping Fetch) {
        self.fetch = fetch
        self.relayURL = relayURL
    }

    /// A fetcher that fetches documents through a relay, such as an endpoint
    /// on the application's own origin that forwards each request to the
    /// enclave that it names. A client that shouldn't reveal its IP address
    /// to enclaves, or that may reach only one origin, then reaches only the
    /// relay.
    ///
    /// It sends `GET {url}/.well-known/tinfoil-attestation?nonce={nonce}&enclave={host}`,
    /// where `nonce` is the challenge in lowercase hex and `host` is the
    /// enclave's host, with its port, encoded as a query value, with the SDK
    /// identity headers that a direct fetch sends. A `2xx` response's body is
    /// the document. It applies the bounds of a direct fetch: 30 seconds,
    /// 32 MiB, and no redirect to a URL that isn't HTTPS.
    ///
    /// - Parameter url: The relay's base URL. Its path, if any, is where the
    ///   relay is mounted: the request path joins under it, whether or not it
    ///   ends with "/". It must use HTTPS; `http` is accepted only when its
    ///   host is `localhost` or a loopback IP address. A URL with
    ///   credentials, a query or a fragment, even an empty one, is refused
    ///   when a client is created, before any network I/O.
    public static func relay(_ url: URL) -> AttestationFetcher {
        relay(url, get: { try await DocumentFetcher().fetch($0, allowingLoopbackHTTP: true) })
    }

    /// `relay(_:)` with the GET that it sends through, for tests
    static func relay(_ url: URL, get: @escaping @Sendable (URL) async throws -> Data) -> AttestationFetcher {
        AttestationFetcher(relayURL: url) { host, nonce in
            try await get(relayAttestationURL(url, host: host, nonce: nonce))
        }
    }

    /// `{relay}/.well-known/tinfoil-attestation?nonce={hex}&enclave={host}`
    static func relayAttestationURL(_ relay: URL, host: String, nonce: Data) throws -> URL {
        let nonceHex = nonce.map { String(format: "%02x", $0) }.joined()
        guard let enclave = host.addingPercentEncoding(withAllowedCharacters: .queryValueUnreserved),
              let url = URL(string: joined(relay, path: ".well-known/tinfoil-attestation") + "?nonce=\(nonceHex)&enclave=\(enclave)")
        else {
            throw TinfoilError.configuration("cannot form an attestation relay URL under \(relay.absoluteString) for \(host)")
        }
        return url
    }

    /// Fetches through the closure, bounded to 30 seconds, and gives its
    /// errors their category: a `TinfoilError` keeps its case, a cancellation
    /// passes through, and any other error is a network error.
    func callAsFunction(host: String, nonce: Data, timeout: TimeInterval = 30) async throws -> Data {
        do {
            guard let document = try await untilDeadline(timeout, { try await fetch(host, nonce) }) else {
                throw TinfoilError.network("fetching the attestation of \(host) timed out after \(Int(timeout)) seconds")
            }
            return document
        } catch let error as TinfoilError {
            throw error
        } catch let error as CancellationError {
            throw error
        } catch {
            if Task.isCancelled {
                throw CancellationError()
            }
            throw TinfoilError.network("fetching the attestation of \(host): \(error)")
        }
    }
}

/// Obtains a candidate router for router discovery together with that
/// router's attestation document, in place of the client's fetch from
/// `https://atc.tinfoil.sh/router-attestation`. Create one with
/// `RouterAttestationFetcher.relay(_:)`, which fetches through a relay on
/// another origin, or with `init(_:)` and a closure of your own.
///
/// Discovery calls it with a fresh challenge nonce for each candidate, and
/// with the hosts that it has rejected so far, in the order that it rejected
/// them. It returns the host of a router that those hosts don't include, and
/// that router's document for the nonce. The host is a DNS name of ASCII
/// letters, digits and "-" in labels separated by single dots, whose last
/// label is neither all digits nor starts with "0x"; an IPv4 address in
/// dotted-decimal form without leading zeros; or an IPv6 address in brackets
/// in its canonical RFC 5952 form with no zone that isn't IPv4-mapped. It is
/// optionally followed by ":" and a port from 1 to 65535 with no leading
/// zero, other than the default, 443, which is left out, so that each router
/// has one spelling. Discovery
/// verifies the document against the nonce as the document of that host, so
/// the fetcher only proposes a candidate: it can make verification fail, but
/// it can't make a router pass that wouldn't pass otherwise. A router that
/// fails verification is excluded from the next call. An error, a host in
/// any other form, a host that was excluded, or a
/// document over 32 MiB ends discovery with the fallback,
/// `inference.tinfoil.sh`, and is not reported. The fallback, and the chosen
/// router whenever the client verifies it again, are verified through the
/// client's `fetchAttestation`, or directly, never through this fetcher.
///
/// An attestation document doesn't name the host that serves it, so the
/// fetcher is trusted not to pair a host with another router's document: with
/// EHBP, such a host would receive the request headers, including the API
/// key, although not the sealed bodies. With TLS, it could only pass the
/// connection through to the router that the document attests.
public struct RouterAttestationFetcher: Sendable {
    /// Fetches a router other than the hosts in `exclude`, and its document
    /// for `nonce`
    typealias Fetch = @Sendable (_ nonce: Data, _ exclude: [String]) async throws -> (host: String, document: Data)
    /// A GET that returns the body and the response of a `2xx` reply
    typealias Get = @Sendable (URL) async throws -> (body: Data, response: HTTPURLResponse)

    let fetch: Fetch
    /// The relay's URL, checked when a client is created; nil for a closure
    /// and for Tinfoil's endpoint
    let relayURL: URL?

    /// A fetcher that calls `fetch` with the challenge nonce that the
    /// document must answer and the hosts that discovery has excluded, and
    /// returns a router's host, in the form that `RouterAttestationFetcher`
    /// describes, and the bytes of that router's document for the nonce.
    ///
    /// The task that runs it is cancelled when the caller of the client's
    /// initializer is cancelled, after 30 seconds, and when discovery's own
    /// 30 seconds pass; discovery doesn't wait for it after that. Any error
    /// that it throws ends discovery with the fallback.
    public init(_ fetch: @escaping @Sendable (_ nonce: Data, _ exclude: [String]) async throws -> (host: String, document: Data)) {
        self.fetch = fetch
        self.relayURL = nil
    }

    private init(relayURL: URL?, fetch: @escaping Fetch) {
        self.fetch = fetch
        self.relayURL = relayURL
    }

    /// A fetcher that fetches candidate routers through a relay, such as an
    /// endpoint on the application's own origin that forwards each request
    /// to `https://atc.tinfoil.sh/router-attestation` with the same query,
    /// and returns the status, the body and the `Tinfoil-Router-Host` header
    /// unchanged.
    ///
    /// It sends `GET {url}/router-attestation?nonce={nonce}&exclude={hosts}`,
    /// where `nonce` is the challenge in lowercase hex and `hosts` are the
    /// excluded hosts, each encoded as a query value and joined by commas,
    /// with `exclude` left out when there are none. It sends the SDK identity
    /// headers that a direct fetch sends, and nothing that identifies the
    /// caller. It takes a `2xx` response's body as the document and its
    /// `Tinfoil-Router-Host` header as the router's host, and applies the
    /// bounds of a direct fetch: 30 seconds, 32 MiB, and no redirect to a URL
    /// that isn't HTTPS. A missing or repeated `Tinfoil-Router-Host` header,
    /// or one that doesn't name a host in the form that
    /// `RouterAttestationFetcher` describes, is a failed fetch, which ends
    /// discovery with the fallback.
    ///
    /// - Parameter url: The relay's base URL, under the rules of
    ///   `AttestationFetcher.relay(_:)`. It is refused when a client is
    ///   created, before any network I/O, if it breaks them.
    public static func relay(_ url: URL) -> RouterAttestationFetcher {
        relay(url, get: { try await DocumentFetcher().fetchResponse($0, allowingLoopbackHTTP: true) })
    }

    /// `relay(_:)` with the GET that it sends through, for tests
    static func relay(_ url: URL, get: @escaping Get) -> RouterAttestationFetcher {
        RouterAttestationFetcher(relayURL: url, fetch: endpoint(url, get: get))
    }

    /// Tinfoil's endpoint, which discovery uses when the caller sets no
    /// fetcher
    static let tinfoil = tinfoil(get: { try await DocumentFetcher().fetchResponse($0) })

    /// Tinfoil's endpoint, fetched with get, for tests
    static func tinfoil(get: @escaping Get) -> RouterAttestationFetcher {
        RouterAttestationFetcher(relayURL: nil, fetch: endpoint(TinfoilConstants.routerAttestationBaseURL, get: get))
    }

    /// Fetches from a router attestation endpoint at base: Tinfoil's, or a
    /// relay that serves the same response.
    private static func endpoint(_ base: URL, get: @escaping Get) -> Fetch {
        { nonce, exclude in
            let (document, response) = try await get(routerAttestationURL(base, nonce: nonce, exclude: exclude))
            return (try routerHost(of: response), document)
        }
    }

    /// `{base}/router-attestation?nonce={hex}[&exclude={hosts}]`
    static func routerAttestationURL(_ base: URL, nonce: Data, exclude: [String]) throws -> URL {
        var query = "nonce=" + nonce.map { String(format: "%02x", $0) }.joined()
        if !exclude.isEmpty {
            let escaped = exclude.map { $0.addingPercentEncoding(withAllowedCharacters: .queryValueUnreserved) }
            guard escaped.allSatisfy({ $0 != nil }) else {
                throw TinfoilError.configuration("cannot encode the excluded router hosts \(exclude)")
            }
            query += "&exclude=" + escaped.compactMap { $0 }.joined(separator: ",")
        }
        guard let url = URL(string: joined(base, path: "router-attestation") + "?" + query) else {
            throw TinfoilError.configuration("cannot form a router attestation URL under \(base.absoluteString)")
        }
        return url
    }

    /// The router that a router attestation response names in its
    /// `Tinfoil-Router-Host` header. A missing, repeated or invalid header is
    /// a network error, as a response that can't be used is. Foundation folds
    /// a repeated header into one comma-separated value, which is not a
    /// router host, so the host check refuses it.
    static func routerHost(of response: HTTPURLResponse) throws -> String {
        guard let host = response.value(forHTTPHeaderField: TinfoilConstants.routerHostHeader), !host.isEmpty else {
            throw TinfoilError.network("the router attestation response names no router: missing \(TinfoilConstants.routerHostHeader) header")
        }
        guard isRouterHost(host) else {
            throw TinfoilError.network("the router attestation response names an invalid router host \"\(quotedRouterHost(host))\"")
        }
        return host
    }

    /// Fetches a candidate through the closure, bounded to timeout seconds,
    /// and checks what it returns: a router host, under `isRouterHost(_:)`,
    /// that `exclude` doesn't name, compared without regard to case, and a
    /// document of at most 32 MiB. A cancellation passes through as
    /// `CancellationError`; discovery treats any other error as a failed
    /// fetch.
    func callAsFunction(nonce: Data, exclude: [String], timeout: TimeInterval = 30) async throws -> (host: String, document: Data) {
        let fetched: (host: String, document: Data)?
        do {
            fetched = try await untilDeadline(timeout, { try await fetch(nonce, exclude) })
        } catch {
            if Task.isCancelled {
                throw CancellationError()
            }
            throw error
        }
        guard let fetched else {
            throw TinfoilError.network("fetching a router's attestation timed out after \(Int(timeout)) seconds")
        }
        let (host, document) = fetched
        guard isRouterHost(host) else {
            throw TinfoilError.network("the router attestation fetch named an invalid router host \"\(quotedRouterHost(host))\"")
        }
        guard !exclude.contains(where: { $0.caseInsensitiveCompare(host) == .orderedSame }) else {
            throw TinfoilError.network("the router attestation fetch named \(host), which discovery excluded")
        }
        guard document.count <= TinfoilConstants.maximumDocumentBytes else {
            throw TinfoilError.network("the router attestation document exceeds \(TinfoilConstants.maximumDocumentBytes) bytes")
        }
        return (host, document)
    }
}

/// The start of an invalid router host, for an error message. The host comes
/// from the router source and can be as long as a response header, so the
/// message quotes only its first 256 Unicode scalars, followed by "…" when
/// it is longer.
func quotedRouterHost(_ host: String) -> String {
    let quoted = 256
    let scalars = host.unicodeScalars
    guard let end = scalars.index(scalars.startIndex, offsetBy: quoted, limitedBy: scalars.endIndex), end != scalars.endIndex else {
        return host
    }
    return String(scalars[..<end]) + "…"
}

/// Whether host is a router host in its one accepted spelling: a DNS name or
/// IPv4 address of ASCII letters, digits and "-", in labels of 1 to 63
/// characters separated by single dots and at most 253 characters in all,
/// which must be an IPv4 address in dotted-decimal form without leading
/// zeros when its last label is all digits or starts with "0x"; or an IPv6
/// address in brackets in its canonical RFC 5952 form (compared without
/// regard to case) with no zone that isn't IPv4-mapped; either optionally
/// followed by ":" and a port from 1 to 65535 with no leading zero, other
/// than the default, 443. Nothing else, such as
/// percent-encoding, a comma or a trailing dot, is accepted, so that a
/// router that discovery excluded can't come back under another spelling.
func isRouterHost(_ host: String) -> Bool {
    if host.hasPrefix("[") {
        guard let end = host.firstIndex(of: "]") else {
            return false
        }
        let literal = String(host[host.index(after: host.startIndex)..<end])
        let rest = host[host.index(after: end)...]
        guard let canonical = canonicalIPv6(literal), canonical.caseInsensitiveCompare(literal) == .orderedSame else {
            return false
        }
        return rest.isEmpty || (rest.hasPrefix(":") && isPort(rest.dropFirst()))
    }
    var name = Substring(host)
    if let colon = host.lastIndex(of: ":") {
        guard isPort(host[host.index(after: colon)...]) else {
            return false
        }
        name = host[..<colon]
    }
    guard name.utf8.count <= 253 else {
        return false
    }
    let labels = name.split(separator: ".", omittingEmptySubsequences: false)
    let wellFormed = labels.allSatisfy { label in
        (1...63).contains(label.utf8.count) && label.unicodeScalars.allSatisfy { scalar in
            scalar.isASCII && (CharacterSet.alphanumerics.contains(scalar) || scalar == "-")
        }
    }
    guard wellFormed, let last = labels.last else {
        return false
    }
    // URL parsers read a name whose last label is a number, or starts with
    // "0x", as an IPv4 address that has several spellings, such as "127.1",
    // so such a name must be an IPv4 address in dotted-decimal form.
    if isDigits(last) || last.lowercased().hasPrefix("0x") {
        return labels.count == 4 && labels.allSatisfy { label in
            isDigits(label) && (label == "0" || label.first != "0") && label.utf8.count <= 3 && Int(label)! <= 255
        }
    }
    return true
}

/// Whether text is one or more ASCII decimal digits
private func isDigits(_ text: Substring) -> Bool {
    !text.isEmpty && text.utf8.allSatisfy { $0 >= UInt8(ascii: "0") && $0 <= UInt8(ascii: "9") }
}

/// Whether text is a port from 1 to 65535 in decimal digits with no leading
/// zero, other than 443, the default, which a router host leaves out
private func isPort(_ text: Substring) -> Bool {
    guard (1...5).contains(text.utf8.count), text.first != "0", isDigits(text),
          let port = Int(text)
    else {
        return false
    }
    return port <= 65535 && port != 443
}

/// The canonical RFC 5952 text form of the IPv6 address in text, which has
/// no brackets, or nil when text is not an IPv6 address without a zone, or
/// is an IPv4-mapped address, which platforms write in different forms.
private func canonicalIPv6(_ text: String) -> String? {
    guard !text.contains("%") else {
        return nil
    }
    var address = in6_addr()
    guard inet_pton(AF_INET6, text, &address) == 1 else {
        return nil
    }
    let bytes = withUnsafeBytes(of: &address) { Array($0) }
    if bytes[0..<10].allSatisfy({ $0 == 0 }), bytes[10] == 0xff, bytes[11] == 0xff {
        return nil
    }
    let groups = (0..<8).map { Int(bytes[2 * $0]) << 8 | Int(bytes[2 * $0 + 1]) }
    // The longest run of at least two zero groups, the first if several tie,
    // is written as "::".
    var best: Range<Int>?
    var start: Int?
    for index in 0...8 {
        if index < 8, groups[index] == 0 {
            start = start ?? index
        } else if let runStart = start {
            if index - runStart >= 2, index - runStart > (best?.count ?? 0) {
                best = runStart..<index
            }
            start = nil
        }
    }
    let hex = { (range: Range<Int>) in groups[range].map { String($0, radix: 16) }.joined(separator: ":") }
    guard let best else {
        return hex(0..<8)
    }
    return hex(0..<best.lowerBound) + "::" + hex(best.upperBound..<8)
}

/// `path` joined under `base`'s path, with the same result whether or not
/// that path ends with "/"
func joined(_ base: URL, path: String) -> String {
    var root = base.absoluteString
    while root.hasSuffix("/") {
        root.removeLast()
    }
    return root + "/" + path
}

private extension CharacterSet {
    /// RFC 3986 unreserved characters, which a query value carries unescaped
    static let queryValueUnreserved = CharacterSet(charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~")
}
