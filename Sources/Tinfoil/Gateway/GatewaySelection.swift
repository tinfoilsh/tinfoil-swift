import Foundation

#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

/// A replica that the gateway selected for a request: the label that the
/// gateway names it by, what the gateway says to verify it against, and its
/// attestation document for the nonce that the gateway was asked with. All
/// of it is untrusted. A label stands where a catalog's host stands and is
/// never resolved or connected to.
struct GatewaySelection: Sendable {
    let label: String
    /// The model's project and repository, with the label as the one host
    let entry: CatalogEntry
    let document: Data
}

/// What a gateway selects a replica by: a request's model, its
/// `Authorization` header and its cache hints, each empty when the request
/// has none.
struct GatewayCaller: Equatable, Sendable {
    let model: String
    let authorization: String
    let hints: String

    /// What a replica is remembered under: the model and the cache hints
    /// without the size of the body, which grows with a conversation. The
    /// credential is no part of it.
    struct Key: Hashable, Sendable {
        let model: String
        let hints: String
    }

    var key: Key {
        let size = hints.range(of: GatewayCacheHints.sizeMember, options: .backwards)
        return Key(model: model, hints: String(hints[..<(size?.lowerBound ?? hints.endIndex)]))
    }
}

/// The gateway's answer, with a client or server error status, to a request
/// for a replica. For a caller's request it is the gateway's answer to that
/// request, as its refusal of a sealed request is, and `error` is what it
/// amounts to for a verification that no request started. No enclave
/// authenticates it.
struct GatewayRefusal: Error {
    let response: HTTPURLResponse
    let body: Data
    let error: TinfoilError

    /// The gateway's answer as the response to request: its status, its
    /// headers and its body
    func answer(to request: URLRequest) -> RecoverableResponse {
        let headers = response.allHeaderFields.reduce(into: [String: String]()) { headers, field in
            if let name = field.key as? String, let value = field.value as? String {
                headers[name] = value
            }
        }
        let answered = request.url.flatMap {
            HTTPURLResponse(url: $0, statusCode: response.statusCode, httpVersion: nil, headerFields: headers)
        }
        return RecoverableResponse(response: answered ?? response, recoveryToken: nil, body: AsyncThrowingStream { continuation in
            continuation.yield(body)
            continuation.finish()
        })
    }
}

/// Asks a gateway to select a replica:
/// `GET {gateway URL}/replica-attestation?nonce={hex}[&exclude={labels}]`.
enum GatewaySelector {
    static let path = "replica-attestation"
    static let projectHeader = "X-Tinfoil-Project"
    static let repoHeader = "X-Tinfoil-Repo"
    static let credentialHeader = "Authorization"
    static let nonceBytes = 32
    private static let notFound = 404
    /// What a host with an optional port is written with
    private static let labelCharacters = CharacterSet(
        charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._:[]"
    )

    /// A GET of url with the given request headers, which returns the body
    /// and the response of a `2xx` reply, or of one with a client or server
    /// error status, and throws for any other
    typealias Get = @Sendable (_ url: URL, _ headers: [String: String]) async throws -> (body: Data, response: HTTPURLResponse)

    /// The GET that asks a gateway for a replica through fetcher, under the
    /// bounds of an attestation fetch. The request carries headers, the
    /// caller's credential among them, so it follows no redirect.
    static func get(through fetcher: DocumentFetcher = DocumentFetcher()) -> Get {
        { url, headers in
            try await fetcher.fetchResponse(url, headers: headers, returningErrorAnswers: true)
        }
    }

    /// `{base}/replica-attestation?nonce={hex}[&exclude={labels}]`
    static func url(_ base: URL, nonce: Data, exclude: [String]) throws -> URL {
        guard nonce.count == nonceBytes else {
            throw TinfoilError.configuration("nonce must be \(nonceBytes) bytes, got \(nonce.count)")
        }
        var query = "nonce=" + nonce.map { String(format: "%02x", $0) }.joined()
        if !exclude.isEmpty {
            let escaped = exclude.compactMap { $0.addingPercentEncoding(withAllowedCharacters: .queryValueUnreserved) }
            guard escaped.count == exclude.count else {
                throw TinfoilError.configuration("cannot encode the excluded replicas \(exclude)")
            }
            query += "&exclude=" + escaped.joined(separator: ",")
        }
        guard let url = URL(string: joined(base, path: path) + "?" + query) else {
            throw TinfoilError.configuration("cannot form a replica attestation URL under \(base.absoluteString)")
        }
        return url
    }

    /// Asks the gateway at base for a replica for caller's request, leaving
    /// out the replicas labeled in exclude, and returns its answer for
    /// nonce. The request carries the model, and the credential and the
    /// cache hints when the caller's request has them, since the gateway
    /// selects as it routes a request with these headers. An answer
    /// with a client or server error status is thrown as a `GatewayRefusal`,
    /// whose error is a configuration error for a model that the gateway
    /// does not serve and a network error for any other status. Any other
    /// failure, a redirect included, is a network error, except the caller's
    /// cancellation.
    static func select(
        at base: URL,
        for caller: GatewayCaller,
        nonce: Data,
        exclude: [String],
        get: Get
    ) async throws -> GatewaySelection {
        var headers = [GatewayRequest.modelHeader: caller.model]
        if !caller.authorization.isEmpty {
            headers[credentialHeader] = caller.authorization
        }
        if !caller.hints.isEmpty {
            headers[GatewayRequest.cacheHintsHeader] = caller.hints
        }
        let asked = try url(base, nonce: nonce, exclude: exclude)
        let answer = try await get(asked, headers)
        let status = answer.response.statusCode
        if DocumentFetcher.errorStatuses.contains(status) {
            throw GatewayRefusal(
                response: answer.response,
                body: answer.body,
                error: status == notFound
                    ? .configuration("model \"\(caller.model)\" is not served by the gateway")
                    : DocumentFetcher.statusError(asked, status: status)
            )
        }
        guard let label = answer.response.value(forHTTPHeaderField: GatewayRequest.sealHeader), !label.isEmpty else {
            throw TinfoilError.network("the gateway's answer names no replica: missing \(GatewayRequest.sealHeader) header")
        }
        guard isLabel(label) else {
            throw TinfoilError.network("the gateway named a replica by an invalid label \"\(quotedRouterHost(label))\"")
        }
        return GatewaySelection(
            label: label,
            entry: CatalogEntry(
                repo: answer.response.value(forHTTPHeaderField: repoHeader) ?? "",
                project: answer.response.value(forHTTPHeaderField: projectHeader) ?? "",
                hosts: [label]
            ),
            document: answer.body
        )
    }

    /// Whether label is written as a host with an optional port. Foundation
    /// folds a repeated header into one comma-separated value, which is not
    /// one, so an answer that names two replicas is refused too.
    static func isLabel(_ label: String) -> Bool {
        label.unicodeScalars.allSatisfy(labelCharacters.contains) && GatewayCatalog.isAuthority(label)
    }
}
