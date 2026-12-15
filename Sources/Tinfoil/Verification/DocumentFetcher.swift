import Foundation

#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

/// Fetches attestation material with the app's own networking, so system
/// proxies and task cancellation apply. Its limits are those the other Tinfoil
/// SDKs use: HTTPS only, or HTTP to a loopback relay, and no redirect to a
/// URL that isn't HTTPS; a 30 second timeout; a 32 MiB cap on the body; and a session of its own for every fetch, because a
/// pooled connection may still reach a replica that is draining after a
/// cutover.
struct DocumentFetcher: Sendable {
    static let sdkNameHeader = "Tinfoil-SDK"
    static let sdkVersionHeader = "Tinfoil-SDK-Version"
    static let maximumRedirects = 10
    /// The statuses of a client or server error
    static let errorStatuses = 400...599

    private let timeout: TimeInterval
    private let maximumBodyBytes: Int
    private let makeConfiguration: @Sendable () -> URLSessionConfiguration

    /// - Parameter makeConfiguration: Builds each fetch's session
    ///   configuration; tests substitute protocol classes.
    init(
        timeout: TimeInterval = 30,
        maximumBodyBytes: Int = TinfoilConstants.maximumDocumentBytes,
        makeConfiguration: @escaping @Sendable () -> URLSessionConfiguration = { .ephemeral }
    ) {
        self.timeout = timeout
        self.maximumBodyBytes = maximumBodyBytes
        self.makeConfiguration = makeConfiguration
    }

    /// Returns the body of a GET of url, which must be HTTPS, or, with
    /// `allowingLoopbackHTTP`, HTTP to a host that is `localhost` or a
    /// loopback IP address as written, as a relay on the device may be.
    func fetch(_ url: URL, allowingLoopbackHTTP: Bool = false) async throws -> Data {
        try await fetchResponse(url, allowingLoopbackHTTP: allowingLoopbackHTTP).body
    }

    /// Fetches url as `fetch` does, and also returns the successful response,
    /// whose headers a router attestation fetch reads. The request carries
    /// headers besides the SDK's own. A request that carries any, as a
    /// credential may be among them, follows no redirect: one is a network
    /// error, and nothing is sent where it points. With
    /// `returningErrorAnswers`, a response with a client or server error
    /// status is returned as a successful one is, with its body, for a
    /// caller that passes such an answer on.
    func fetchResponse(
        _ url: URL,
        headers: [String: String] = [:],
        allowingLoopbackHTTP: Bool = false,
        returningErrorAnswers: Bool = false
    ) async throws -> (body: Data, response: HTTPURLResponse) {
        let loopbackHTTP = allowingLoopbackHTTP && url.scheme?.lowercased() == "http" && URLHelpers.hasLoopbackHost(url)
        guard url.scheme?.lowercased() == "https" || loopbackHTTP else {
            throw TinfoilError.configuration("attestation must be fetched over HTTPS, not \(url.absoluteString)")
        }
        var request = URLRequest(url: url)
        for (name, value) in headers {
            request.setValue(value, forHTTPHeaderField: name)
        }
        request.setValue(TinfoilConstants.sdkName, forHTTPHeaderField: Self.sdkNameHeader)
        request.setValue(TinfoilConstants.sdkVersion, forHTTPHeaderField: Self.sdkVersionHeader)

        let configuration = makeConfiguration()
        configuration.timeoutIntervalForRequest = timeout
        configuration.timeoutIntervalForResource = timeout
        configuration.urlCache = nil
        configuration.httpShouldSetCookies = false
        let redirects = RedirectPolicy(maximumRedirects: headers.isEmpty ? Self.maximumRedirects : nil)
        let session = URLSession(configuration: configuration, delegate: redirects, delegateQueue: nil)
        defer { session.invalidateAndCancel() }

        do {
            let (bytes, response) = try await session.bytes(for: request)
            // A refused redirect completes with the redirect response itself.
            if let refusal = redirects.refusal {
                throw TinfoilError.network(refusal)
            }
            guard let response = response as? HTTPURLResponse else {
                throw TinfoilError.network("GET \(url.absoluteString) returned a response that is not HTTP")
            }
            guard (200...299).contains(response.statusCode)
                || (returningErrorAnswers && Self.errorStatuses.contains(response.statusCode))
            else {
                throw Self.statusError(url, status: response.statusCode)
            }
            if response.expectedContentLength > Int64(maximumBodyBytes) {
                throw tooLarge(url)
            }
            var body = Data()
            for try await byte in bytes {
                body.append(byte)
                if body.count > maximumBodyBytes {
                    throw tooLarge(url)
                }
            }
            return (body, response)
        } catch let error as TinfoilError {
            throw error
        } catch {
            if Task.isCancelled {
                throw CancellationError()
            }
            let urlError = error as? URLError
            if urlError?.code == .timedOut {
                throw TinfoilError.network("GET \(url.absoluteString) timed out after \(Int(timeout)) seconds", urlError: urlError)
            }
            throw TinfoilError.network("GET \(url.absoluteString): \(error.localizedDescription)", urlError: urlError)
        }
    }

    private func tooLarge(_ url: URL) -> TinfoilError {
        .network("response from \(url.absoluteString) exceeds \(maximumBodyBytes) bytes")
    }

    /// The network error of a GET of url that was answered with status
    static func statusError(_ url: URL, status: Int) -> TinfoilError {
        .network(
            "HTTP GET \(url.absoluteString): \(status) \(HTTPURLResponse.localizedString(forStatusCode: status))",
            status: status
        )
    }
}

/// Follows HTTPS redirects up to a limit and refuses any other, recording why
/// so the fetch can report it instead of the redirect response. Without a
/// limit it refuses every redirect.
private final class RedirectPolicy: NSObject, URLSessionTaskDelegate, @unchecked Sendable {
    /// How many redirects are followed, or nil to follow none
    private let maximumRedirects: Int?
    private let lock = NSLock()
    private var followed = 0
    private var _refusal: String?

    init(maximumRedirects: Int?) {
        self.maximumRedirects = maximumRedirects
    }

    var refusal: String? {
        lock.lock()
        defer { lock.unlock() }
        return _refusal
    }

    func urlSession(
        _ session: URLSession,
        task: URLSessionTask,
        willPerformHTTPRedirection response: HTTPURLResponse,
        newRequest request: URLRequest,
        completionHandler: @escaping (URLRequest?) -> Void
    ) {
        lock.lock()
        if let maximumRedirects {
            if request.url?.scheme?.lowercased() != "https" {
                _refusal = "refusing redirect to non-HTTPS URL \(request.url?.absoluteString ?? "(none)")"
            } else if followed >= maximumRedirects {
                _refusal = "stopped after \(maximumRedirects) redirects"
            } else {
                followed += 1
            }
        } else {
            _refusal = "refusing redirect to \(request.url?.absoluteString ?? "(none)"): this request is not redirected"
        }
        let refused = _refusal != nil
        lock.unlock()
        completionHandler(refused ? nil : request)
    }
}
