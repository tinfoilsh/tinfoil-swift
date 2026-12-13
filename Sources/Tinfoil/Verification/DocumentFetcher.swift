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
    /// headers besides the SDK's own; an `Authorization` among them is not
    /// sent on to another origin that a redirect names.
    func fetchResponse(
        _ url: URL,
        headers: [String: String] = [:],
        allowingLoopbackHTTP: Bool = false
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
        let redirects = RedirectPolicy(
            maximumRedirects: Self.maximumRedirects,
            origin: URLHelpers.origin(from: url.absoluteString)
        )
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
            guard (200...299).contains(response.statusCode) else {
                throw TinfoilError.network(
                    "HTTP GET \(url.absoluteString): \(response.statusCode) \(HTTPURLResponse.localizedString(forStatusCode: response.statusCode))",
                    status: response.statusCode
                )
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
}

/// Follows HTTPS redirects up to a limit and refuses any other, recording why
/// so the fetch can report it instead of the redirect response. A redirect
/// that leaves the origin of the fetch is followed without the request's
/// `Authorization` header.
private final class RedirectPolicy: NSObject, URLSessionTaskDelegate, @unchecked Sendable {
    private static let credentialHeader = "Authorization"

    private let maximumRedirects: Int
    /// The origin that the fetch was sent to
    private let origin: String
    private let lock = NSLock()
    private var followed = 0
    private var _refusal: String?

    init(maximumRedirects: Int, origin: String) {
        self.maximumRedirects = maximumRedirects
        self.origin = origin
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
        if request.url?.scheme?.lowercased() != "https" {
            _refusal = "refusing redirect to non-HTTPS URL \(request.url?.absoluteString ?? "(none)")"
        } else if followed >= maximumRedirects {
            _refusal = "stopped after \(maximumRedirects) redirects"
        } else {
            followed += 1
        }
        let refused = _refusal != nil
        lock.unlock()
        var next = request
        if request.url.map({ URLHelpers.origin(from: $0.absoluteString) }) != origin {
            next.setValue(nil, forHTTPHeaderField: Self.credentialHeader)
        }
        completionHandler(refused ? nil : next)
    }
}
