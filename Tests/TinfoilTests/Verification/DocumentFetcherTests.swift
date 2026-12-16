import XCTest
import Foundation
@testable import Tinfoil

final class AttestationFetcherTests: XCTestCase {
    private let documentURL = URL(string: "https://enclave.example/.well-known/tinfoil-attestation?nonce=00")!

    private func fetcher(timeout: TimeInterval = 30, maximumBodyBytes: Int = 32 << 20) -> DocumentFetcher {
        DocumentFetcher(timeout: timeout, maximumBodyBytes: maximumBodyBytes) {
            let configuration = URLSessionConfiguration.ephemeral
            configuration.protocolClasses = [StubURLProtocol.self]
            return configuration
        }
    }

    /// - Parameters:
    ///   - urlError: The code of the network error it must carry, if any.
    ///   - status: The HTTP status it must carry, if any.
    private func assertFetchError(
        _ body: () async throws -> Data,
        containing expected: String,
        urlError expectedCode: URLError.Code? = nil,
        status expectedStatus: Int? = nil,
        file: StaticString = #filePath,
        line: UInt = #line
    ) async {
        do {
            _ = try await body()
            XCTFail("expected a fetch error mentioning \(expected)", file: file, line: line)
        } catch TinfoilError.networkError(let failure) {
            XCTAssertTrue(failure.message.contains(expected), "\(failure.message) should mention \(expected)", file: file, line: line)
            XCTAssertEqual(failure.urlError?.code, expectedCode, file: file, line: line)
            XCTAssertEqual(failure.status, expectedStatus, file: file, line: line)
        } catch {
            XCTFail("expected a fetch error, got \(error)", file: file, line: line)
        }
    }

    func testReturnsBodyAndIdentifiesTheSDK() async throws {
        StubURLProtocol.serve { _ in .response(status: 200, body: Data("document".utf8)) }

        let body = try await fetcher().fetch(documentURL)

        XCTAssertEqual(body, Data("document".utf8))
        let request = try XCTUnwrap(StubURLProtocol.requests.first)
        XCTAssertEqual(request.value(forHTTPHeaderField: "Tinfoil-SDK"), TinfoilConstants.sdkName)
        XCTAssertEqual(request.value(forHTTPHeaderField: "Tinfoil-SDK-Version"), TinfoilConstants.sdkVersion)
    }

    func testSendsTheHeadersThatItIsGivenBesidesItsOwn() async throws {
        StubURLProtocol.serve { _ in .headed(status: 200, headers: ["X-Tinfoil-Seal": "label"], body: Data("document".utf8)) }

        let (body, response) = try await fetcher().fetchResponse(documentURL, headers: ["Authorization": "Bearer key", "X-Tinfoil-Model": "m"])

        XCTAssertEqual(body, Data("document".utf8))
        XCTAssertEqual(response.value(forHTTPHeaderField: "X-Tinfoil-Seal"), "label")
        let request = try XCTUnwrap(StubURLProtocol.requests.first)
        XCTAssertEqual(request.value(forHTTPHeaderField: "Authorization"), "Bearer key")
        XCTAssertEqual(request.value(forHTTPHeaderField: "X-Tinfoil-Model"), "m")
        XCTAssertEqual(request.value(forHTTPHeaderField: "Tinfoil-SDK"), TinfoilConstants.sdkName)
    }

    func testRefusesPlainHTTPBeforeSending() async {
        StubURLProtocol.serve { _ in .response(status: 200, body: Data()) }

        do {
            _ = try await fetcher().fetch(URL(string: "http://enclave.example/.well-known/tinfoil-attestation")!)
            XCTFail("a plain HTTP URL must be refused")
        } catch TinfoilError.configurationError {
        } catch {
            XCTFail("expected a configuration error, got \(error)")
        }
        XCTAssertTrue(StubURLProtocol.requests.isEmpty)
    }

    func testFollowsHTTPSRedirect() async throws {
        let moved = URL(string: "https://replica.example/.well-known/tinfoil-attestation?nonce=00")!
        StubURLProtocol.serve { request in
            request.url == moved ? .response(status: 200, body: Data("document".utf8)) : .redirect(to: moved)
        }

        let body = try await fetcher().fetch(documentURL)

        XCTAssertEqual(body, Data("document".utf8))
        XCTAssertEqual(StubURLProtocol.requests.map(\.url), [documentURL, moved])
    }

    func testRefusesRedirectToPlainHTTP() async {
        let downgraded = URL(string: "http://enclave.example/.well-known/tinfoil-attestation?nonce=00")!
        StubURLProtocol.serve { _ in .redirect(to: downgraded) }

        await assertFetchError({ try await self.fetcher().fetch(self.documentURL) }, containing: "non-HTTPS")
        XCTAssertFalse(StubURLProtocol.requests.contains { $0.url == downgraded }, "The plain HTTP URL must not be requested.")
    }

    func testStopsAfterTooManyRedirects() async {
        StubURLProtocol.serve { request in
            let hop = Int(request.url?.lastPathComponent ?? "") ?? 0
            return .redirect(to: URL(string: "https://enclave.example/\(hop + 1)")!)
        }

        await assertFetchError(
            { try await self.fetcher().fetch(self.documentURL) },
            containing: "stopped after \(DocumentFetcher.maximumRedirects) redirects"
        )
        XCTAssertEqual(StubURLProtocol.requests.count, DocumentFetcher.maximumRedirects + 1)
    }

    func testRejectsUnsuccessfulStatus() async {
        StubURLProtocol.serve { _ in .response(status: 503, body: Data("unavailable".utf8)) }

        await assertFetchError({ try await self.fetcher().fetch(self.documentURL) }, containing: "503", status: 503)
    }

    /// A fetch that is asked to returns an answer with a client or server
    /// error status as it returns a successful one, under the same bound.
    func testReturnsAnErrorAnswerOnlyWhenAsked() async throws {
        let headers = ["Authorization": "Bearer key"]
        for status in [404, 503] {
            StubURLProtocol.serve { _ in .headed(status: status, headers: ["Retry-After": "7"], body: Data("refused".utf8)) }

            let (body, response) = try await fetcher().fetchResponse(documentURL, headers: headers, returningErrorAnswers: true)
            XCTAssertEqual(response.statusCode, status)
            XCTAssertEqual(response.value(forHTTPHeaderField: "Retry-After"), "7")
            XCTAssertEqual(body, Data("refused".utf8))

            await assertFetchError(
                { try await self.fetcher().fetchResponse(self.documentURL, headers: headers).body },
                containing: "\(status)",
                status: status
            )
        }

        StubURLProtocol.serve { _ in .response(status: 300, body: Data("choices".utf8)) }
        await assertFetchError(
            { try await self.fetcher().fetchResponse(self.documentURL, headers: headers, returningErrorAnswers: true).body },
            containing: "300",
            status: 300
        )

        StubURLProtocol.serve { _ in .response(status: 503, body: Data(repeating: 0x61, count: 16)) }
        await assertFetchError(
            { try await self.fetcher(maximumBodyBytes: 15).fetchResponse(self.documentURL, headers: headers, returningErrorAnswers: true).body },
            containing: "exceeds 15 bytes"
        )
    }

    func testKeepsTheNetworkError() async {
        StubURLProtocol.serve { _ in .failure(URLError(.notConnectedToInternet)) }

        await assertFetchError(
            { try await self.fetcher().fetch(self.documentURL) },
            containing: self.documentURL.absoluteString,
            urlError: .notConnectedToInternet
        )
    }

    func testCapsTheBody() async throws {
        StubURLProtocol.serve { _ in .response(status: 200, body: Data(repeating: 0x61, count: 16)) }
        let atCap = try await fetcher(maximumBodyBytes: 16).fetch(documentURL)
        XCTAssertEqual(atCap.count, 16)

        await assertFetchError({ try await self.fetcher(maximumBodyBytes: 15).fetch(self.documentURL) }, containing: "exceeds 15 bytes")
    }

    func testTimesOut() async {
        StubURLProtocol.serve { _ in .hang }

        await assertFetchError({ try await self.fetcher(timeout: 0.5).fetch(self.documentURL) }, containing: "timed out", urlError: .timedOut)
    }

    func testCancellationStopsTheFetch() async {
        StubURLProtocol.serve { _ in .hang }
        let fetch = Task { try await self.fetcher().fetch(self.documentURL) }
        try? await Task.sleep(nanoseconds: 100_000_000)
        fetch.cancel()

        do {
            _ = try await fetch.value
            XCTFail("a cancelled fetch must not succeed")
        } catch is CancellationError {
        } catch {
            XCTFail("expected CancellationError, got \(error)")
        }
    }
}
