import XCTest
@testable import Tinfoil
import OpenAI

final class TinfoilIntegrationTests: XCTestCase {

    func testCreateVerifiesTheDefaultRouter() async throws {
        try requireLiveIntegration()
        // Attestation does not use the API key, so a placeholder is enough to
        // exercise discovery and verification end to end.
        let captured = Box<Result<VerificationReport, TinfoilError>?>(value: nil)

        _ = try await OpenAIClient(
            httpClient: RouterHTTPClient(
                options: .init(userCacheSecret: "test-secret", onVerificationAttempt: { _, result in captured.value = result })
            ),
            apiKey: "test-key"
        )

        guard case .success = captured.value else {
            return XCTFail("A successful verification should be reported, got \(String(describing: captured.value))")
        }
    }

    func testTheVersionIsReachableThroughTheModule() {
        XCTAssertEqual(Tinfoil.version, TinfoilConstants.sdkVersion)
    }

    /// The key comes only from the caller: the environment is not read.
    func testMissingAPIKeyIgnoresTheEnvironment() async throws {
        let original = ProcessInfo.processInfo.environment["TINFOIL_API_KEY"]
        setenv("TINFOIL_API_KEY", "from-the-environment", 1)
        defer {
            if let original {
                setenv("TINFOIL_API_KEY", original, 1)
            } else {
                unsetenv("TINFOIL_API_KEY")
            }
        }
        do {
            _ = try await OpenAIClient(apiKey: nil)
            XCTFail("Should have thrown a configuration error")
        } catch TinfoilError.configurationError(let failure) {
            XCTAssertTrue(failure.message.contains("pass apiKey or apiKeyProvider"), failure.message)
        } catch {
            XCTFail("Unexpected error: \(error)")
        }
    }

    /// Discovery's candidates come with their documents, so the attestation
    /// relay serves the fallback's verification and every later verification
    /// of the chosen router, and fails each of them when it is unreachable.
    func testAnUnreachableAttestationRelayFailsTheVerificationsThatItServes() async throws {
        try requireLiveIntegration()
        do {
            let client = try await RouterHTTPClient(options: .init(
                userCacheSecret: "test-secret",
                fetchAttestation: .relay(URL(string: "http://127.0.0.1:9")!)
            ))
            do {
                _ = try await client.reverify()
                XCTFail("Re-verification through an unreachable relay must fail")
            } catch TinfoilError.networkError {
            }
        } catch TinfoilError.networkError {
            // Discovery fell back, and the fallback's verification went
            // through the relay.
        } catch {
            XCTFail("expected a fetch error, got \(error)")
        }
    }
}
