import Tinfoil
import XCTest

/// The `type` of a chat model in the router's model list
private let chatModelType = "chat"

extension XCTestCase {
    /// Live tests reach Tinfoil's production services. As in the other Tinfoil
    /// SDKs, they run only when RUN_TINFOIL_INTEGRATION=true, and then any
    /// failure, an unreachable service included, fails the test.
    func requireLiveIntegration() throws {
        guard ProcessInfo.processInfo.environment["RUN_TINFOIL_INTEGRATION"] == "true" else {
            throw XCTSkip("Live test; set RUN_TINFOIL_INTEGRATION=true to run it")
        }
    }

    /// The chat models that Tinfoil's router lists now, sorted, so that a
    /// live test names no model of its own.
    func liveChatModels() async throws -> [String] {
        struct ModelList: Decodable {
            struct Model: Decodable {
                let id: String
                let type: String?
                let experimental: Bool?
            }

            let data: [Model]
        }
        let router = try await RouterHTTPClient(options: .init(userCacheSecret: "test-secret"))
        let (body, _) = try await router.data(from: URL(string: "/v1/models")!)
        await router.close()
        return try JSONDecoder().decode(ModelList.self, from: body).data
            .filter { $0.type == chatModelType && $0.experimental != true }
            .map(\.id)
            .sorted()
    }

    /// A chat model that Tinfoil's router serves now. The test is skipped
    /// when the router lists none.
    func liveChatModel() async throws -> String {
        guard let model = try await liveChatModels().first else {
            throw XCTSkip("Tinfoil's router lists no chat model")
        }
        return model
    }
}

/// Holds waiters until opened; once open, waits return immediately.
actor AsyncGate {
    private var isOpen = false
    private var waiters: [CheckedContinuation<Void, Never>] = []

    func wait() async {
        guard !isOpen else { return }
        await withCheckedContinuation { continuation in
            waiters.append(continuation)
        }
    }

    func open() {
        isOpen = true
        let pending = waiters
        waiters.removeAll()
        for waiter in pending {
            waiter.resume()
        }
    }
}
