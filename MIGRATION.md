# Migrating to the attestation v3 clients

This release verifies enclaves with Tinfoil's attestation v3 verifier, which
runs inside the bundled TinfoilGo framework, and aligns the Swift clients with
the Go SDK's. Most code changes are mechanical. This guide covers apps on
0.8.x (`TinfoilAI`) and apps on the 0.9.0 release candidates.

## From 0.8.x

### Module and entry point

The module is `Tinfoil`, not `TinfoilAI`, and it re-exports the OpenAI SDK, so
one import is enough.

```swift
// 0.8.x
import TinfoilAI
import OpenAI
let client = try await TinfoilAI.create(apiKey: key)

// Now
import Tinfoil
let client = try await OpenAIClient(apiKey: key)
```

`OpenAIClient` has the same OpenAI methods that `TinfoilAI` had (`chats`,
`chatsStream`, `audioCreateSpeechStream`, `createResponse` and the rest), and
`client.openAI` reaches any other method of the OpenAI client.

### `TinfoilAI.create` parameters

| 0.8.x | now |
|---|---|
| `apiKey`, `apiKeyProvider` | the same; one of them is required |
| `TINFOIL_API_KEY` when `apiKey` is nil | no longer read: pass the key |
| `githubRepo` with no enclave (Tinfoil's router) | `OpenAIClient(apiKey:)`, or `OpenAIClient(httpClient:apiKey:)` over a `RouterHTTPClient`; the router's trust is fixed |
| `githubRepo` with an enclave you name | `OpenAIClient(httpClient:apiKey:)` over `EnclaveHTTPClient(enclave:trust:)` with `trust: .repo("org/repo")` |
| `baseURL` (a proxy) and `attestationBundleURL` | the HTTP client's `options: .init(transport: .ehbp(proxyURL:), fetchAttestation: .relay(_:))`; see below |
| `parsingOptions`, `customHeaders`, `tinfoilEvents` | the same, on `OpenAIClient` |
| `userCacheSecret` | the `userCacheSecret` option of `RouterHTTPClient` and `GatewayHTTPClient`; see "Prompt cache" |
| `onVerification: (VerificationDocument?) -> Void` | `onVerificationAttempt: (String, Result<VerificationReport, TinfoilError>) -> Void`, which observes each attempt, and `verificationCheck: (VerifiedFacts) throws -> Void`, which can reject an enclave |

### Proxies and attestation

0.8.x fetched an attestation bundle from `attestationBundleURL` (by default
`https://atc.tinfoil.sh/attestation`). Now each client fetches the enclave's
attestation from the enclave itself, or through a relay that you pass as
`fetchAttestation: .relay(url)`, which forwards attestation requests to it.

To send requests through a proxy, pass `transport: .ehbp(proxyURL:)`: request
bodies are sealed to the enclave's attested key, and requests carry
`X-Tinfoil-Enclave-Url` so that the proxy can forward them. The proxy URL must
be HTTPS (or HTTP on localhost or a loopback address) and carry no
credentials, query or fragment. Its path is where the proxy is mounted: the
OpenAI client adds the API path, `/v1/` by default, under it.

```swift
let proxied = try await EnclaveHTTPClient(
    enclave: "enclave.example.com",
    trust: .repo("org/repo"),
    options: .init(
        transport: .ehbp(proxyURL: URL(string: "https://app.example/tinfoil/proxy")!),
        fetchAttestation: .relay(URL(string: "https://app.example/tinfoil")!)
    )
)
let client = try OpenAIClient(httpClient: proxied, apiKey: key)
```

### Transport

0.8.x sealed every request body with EHBP. The clients now pin each TLS
connection to the attested key by default, which protects headers and
requests without a body too. Pass `transport: .ehbp()` where you need bodies
sealed, as a proxy requires. `OpenAIClient(apiKey:)` uses pinned TLS.
Pinned connections accept only TLS 1.3; see the README's "Transport".

### `SecureClient`

`SecureClient` is replaced by `EnclaveHTTPClient` (an enclave you name) and
`RouterHTTPClient` (Tinfoil's router). Both are verified before their
initializer returns, so there is no separate `verify()`.

| 0.8.x | now |
|---|---|
| `SecureClient(githubRepo:enclaveURL:)` | `try await EnclaveHTTPClient(enclave:trust:)` (the enclave is a host, not a URL) |
| `SecureClient(githubRepo:attestationBundleURL:)` | `try await RouterHTTPClient()`, or `try await EnclaveHTTPClient(enclave:trust:options: .init(fetchAttestation: .relay(_:)))` |
| `verify()` | `ensureVerified()` (valid now, verifying only if needed) or `reverify()` |
| `verificationDocument`, `verifiedGroundTruth` | `currentVerification`, the `VerificationReport?` of the verification that requests use now, or `lastVerificationAttempt`, the most recent attempt as a `Result<VerificationReport, TinfoilError>?` |
| `verifiedEnclaveURL` | `enclave` and `baseURL` |
| `get(url:headers:)`, `post(url:headers:body:)` → `SecureResponse` | `data(from:)`, `data(for:)` → `(Data, HTTPURLResponse)` |

### Verification results

`VerificationDocument`, `GroundTruth`, `AttestationResponse`, `Measurement`,
`HardwareMeasurement` and the step states are replaced by a
`VerificationReport`: its `steps`, one for each layer of the verifier, and the
`VerifiedFacts` of a verification that passed:

| 0.8.x | `VerifiedFacts` |
|---|---|
| `configRepo` | `configRepo` |
| `releaseDigest`, `digest` | `codeDigest` |
| `releaseTag` | `codeTag` (`""` when there is none) |
| `codeMeasurement`, `enclaveMeasurement` | `codeMeasurement`, `enclaveMeasurement` (`VerifiedFacts.Measurement`) |
| `tlsPublicKey` | `tlsPublicKeyFingerprint` |
| `hpkePublicKey` | `hpkePublicKey` (`""` for a TLS-only enclave) |
| `verifier`, `verifiedAt` | `metadata.verifier`, `metadata.verifiedAt` (a `Date`), on the report |
| `securityVerified`, `steps` | the report's `steps`; `verifiedFacts` are set only when every step passed |
| — | `freshnessExpiresAt`, `cryptoMaterial`, and `config`, `runtime` and `platform` for a deployment verified from its config |

### Errors

Failures of configuration, of fetching attestation and of verification are a
`TinfoilError`, with one of three cases: `.configurationError`,
`.networkError` and `.attestationError`. When the verifier rejected the
document with a report, an attestation error's `verificationError` names the
layer that rejected it (envelope, provenance, quote or policy) and carries
the report. Otherwise `verificationError` is nil and the message alone says
what failed; a rejection that the verifier reported without a report still
leads its message with the layer, as in `quote: <detail>`. `message` is the
text alone, and `category` names the case.

Sending a request can also throw other errors: `URLError` for a transport
failure over pinned TLS other than a failed TLS handshake, which is a
`.networkError` whose `urlError` is the `URLError`, `EHBPError` from the EHBP layer (for example a key
that the enclave still rejects after a refresh), `CancellationError` when the
task is cancelled, and the OpenAI SDK's own errors for an API failure. An EHBP
response that fails EHBP's authentication, such as one whose body doesn't
decrypt or whose response nonce is missing or invalid, is an
`.attestationError`, and one whose body ends early is a `.networkError`.

A router or gateway client's initializer, and `OpenAIClient(apiKey:)`, throw
`SecureRandomError`, outside `TinfoilError`'s cases, when the system random
number generator fails while it generates the process's prompt-cache secret;
see "Prompt cache".

| 0.8.x | now |
|---|---|
| `TinfoilError.missingAPIKey` | `.configurationError` |
| `TinfoilError.invalidConfiguration` | `.configurationError` |
| `TinfoilError.connectionError` | `.networkError` |
| `VerificationError` | `.attestationError` |

### Low-level types

`EHBPURLSession`, `EHBPURLSessionFactory`, `TinfoilConstants`, `SecureResponse`
and the 0.8.x `VerificationCallback` are no longer public; the
`VerificationCallback` of this release is the type of the
`onVerificationAttempt` option. Send requests of your own with
an HTTP client's `data(for:)`, or with `recoverableBytes(for:)` for a streamed
EHBP response and its session recovery token.

## From the 0.9.0 release candidates

| 0.9.0-rc | now |
|---|---|
| `policy: VerificationPolicy(pinnedRegisters:freshnessMaxAge:)` | `options: .init(policy: Policy(pinnedRegisters:freshnessMaxAge:))` |
| `onEnclaveVerified`, `EnclaveVerifiedCallback` | `verificationCheck`, `VerificationCheck`; a rejection reads "verification check rejected <host>: <cause>" |
| `RouterHTTPClient`, `RouterOpenAIClient`, `EnclaveOpenAIClient` sealed with EHBP | pinned TLS by default; pass `transport: .ehbp()` to keep sealing, as a proxy requires |
| `Verification.codeTag: String?`, `hpkePublicKey: String?` | `VerifiedFacts.codeTag`, `hpkePublicKey`: `String`, `""` when absent |
| `Verification.verifiedAt`, `verifier` | `VerificationReport.metadata.verifiedAt`, `metadata.verifier` |
| `TINFOIL_API_KEY` read when no key is given | not read: pass `apiKey` or `apiKeyProvider` |
| `localizedDescription` of a `TinfoilError` | now led by the category, as in "configuration error: …"; `message` is the text alone |
| a base URL with `?` or `#` | refused |
| pinned TLS over TLS 1.2 | refused: a server without TLS 1.3 fails the handshake with `.networkError`, whose `urlError` is URLSession's `URLError` |
| `repo: "org/repo"` on `EnclaveHTTPClient` or `EnclaveOpenAIClient` | `trust: .repo("org/repo")` for a GitHub repository, or `trust: .project("org/project")` for a config registry project; see below |

The clients can now be closed with `close()`, after which their requests and
verifications fail with a configuration error. `OpenAIClient` takes a
`timeoutInterval`, 60 seconds by default, for how long a request may wait for
the next bytes of its response.

### HPKE keys (after 0.9.0-rc.8)

An enclave's `hpke` key may now be an MLKEM768-X25519 (X-Wing) key as well as
an X25519 key. `VerifiedFacts.hpkePublicKey` holds either, and the new
`hpkePublicKeyFormat` names its format, which names the KEM that EHBP seals
to when it seals to the `hpke` key: `VerifiedFacts.CryptoMaterial.x25519HPKEFormat`
or `mlkem768X25519HPKEFormat`. Code that decoded `hpkePublicKey` as a 32-byte
X25519 key should check the format first. An enclave may also endorse an
MLKEM768-X25519 key as an optional `hpke-pq` item, which the new
`VerifiedFacts.hpkePQPublicKey` holds and which EHBP prefers where the system
can use it; a failed report's `MeasuredFacts.hpkePQPublicKeyFingerprint`
(`hpke_pq_public_key_fp`) is its fingerprint.

An `hpke` item in any format but the two above, or an `hpke-pq` item in any
format but MLKEM768-X25519, now fails verification with `.attestationError`
under either transport. EHBP still needs an `hpke` item: a document without
one fails EHBP verification even when it has an `hpke-pq` item, and verifies
for `.tls` as before.

EHBP can seal to a hybrid key only from iOS, iPadOS, macOS, tvOS, watchOS and
visionOS 26, where CryptoKit implements MLKEM768-X25519. On iOS 17 to 18 and
macOS 14 to 15, EHBP ignores an `hpke-pq` key and seals to an X25519 `hpke`
key. An enclave whose `hpke` key is itself hybrid still verifies there and the
`.tls` transport works, but an EHBP request to it, including every gateway
request, fails with `.configurationError` before anything is sent, and the
enclave isn't verified again.

### Client configuration (after 0.9.0-rc.6)

The clients take a trust argument, on the enclave client only, and their
optional settings as one options value. Settings that only make sense
together are one value, such as a proxy URL inside `.ehbp(proxyURL:)`, so
the combinations that used to be refused at run time can no longer be
written. Single values, and the gateway's model pins, of which it needs at
least one, are still checked before any network I/O.

| 0.9.0-rc.6 | now |
|---|---|
| labelled options such as `EnclaveHTTPClient(enclave:pin:transportMode:…)` | `EnclaveHTTPClient(enclave:trust:options:)`, `RouterHTTPClient(options:)` and `GatewayHTTPClient(options:)`, with `EnclaveOptions`, `RouterOptions` and `GatewayOptions` |
| `pin: Pin(repo: r)`, `Pin(project: p)`, `Pin(repo: r, project: p)` | `trust: .repo(r)`, `.project(p)`, `.either(repo: r, project: p)` |
| `Verifier(configRegistryIDs: ids)` with `Pin(project: p)` | `.project(p, registryIDs: ids)`; an empty list is refused, and nil trusts the public registry |
| `Verifier(configSigningKeys: k)` | `.signedBy(keys: k, project:)` |
| `Verifier(configAuthorizer: a)` with `Pin.none` | `.authorizedBy(a)` |
| `EmbeddedReferences(config: .bytes(b, name: n))` with `Pin.none` | `.embeddedConfig(b, name: n)`; an embedded config reference is no longer supported |
| `Verifier.publicRegistryID` | `Trust.publicRegistryID` |
| `verifier: try Verifier(pinnedRegisters: r, freshnessMaxAge: a)` | `policy: Policy(pinnedRegisters: r, freshnessMaxAge: a)`; zero, not nil, selects the default age |
| `Verifier(freshnessSigningKeys: k)` | `Policy(artifacts: .endorsed(freshnessKeys: k))` |
| `Verifier(embeddedReferences: .init(runtime: r, platform: p))` | `Policy(artifacts: .embedded(runtime: r, platform: p))` |
| `ModelPin(repo: r, verifier: v)` | `ModelPin(repo: r, policy: p)` |
| `GatewayHTTPClient(baseURL: u)`, `GatewayHTTPClient.defaultBaseURL` | `GatewayHTTPClient(options: .init(url: u))`, `GatewayHTTPClient.defaultURL`. The URL is the gateway's origin, or the URL that it is mounted under, without the API path: `https://inference-gateway.tinfoil.sh/v1/` becomes `https://inference-gateway.tinfoil.sh/`, and the OpenAI client adds the API path under it |
| the gateway's catalog and attestation relay at the URL's origin | under the URL's path: `{url}/replica-attestation`, which replaces the catalog, and `{url}/.well-known/tinfoil-attestation` |
| a gateway client's relative request URL, such as `chat/completions`, resolved under `/v1/` | resolved under the gateway's URL: write `v1/chat/completions` |
| `transportMode: .tls` | `transport: .tls`, or unset |
| `transportMode: .ehbp` | `transport: .ehbp()` |
| `transportMode: .ehbp, baseURL: proxy` | `transport: .ehbp(proxyURL: proxy)`; the OpenAI client adds the API path under it, so `https://proxy.example/v1/` becomes `https://proxy.example/` |
| `baseURL` as a path on the enclave's own origin | gone; a proxy URL on the enclave's own origin is refused |
| `EnclaveHTTPClient.pin`, `RouterHTTPClient.pin` | `EnclaveHTTPClient.trust`; the router has none |
| `transportMode` accessor | `transport` |
| `EnclaveOpenAIClient(enclave:pin:…apiKey:)` | `OpenAIClient(httpClient: try await EnclaveHTTPClient(enclave:trust:options:), apiKey:)` |
| `RouterOpenAIClient(…)`, `GatewayOpenAIClient(…)` | `OpenAIClient(httpClient:apiKey:)` over a `RouterHTTPClient` or a `GatewayHTTPClient` |
| `Client(apiKey:)` | `OpenAIClient(apiKey:)` |
| the OpenAI client's base URL from the HTTP client's `baseURL`, whose path was the API path, or `/v1` for a bare origin | set by the SDK: the `apiPath` argument of `OpenAIClient`, `/v1/` by default, joined under the proxy URL, the enclave's origin or the gateway's URL, whose path is where the proxy or gateway is mounted. An empty or invalid API path is a configuration error |
| `userCacheSecret` on an enclave client | gone: the enclave client sends bodies as they are; set `user_cache_secret` per request |
| `attestationRelay: "relay.example"`, a host that serves `/.well-known/tinfoil-attestation?nonce=…&enclave=…` | `fetchAttestation: .relay(URL(string: "https://relay.example")!)`, a URL whose path is where the relay is mounted, or `AttestationFetcher { host, nonce in … }` |
| a router client with `attestationRelay`, which skipped discovery and asked the relay for the fallback router | discovery always runs; `fetchAttestation` fetches the documents of the fallback and of every later verification of the chosen router, and `fetchRouterAttestation: .relay(url)` fetches each candidate router and its document through `{url}/router-attestation`; see "Router discovery" below |

`OpenAIClient.httpClient` is an `any AttestedHTTPClient`; cast it to the
concrete client for that client's own members.

### Router discovery (after 0.9.0-rc.7)

The router client no longer fetches a list of routers from
`https://atc.tinfoil.sh/routers` and the document of each router that it
tries from the router. It makes one request per candidate,
`GET https://atc.tinfoil.sh/router-attestation?nonce={hex}`, and the endpoint
picks a router, fetches that router's document for the client's nonce, and
returns the document with the router's host in the `Tinfoil-Router-Host`
header. A router that fails verification is excluded from the next request,
as `&exclude={hosts}`, and a request that fails ends discovery with the
fallback, `inference.tinfoil.sh`.

| 0.9.0-rc.7 | now |
|---|---|
| `RouterOptions(fetchRouterList: .relay(url))`, which fetched `{url}/routers` | `RouterOptions(fetchRouterAttestation: .relay(url))`, which fetches `{url}/router-attestation?nonce={hex}[&exclude={hosts}]`; the relay forwards it to `https://atc.tinfoil.sh/router-attestation` with the same query and returns the status, the body and the `Tinfoil-Router-Host` header unchanged |
| `RouterListFetcher { … }`, returning the hosts to try | `RouterAttestationFetcher { nonce, exclude in … }`, returning `(host: String, document: Data)`: a router that `exclude` doesn't name and its document for `nonce` |
| `fetchAttestation` fetching the document of each router that discovery tries | `fetchAttestation` fetching the documents of the fallback and of every later verification of the chosen router; candidates' documents come with the candidates |
| routers tried in a random order | the endpoint picks the router |

### Verification reports (after 0.9.0-rc.6)

Verification returns a `VerificationReport`: the steps that the verifier ran,
the `VerifiedFacts` of a verification that passed, and, when the verifier
rejected the document, the `PartialFacts` that the steps before the failure
established. A rejection is still a `TinfoilError.attestationError`; its
`verificationError` carries the verifier's error and the report. This
release needs a TinfoilGo framework that returns the result in schema
version 3, which carries the report in the JSON form below, and refuses any
other version.

| 0.9.0-rc.6 | now |
|---|---|
| `Verification` | `VerifiedFacts`, the `verifiedFacts` of a `VerificationReport`; `metadata` moved to the report |
| `Verification.Measurement` | `VerifiedFacts.Measurement` |
| `ensureVerified()`, `reverify()`, the gateway's `ensureVerified(model:)` returning a `Verification` | the same calls, returning a `VerificationReport` |
| `current`, the last successful verification, kept after a later failure | `currentVerification`: the report of the verification that requests are bound to now, nil once it has expired or an attestation failure or a key rejection discarded it; and `lastVerificationAttempt`: the most recent attempt, as a `Result<VerificationReport, TinfoilError>?`, so a failure replaces an earlier success |
| `GatewayHTTPClient.current`, with each replica's last successful `verification` | `GatewayHTTPClient.replicas`, with each replica tried, failed ones included, its `current` verification and its `lastAttempt` |
| — | `GatewayHTTPClient.reverify(model:)`, which verifies again the replica that `ensureVerified(model:)` would return |
| `onVerificationResult: (Result<Verification, TinfoilError>) -> Void`, called once per verification run | `onVerificationAttempt: (String, Result<VerificationReport, TinfoilError>) -> Void`, called once for every attempt, retries and each router that discovery tries included, with the host that the attempt verified |
| `VerificationResultCallback` | `VerificationCallback` |
| `VerificationCheck` receiving a `Verification` | `VerificationCheck` receiving the `VerifiedFacts` |
| `Verification.Measurement`, `Verification.CryptoMaterial` conforming to `Decodable` | `VerifiedFacts.Measurement`, `VerifiedFacts.CryptoMaterial` conforming to `Encodable` only |

`JSONEncoder` writes a report, and each of the facts that it holds, in the
JSON form that every Tinfoil SDK writes: snake_case members, lowercase hex,
RFC 3339 times in UTC, `"schema_version": 1`, and no member that is null or
`""`. A measurement names its registers by platform, as
`{"platform": "tdx", "rtmr1": "…", "rtmr2": "…"}`, without one that is
unconstrained, and the TLS and HPKE keys appear only in
`verified_facts.crypto_material`. The types are `Encodable` but not
`Decodable`: nothing reads the form back into a report, since anyone can write
verified facts in JSON, so the form never authorizes a channel. A report that
a client hands out names the host that the client contacted, as
`metadata.host` (`VerificationMetadata.host`); it is not attested.

### Gateway model pins (after 0.9.0-rc.6)

A gateway client serves the models that it has pins for, and a model
without a pin only from the `tinfoil-inference` config registry project that
the gateway, or a catalog, names for it, which must be a bare
`tinfoil-inference/<name>`, without a tag, revision or digest. A request or
`ensureVerified(model:)` for a model without a pin that they name anything
else for, including one that the gateway starts to serve later, fails with
`TinfoilError.configurationError` before anything is verified or sealed; a
model without a pin is no longer verified against the repository that is
named for it.

| 0.9.0-rc.6 | now |
|---|---|
| `GatewayOptions(modelPins: pins, pinnedModelsOnly: true)` | `GatewayOptions(modelPins: pins)`; `pinnedModelsOnly` is gone |
| `GatewayOptions()` with no pins, serving every model in the catalog | `GatewayOptions()` serves the models for which the gateway, or a catalog, names a bare `tinfoil-inference/<name>` project, without a tag, revision or digest; pin any other model to serve it: `GatewayOptions(modelPins: ["model": ModelPin(project: "tinfoil-inference/model@v2")])` |
| `ReplicaVerification.pinnedModel` of `""` for an unpinned model | always the model's name |

After 0.9.0, a pinned model's replicas are verified against the pinned
`tinfoilsh/` repository alone. A replica that attests through a config
registry project named like the pinned repository no longer satisfies the
pin, and a request to it fails with `TinfoilError.attestationError` before
its body is sent, since the two namespaces have unrelated owners. Tinfoil's
gateway lists its models under `tinfoil-inference/` projects, which models
without a pin are verified against, so no working pin relied on the wider
check.

### Project pins (after 0.9.0)

`ModelPin(project:policy:)` pins a model to a config registry project,
`tinfoil-inference/<name>[@revision][@sha256:digest]`, whose complete
reference the model's replicas are verified against. `ModelPin(repo:policy:)`
and `ModelPin.repo` still work, with the behaviour above, but are deprecated:
repository pins match only v2 collateral, Tinfoil's model enclaves attest
through `tinfoil-inference/` projects, and repository pins will be removed
along with v2 collateral. A project pin isn't satisfied by repository
collateral of the same name either.

| 0.9.0 | now |
|---|---|
| `ModelPin(repo: "tinfoilsh/model", policy: p)` | `ModelPin(project: "tinfoil-inference/model", policy: p)` |
| `pin.repo` | `pin.project`, which is empty for a repository pin |

A project pin needs the gateway, or a catalog, to name the pin's bare project
for the model: when it names none, a request fails with
`TinfoilError.configurationError`, and when it names another project, with
`TinfoilError.attestationError`, in both cases before anything is verified
or sealed. A pin whose project is outside `tinfoil-inference/`, or whose
reference is malformed, fails the client's creation with
`TinfoilError.configurationError`.

### Gateway replica selection (after 0.9.0)

A gateway client no longer fetches the gateway's catalog. Creating one does
no network I/O, so the initializer is no longer `async`, and an unreachable
gateway fails a model's first request instead. The gateway selects a
request's replica: the client asks it for a replica when it remembers none
for the request, at `{url}/replica-attestation`, verifies the attestation
document that comes with the answer under its own policy before it seals
anything, and follows the gateway when it names another replica. The client
remembers one replica for each model and value of the
`X-Tinfoil-Cache-Hints` header without its size member, or for the model
alone when a request has no such header, whatever the credential, and for at
most 1024 of them. A replica is named by a label, which
`ReplicaVerification.host` holds and which is not a host to connect to. The
client keeps at most 256 replicas, those that failed verification included,
and gives up the one that it used least recently, which a later request
verifies again. Every request to the gateway carries the SDK's name and
version in `Tinfoil-SDK` and `Tinfoil-SDK-Version`.

When the gateway refuses to select a replica for a request, for example with
`404` for a model that it does not serve, its answer is that request's
response, which an `OpenAIClient` reports as an API error, and not a
`TinfoilError`. `ensureVerified(model:)` and `reverify(model:)` report a
`404` as a `TinfoilError.configurationError` and any other error status as a
`TinfoilError.networkError`. A request that names no model, other than one
for the model list, fails with `TinfoilError.configurationError` before the
gateway is asked.

| 0.9.0 | now |
|---|---|
| `try await GatewayHTTPClient(options: o)` | `try GatewayHTTPClient(options: o)` |
| `gateway.models()` | gone. `GET v1/models` through `data(for:)`, or `OpenAIClient.models()`, is answered by the gateway itself: the request is not sealed and the list is not attested, and whether it lists a model changes nothing in how a request for the model is served |
| `GatewayOptions(catalog: nil)`, fetching the gateway's catalog and refreshing it | the gateway selects replicas. To select among a catalog's hosts as before, pass one: `GatewayOptions(catalog: { catalog })`, with a catalog from `GatewayHTTPClient.fetchCatalog(host:)` |

## Prompt cache

The SDK no longer reads `TINFOIL_USER_CACHE_SECRET` or
`~/.tinfoil/user_cache_secret`. Without a `userCacheSecret`, the router and
gateway clients, and `OpenAIClient(apiKey:)`, use a random secret generated once per process
and shared by its clients, so cache hits are no longer shared across processes
or with other Tinfoil SDKs on the machine. Pass `userCacheSecret` to keep a
stable secret, and set `user_cache_secret` in a request's `extraBody` to scope
the cache to each end user.

After 0.9.0, the secret itself is not sent. On the chat completions,
completions and Responses endpoints, the router and gateway clients set
`user_cache_secret` and `cache_salt` in a JSON request body to values derived
from the secret alone, in place of a caller's values, a non-empty string
`user_cache_secret` of the body being the secret that they are derived from.
No credential enters a derivation, so give one secret only to callers that
may share a cache. A gateway client sends `X-Tinfoil-Cache-Hints` in place of
`X-Tinfoil-Cache-Prefix`.

When the system random number generator fails, the initializer that needed
the secret throws `SecureRandomError`, which carries the `OSStatus` that
`SecRandomCopyBytes` returned, before any network I/O, instead of stopping the
process. The failure isn't kept, so the next client tries again. A non-empty
`userCacheSecret` needs no generation.

## New

- `GatewayHTTPClient` sends each request through Tinfoil's inference
  gateway, sealed to a verified replica of the model it names. It is
  experimental.
- `Trust.authorizedBy(_:)`, `ConfigAuthorizer` and `ConfigEndorsement` for
  configs that the caller authorizes.
