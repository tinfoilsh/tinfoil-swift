import Foundation

/// Called once for every attempt that a client makes to verify an enclave,
/// after the attempt's outcome is decided: the first verification, each
/// retry, each candidate router that discovery verifies, and every later
/// verification, whether because the attestation expired, the enclave
/// rejected its key, or the caller asked. It receives the host of the enclave that the attempt
/// verified and the outcome that `lastVerificationAttempt` returns for it,
/// failed attempts included. It only observes; reject an enclave with
/// `VerificationCheck`.
///
/// The client calls it outside its actors, so that the callback can call the
/// client, but requests that wait for the verification wait for it too, so
/// keep it fast. An attempt that the client's close ended is not reported.
public typealias VerificationCallback = @Sendable (_ host: String, _ result: Result<VerificationReport, TinfoilError>) -> Void

/// Called each time an enclave's evidence verifies, with the verified facts,
/// before the enclave is used. Throw to reject it: discovery excludes the
/// router and fetches another candidate; otherwise the attempt fails with
/// `TinfoilError.attestationError` and the enclave's key is never used. It
/// runs synchronously, so keep it fast: requests that wait on a refresh wait
/// on it too.
public typealias VerificationCheck = @Sendable (VerifiedFacts) throws -> Void

/// Identifies the software that performed verification
public struct SoftwareIdentity: Sendable, Equatable, Encodable {
    /// The SDK's name, such as "tinfoil-swift"
    public let name: String
    /// The SDK's version, such as "0.9.0"
    public let version: String
}

/// How a verification was performed. The verifier and the client fill it in
/// from their own state; none of it is attested by or checked against the
/// document.
public struct VerificationMetadata: Sendable, Equatable {
    /// The SDK that performed the verification
    public let verifier: SoftwareIdentity
    /// When the document was appraised. It is not a freshness guarantee.
    public let verifiedAt: Date
    /// The host, with an optional port, that the client contacted for the
    /// attestation document: for an `EnclaveHTTPClient`, its enclave, even
    /// when requests go through an EHBP proxy; for a `RouterHTTPClient`, the
    /// router that it chose, or, for each candidate that discovery tries,
    /// the host that the router attestation fetch named with its document;
    /// and for a `GatewayHTTPClient`, the replica. Every report that a client hands
    /// out has it, including the report that a rejection's
    /// `verificationError` carries; it is nil in a report that the verifier
    /// returned to a caller directly.
    ///
    /// It is what the client connected to, not an attested fact: the
    /// document doesn't name it, so it proves nothing about the enclave.
    /// Never authorize anything because of it.
    public let host: String?

    init(verifier: SoftwareIdentity, verifiedAt: Date, host: String? = nil) {
        self.verifier = verifier
        self.verifiedAt = verifiedAt
        self.host = host
    }
}

/// Why a verification accepted a component's reference values. More sources
/// may be added, so match the ones that you handle and tolerate any other.
public struct ReferenceSource: RawRepresentable, Hashable, Sendable, CustomStringConvertible {
    /// An endorsement in the document, verified against the trust policy
    public static let endorsement = ReferenceSource(rawValue: "endorsement")
    /// A value from the verifier's `EmbeddedReferences`
    public static let embedded = ReferenceSource(rawValue: "embedded")
    /// A config that the verifier's `ConfigAuthorizer` approved
    public static let policy = ReferenceSource(rawValue: "policy")

    public let rawValue: String

    public init(rawValue: String) {
        self.rawValue = rawValue
    }

    public var description: String { rawValue }
}

/// The config bound to the hardware. Only an endorsed config has a reference,
/// signing key hint, registry ID and times; the others are empty or nil.
public struct ConfigVerification: Sendable, Equatable {
    /// Why the config was accepted
    public let source: ReferenceSource
    /// The config's `/org/project/revision` identity, or empty
    public let name: String
    /// SHA-256 of the config, lowercase hex
    public let digest: String
    /// Identifies the endorsement: `sha256:` and the lowercase hex SHA-256 of
    /// its signed statement, as DSSE encodes it for signing
    public let reference: String
    /// Identifies the key that signed the approval: the standard base64
    /// SHA-256 of its DER `SubjectPublicKeyInfo`
    public let signingKeyHint: String
    /// When the config was approved, from the approval's authenticated
    /// RFC 3161 timestamp
    public let approvalTime: Date?
    /// The registry that approved the config, as its URI. For an approval
    /// signed with a certificate the certificate authenticates it;
    /// `Trust.publicRegistryID` marks Tinfoil's public registry.
    public let registryID: String
    /// When a certificate-signed approval was signed, from its authenticated
    /// timestamp; nil for an approval signed with a pinned key
    public let signatureTime: Date?
}

/// A code release, or a runtime or platform artifact that a config-based
/// verification accepted. An embedded artifact has no name, commit or
/// approval time, and an embedded platform has only a digest.
public struct ArtifactVerification: Sendable, Equatable {
    /// Why the artifact was accepted
    public let source: ReferenceSource
    /// The `owner/name` repository that the artifact was released from
    public let repo: String
    /// The release tag, such as "v0.15.0"
    public let tag: String
    /// SHA-256 of the artifact, lowercase hex
    public let digest: String
    /// The artifact's name in its endorsement
    public let name: String
    /// The source commit that the artifact was built from, lowercase hex
    public let commit: String
    /// When the artifact was approved, from its endorsement's authenticated
    /// timestamp
    public let approvalTime: Date?
}

/// What a successful verification proved about an enclave: the result that
/// a `VerificationReport` carries once every step passed. It holds no host:
/// the document verifies the same whichever host serves it, so the client
/// records where it was fetched. The verifier's metadata is on the report.
///
/// Verified facts are the only source of channel keys: a client binds TLS or
/// EHBP only to the keys here, never to anything in `PartialFacts`, and never
/// to a key that was read from the facts' JSON form. Only verification creates
/// them: they are `Encodable` but not `Decodable`.
public struct VerifiedFacts: Sendable, Equatable {
    /// A measurement: its predicate type and register values, in the
    /// platform's order, with an empty register for one that is
    /// unconstrained. The JSON form names the registers instead: SEV-SNP
    /// (`https://tinfoil.sh/predicate/sev-snp-guest/v2`) as
    /// `{"platform": "sev-snp", "launch"}`, and TDX
    /// (`https://tinfoil.sh/predicate/tdx-guest/v2`) as
    /// `{"platform": "tdx", "mrtd", "rtmr0", ..., "rtmr3"}`, without an
    /// empty register.
    public struct Measurement: Sendable, Equatable {
        public let type: String
        public let registers: [String]

        public init(type: String, registers: [String]) {
            self.type = type
            self.registers = registers
        }
    }

    /// A key that the enclave endorses, bound into its hardware evidence
    public struct CryptoMaterial: Sendable, Equatable, Encodable {
        /// The item's name in the document, such as "tls", "hpke" or "hpke-pq"
        public let id: String
        /// A URI naming what the item is and how `data` encodes it, such as
        /// `https://tinfoil.sh/key/spki-fp-sha256/v1` for a TLS key
        /// fingerprint, or `x25519HPKEFormat` or `mlkem768X25519HPKEFormat`
        /// for an HPKE key. The `data` of all three is lowercase hex.
        public let format: String
        /// The item, encoded as `format` says
        public let data: String

        /// The format of the TLS key's fingerprint, which the item with id
        /// "tls" has
        static let tlsFormat = "https://tinfoil.sh/key/spki-fp-sha256/v1"
        /// An HPKE format of the item with id "hpke": a 32-byte X25519 key,
        /// which EHBP seals to with DHKEM(X25519, HKDF-SHA256), `kem_id`
        /// 0x0020
        public static let x25519HPKEFormat = "https://tinfoil.sh/key/x25519-hpke/v1"
        /// An HPKE format of the item with id "hpke", and the only format of
        /// the item with id "hpke-pq": a 1216-byte
        /// MLKEM768-X25519 (X-Wing) key, the 1184-byte ML-KEM-768
        /// encapsulation key followed by the 32-byte X25519 key, which EHBP
        /// seals to with MLKEM768-X25519, `kem_id` 0x647a. Sealing to it
        /// needs macOS or iOS 26.
        public static let mlkem768X25519HPKEFormat = "https://tinfoil.sh/key/mlkem768-x25519-hpke/v1"
    }

    /// Repository that the code provenance was authenticated against, without
    /// a tag or digest
    public let configRepo: String
    /// SHA-256 of the verified code release or runtime artifact, lowercase hex
    public let codeDigest: String
    /// The release tag of the verified code or runtime, or empty
    public let codeTag: String
    /// The registers that the release fixes, in the enclave measurement's
    /// platform layout, with an empty register for one that the release
    /// leaves open
    public let codeMeasurement: Measurement?
    /// The hardware quote's authenticated registers
    public let enclaveMeasurement: Measurement?
    /// The config bound to the hardware. Nil for an enclave verified against
    /// a code release, which has no config.
    public let config: ConfigVerification?
    /// The runtime that a config-based verification accepted
    public let runtime: ArtifactVerification?
    /// The platform endorsements that a config-based verification accepted
    public let platform: ArtifactVerification?
    /// SHA-256 of the enclave TLS certificate's public key, lowercase hex:
    /// the `cryptoMaterial` item with id "tls" in the
    /// `https://tinfoil.sh/key/spki-fp-sha256/v1` format, or empty if the
    /// document endorses none. The JSON form has it only in `crypto_material`.
    public let tlsPublicKeyFingerprint: String
    /// HPKE key that EHBP seals request bodies to, lowercase hex: the data of
    /// the `cryptoMaterial` item with id "hpke", in the format that
    /// `hpkePublicKeyFormat` names, or empty when the document has no
    /// `hpke` item, as for an enclave that endorses only a TLS key, even if
    /// it has an `hpke-pq` item. EHBP can't reach such an enclave. On a
    /// platform that can seal to MLKEM768-X25519, EHBP prefers
    /// `hpkePQPublicKey` when there is one.
    /// The JSON form has it only in `crypto_material`.
    public let hpkePublicKey: String
    /// The format of `hpkePublicKey`, which names the KEM that EHBP seals
    /// to: `CryptoMaterial.x25519HPKEFormat` or
    /// `CryptoMaterial.mlkem768X25519HPKEFormat`, or empty when
    /// `hpkePublicKey` is
    public let hpkePublicKeyFormat: String
    /// Post-quantum HPKE key, lowercase hex: the data of the
    /// `cryptoMaterial` item with id "hpke-pq", which is always in the
    /// `CryptoMaterial.mlkem768X25519HPKEFormat` format. Empty for an
    /// enclave that endorses none. Where the platform can seal to
    /// MLKEM768-X25519, EHBP seals to this key in place of `hpkePublicKey`.
    /// The JSON form has it only in `crypto_material`.
    public let hpkePQPublicKey: String
    /// Every endorsed key, including the ones that are lifted out above, in
    /// the document's order
    public let cryptoMaterial: [CryptoMaterial]
    /// No new request may be authorized at or after this instant
    public let freshnessExpiresAt: Date
}
