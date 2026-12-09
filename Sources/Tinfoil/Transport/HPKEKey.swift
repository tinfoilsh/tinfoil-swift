import Foundation
import EHBP

/// The HPKE key formats that an `hpke` or `hpke-pq` crypto material item
/// may carry. The
/// format names the KEM that EHBP seals request bodies to; each format has a
/// key size of its own, so a key's size also tells EHBP its KEM.
enum HPKEKeyFormat {
    /// The KEMs that the EHBP library seals to, by `kem_id`
    static let x25519KEM = HPKEConfig.kem
    static let mlkem768X25519KEM = HPKEConfig.kemMLKEM768X25519

    /// The size of a key in format, or nil for a format that isn't an HPKE
    /// key format
    static func keySize(of format: String) -> Int? {
        switch format {
        case VerifiedFacts.CryptoMaterial.x25519HPKEFormat:
            return EHBPConstants.requestEncLength
        case VerifiedFacts.CryptoMaterial.mlkem768X25519HPKEFormat:
            return EHBPConstants.publicKeyLengthMLKEM768X25519
        default:
            return nil
        }
    }

    /// The `kem_id` that EHBP seals a key of this size with: the KEM that
    /// the key's format names, since each format has its own size
    static func kem(ofKeySize size: Int) -> UInt16? {
        switch size {
        case EHBPConstants.requestEncLength:
            return x25519KEM
        case EHBPConstants.publicKeyLengthMLKEM768X25519:
            return mlkem768X25519KEM
        default:
            return nil
        }
    }

    /// Whether this OS implements MLKEM768-X25519, which CryptoKit provides
    /// from macOS and iOS 26
    static var platformSupportsMLKEM768X25519: Bool {
        if #available(macOS 26, iOS 26, tvOS 26, watchOS 26, visionOS 26, *) {
            return true
        }
        return false
    }

    /// The encapsulation key check of FIPS 203 Section 7.2 on the ML-KEM-768
    /// part of an MLKEM768-X25519 key, its first 1184 bytes: every 12-bit
    /// coefficient that the first 1152 bytes pack must be below q = 3329.
    /// CryptoKit accepts a key that fails it, and the EHBP library checks a
    /// key only where the OS can seal to it, so the SDK checks every hybrid
    /// key itself.
    static func passesMLKEMKeyCheck(_ key: Data) -> Bool {
        guard key.count == EHBPConstants.publicKeyLengthMLKEM768X25519 else {
            return false
        }
        let bytes = [UInt8](key)
        for i in stride(from: 0, to: 1152, by: 3) {
            let b0 = Int(bytes[i]), b1 = Int(bytes[i + 1]), b2 = Int(bytes[i + 2])
            if b0 | (b1 & 0x0f) << 8 >= 3329 || b1 >> 4 | b2 << 4 >= 3329 {
                return false
            }
        }
        return true
    }
}

extension VerifiedFacts {
    /// The id of the required HPKE key item, in either HPKE format
    static let hpkeItemID = "hpke"
    /// The id of the optional post-quantum HPKE key item, in the
    /// MLKEM768-X25519 format only
    static let hpkePQItemID = "hpke-pq"

    /// Rejects facts whose HPKE key items EHBP couldn't seal to on any
    /// platform: a second `hpke` item, an `hpke` item in a format that isn't
    /// an HPKE key format, an `hpke-pq` item in any format but
    /// MLKEM768-X25519, or an item whose data isn't hex of its format's
    /// size. This applies under either transport; facts without an `hpke`
    /// item pass, since the TLS transport doesn't need one. Items with other
    /// ids are ignored.
    func checkHPKEItems() throws {
        let items = cryptoMaterial.filter { $0.id == Self.hpkeItemID }
        if let item = items.first {
            guard items.count == 1 else {
                throw TinfoilError.attestation("the document endorses more than one HPKE key")
            }
            guard let size = HPKEKeyFormat.keySize(of: item.format) else {
                throw TinfoilError.attestation("the document's HPKE key is in an unknown format: \(item.format)")
            }
            guard let key = Data(hexString: item.data), key.count == size else {
                throw TinfoilError.attestation("invalid HPKE public key (expected \(size) bytes for \(item.format))")
            }
        }
        if let pq = cryptoMaterial.first(where: { $0.id == Self.hpkePQItemID }) {
            guard pq.format == CryptoMaterial.mlkem768X25519HPKEFormat else {
                throw TinfoilError.attestation("the document's hpke-pq key is not in the MLKEM768-X25519 format: \(pq.format)")
            }
            guard let key = Data(hexString: pq.data), key.count == EHBPConstants.publicKeyLengthMLKEM768X25519 else {
                throw TinfoilError.attestation("invalid hpke-pq public key (expected \(EHBPConstants.publicKeyLengthMLKEM768X25519) bytes)")
            }
        }
    }

    /// The HPKE key that EHBP seals request bodies to: the `hpke-pq` key
    /// when the facts endorse one and this platform can seal to
    /// MLKEM768-X25519, and otherwise the `hpke` key. Facts without an
    /// `hpke` item can't be used with EHBP, even with an `hpke-pq` item. A hybrid key that is
    /// chosen and fails the ML-KEM key check can't be used with EHBP, and
    /// the `hpke` key is never used in its place. A hybrid `hpke` key that
    /// this platform can't seal to is returned: such facts still verify,
    /// and only a request sealed to the key fails.
    func ehbpPublicKey(sealsMLKEM768X25519: Bool = HPKEKeyFormat.platformSupportsMLKEM768X25519) throws -> Data {
        try checkHPKEItems()
        guard !hpkePublicKey.isEmpty else {
            throw TinfoilError.attestation("Server does not support EHBP (no HPKE public key)")
        }
        let chosen = sealsMLKEM768X25519 && !hpkePQPublicKey.isEmpty
            ? (name: Self.hpkePQItemID, hex: hpkePQPublicKey, format: CryptoMaterial.mlkem768X25519HPKEFormat)
            : (name: Self.hpkeItemID, hex: hpkePublicKey, format: hpkePublicKeyFormat)
        guard let size = HPKEKeyFormat.keySize(of: chosen.format),
              let key = Data(hexString: chosen.hex), key.count == size else {
            throw TinfoilError.attestation("invalid \(chosen.name) public key")
        }
        if chosen.format == CryptoMaterial.mlkem768X25519HPKEFormat, !HPKEKeyFormat.passesMLKEMKeyCheck(key) {
            throw TinfoilError.attestation("invalid \(chosen.name) public key: its ML-KEM-768 part fails the FIPS 203 encapsulation key check")
        }
        return key
    }
}
