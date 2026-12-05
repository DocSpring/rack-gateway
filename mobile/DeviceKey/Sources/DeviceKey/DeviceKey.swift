// SPDX-License-Identifier: Apache-2.0

import CryptoKit
import Foundation
import Security

/// A P-256 key whose private half never leaves this device: in the Secure Enclave on a real device, or a software
/// key for tests and the Simulator (`DeviceKeyStore.Backing.softwareForTesting`).
///
/// Every use of a Secure Enclave key's private half (``sign(_:)``, ``sharedSecret(with:)``, ``unseal(_:)``) asks for
/// the key's ``DeviceKeyAccess`` (Face ID, for example) and blocks until the person answers, so call them off the main
/// thread. The async variants do that for you.
public struct DeviceKey: @unchecked Sendable {
    /// The tag the key is stored under.
    public let tag: String
    let privateKey: SecKey

    init(tag: String, privateKey: SecKey) {
        self.tag = tag
        self.privateKey = privateKey
    }

    /// A software key that is never stored, for tests. It isn't hardware-backed: never use it to protect anything.
    public static func ephemeralForTesting() throws -> DeviceKey {
        let attributes: [CFString: Any] = [
            kSecAttrKeyType: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits: 256,
        ]
        var error: Unmanaged<CFError>?
        guard let key = SecKeyCreateRandomKey(attributes as CFDictionary, &error) else {
            throw DeviceKeyError(error?.takeRetainedValue(), operation: "create a test key")
        }
        return DeviceKey(tag: "ephemeral", privateKey: key)
    }

    // MARK: Public key

    /// The public key as DER SubjectPublicKeyInfo (91 bytes): what servers store and verify signatures with.
    public func publicKeyDER() throws -> Data {
        try P256.Signing.PublicKey(x963Representation: publicKeyX963()).derRepresentation
    }

    /// The public key as an uncompressed X9.63 point (65 bytes: 0x04, x, y).
    public func publicKeyX963() throws -> Data {
        guard let publicKey = SecKeyCopyPublicKey(privateKey) else {
            throw DeviceKeyError.failed(operation: "read the public key", message: "no public key", code: 0)
        }
        var error: Unmanaged<CFError>?
        guard let data = SecKeyCopyExternalRepresentation(publicKey, &error) as Data? else {
            throw DeviceKeyError(error?.takeRetainedValue(), operation: "export the public key")
        }
        return data
    }

    // MARK: Signing

    /// Signs message: ECDSA P-256 over SHA-256 of message, ASN.1 DER encoded. That's what Go's
    /// `ecdsa.VerifyASN1(pub, sha256(message), sig)`, CryptoKit's `P256.Signing.PublicKey.isValidSignature` and Java's
    /// `SHA256withECDSA` verify.
    public func sign(_ message: Data) throws -> Data {
        var error: Unmanaged<CFError>?
        guard let signature = SecKeyCreateSignature(
            privateKey, .ecdsaSignatureMessageX962SHA256, message as CFData, &error
        ) as Data? else {
            throw DeviceKeyError(error?.takeRetainedValue(), operation: "sign")
        }
        return signature
    }

    /// ``sign(_:)`` off the calling thread, so a Face ID prompt doesn't block it.
    public func sign(_ message: Data) async throws -> Data {
        try await offMainThread { try sign(message) }
    }

    // MARK: Key agreement

    /// The raw ECDH shared secret (the x coordinate, 32 bytes) with a peer's P-256 public key, given as DER
    /// SubjectPublicKeyInfo or an uncompressed X9.63 point. Derive keys from it with a KDF (HKDF), never use it as one.
    public func sharedSecret(with peerPublicKey: Data) throws -> Data {
        let peer = try Self.publicSecKey(from: peerPublicKey)
        var error: Unmanaged<CFError>?
        guard let secret = SecKeyCopyKeyExchangeResult(
            privateKey, .ecdhKeyExchangeStandard, peer, [:] as CFDictionary, &error
        ) as Data? else {
            throw DeviceKeyError(error?.takeRetainedValue(), operation: "agree on a shared secret")
        }
        return secret
    }

    /// ``sharedSecret(with:)`` off the calling thread, so a Face ID prompt doesn't block it.
    public func sharedSecret(with peerPublicKey: Data) async throws -> Data {
        try await offMainThread { try sharedSecret(with: peerPublicKey) }
    }

    // MARK: Sealing

    /// Opens a message sealed to this key with ``DeviceKeySealing/seal(_:to:)``.
    public func unseal(_ sealed: Data) throws -> Data {
        var error: Unmanaged<CFError>?
        guard let plaintext = SecKeyCreateDecryptedData(
            privateKey, DeviceKeySealing.algorithm, sealed as CFData, &error
        ) as Data? else {
            throw DeviceKeyError(error?.takeRetainedValue(), operation: "unseal")
        }
        return plaintext
    }

    /// ``unseal(_:)`` off the calling thread, so a Face ID prompt doesn't block it.
    public func unseal(_ sealed: Data) async throws -> Data {
        try await offMainThread { try unseal(sealed) }
    }

    // MARK: Helpers

    static func publicSecKey(from encoded: Data) throws -> SecKey {
        let x963: Data
        if let der = try? P256.KeyAgreement.PublicKey(derRepresentation: encoded) {
            x963 = der.x963Representation
        } else if let point = try? P256.KeyAgreement.PublicKey(x963Representation: encoded) {
            x963 = point.x963Representation
        } else {
            throw DeviceKeyError.invalidInput("not a P-256 public key (DER SubjectPublicKeyInfo or X9.63)")
        }
        let attributes: [CFString: Any] = [
            kSecAttrKeyType: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeyClass: kSecAttrKeyClassPublic,
            kSecAttrKeySizeInBits: 256,
        ]
        var error: Unmanaged<CFError>?
        guard let key = SecKeyCreateWithData(x963 as CFData, attributes as CFDictionary, &error) else {
            throw DeviceKeyError(error?.takeRetainedValue(), operation: "read a public key")
        }
        return key
    }
}

/// Runs work on a background thread, so a blocking Secure Enclave call (waiting on Face ID) never holds the caller's.
func offMainThread<T: Sendable>(_ work: @escaping @Sendable () throws -> T) async throws -> T {
    try await withCheckedThrowingContinuation { continuation in
        DispatchQueue.global(qos: .userInitiated).async {
            continuation.resume(with: Result { try work() })
        }
    }
}
