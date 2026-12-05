// SPDX-License-Identifier: Apache-2.0

import Foundation
import Security

/// Seals data to a device key's public key, so only that device (after its ``DeviceKeyAccess`` check) can open it.
///
/// The format is Apple's ECIES, `SecKeyAlgorithm.eciesEncryptionCofactorVariableIVX963SHA256AESGCM`: an ephemeral
/// P-256 public key (65 bytes, X9.63), then the AES-GCM ciphertext and its 16-byte tag. The AES key and IV come from
/// the ECDH shared secret through the ANSI X9.63 KDF with SHA-256, with the ephemeral public key as shared info. A
/// server that isn't on an Apple platform has to implement the same construction to seal for the phone.
public enum DeviceKeySealing {
    static let algorithm: SecKeyAlgorithm = .eciesEncryptionCofactorVariableIVX963SHA256AESGCM

    /// Seals plaintext to a P-256 public key, given as DER SubjectPublicKeyInfo or an uncompressed X9.63 point.
    public static func seal(_ plaintext: Data, to publicKey: Data) throws -> Data {
        let key = try DeviceKey.publicSecKey(from: publicKey)
        var error: Unmanaged<CFError>?
        guard let sealed = SecKeyCreateEncryptedData(key, algorithm, plaintext as CFData, &error) as Data? else {
            throw DeviceKeyError(error?.takeRetainedValue(), operation: "seal")
        }
        return sealed
    }
}
