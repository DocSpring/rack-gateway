// SPDX-License-Identifier: Apache-2.0

import CryptoKit
import Foundation
import Testing

@testable import DeviceKey

// These use software keys: `swift test` has no keychain entitlement and no Secure Enclave access. The Secure Enclave
// calls are the same SecKey operations on a key with a token ID.

@Test func publicKeyIsP256SubjectPublicKeyInfo() throws {
    let key = try DeviceKey.ephemeralForTesting()
    let der = try key.publicKeyDER()
    #expect(der.count == 91)
    let parsed = try P256.Signing.PublicKey(derRepresentation: der)
    #expect(parsed.x963Representation == (try key.publicKeyX963()))
}

@Test func signatureVerifiesAsECDSAOverSHA256() throws {
    let key = try DeviceKey.ephemeralForTesting()
    let message = Data(#"{"v":1,"action":"deploy_approval_request.approve"}"#.utf8)
    let signature = try key.sign(message)

    let publicKey = try P256.Signing.PublicKey(derRepresentation: key.publicKeyDER())
    let parsed = try P256.Signing.ECDSASignature(derRepresentation: signature)
    #expect(publicKey.isValidSignature(parsed, for: message))
    #expect(!publicKey.isValidSignature(parsed, for: message + Data("x".utf8)))
}

@Test func asyncSignMatchesTheKey() async throws {
    let key = try DeviceKey.ephemeralForTesting()
    let message = Data("hello".utf8)
    let signature = try await key.sign(message)
    let publicKey = try P256.Signing.PublicKey(derRepresentation: key.publicKeyDER())
    #expect(publicKey.isValidSignature(try P256.Signing.ECDSASignature(derRepresentation: signature), for: message))
}

@Test func sharedSecretMatchesCryptoKit() throws {
    let key = try DeviceKey.ephemeralForTesting()
    let peer = P256.KeyAgreement.PrivateKey()

    let ours = try key.sharedSecret(with: peer.publicKey.derRepresentation)
    let oursFromX963 = try key.sharedSecret(with: peer.publicKey.x963Representation)
    let theirs = try peer.sharedSecretFromKeyAgreement(
        with: P256.KeyAgreement.PublicKey(x963Representation: key.publicKeyX963())
    )
    #expect(ours == theirs.withUnsafeBytes { Data($0) })
    #expect(ours == oursFromX963)
    #expect(ours.count == 32)
}

@Test func sealedDataOpensOnlyWithItsKey() throws {
    let key = try DeviceKey.ephemeralForTesting()
    let other = try DeviceKey.ephemeralForTesting()
    let secret = Data("tailnet auth key".utf8)

    let sealed = try DeviceKeySealing.seal(secret, to: key.publicKeyDER())
    #expect(try key.unseal(sealed) == secret)
    #expect(throws: DeviceKeyError.self) { try other.unseal(sealed) }

    var tampered = sealed
    tampered[tampered.count - 1] ^= 0x01
    #expect(throws: DeviceKeyError.self) { try key.unseal(tampered) }
}

/// Opens a sealed message with CryptoKit alone, following the format DeviceKeySealing documents, so a server on
/// another platform knows exactly what to build.
@Test func sealingFormatIsTheDocumentedECIES() throws {
    let recipient = P256.KeyAgreement.PrivateKey()
    let secret = Data("sealed to the phone".utf8)
    let sealed = try DeviceKeySealing.seal(secret, to: recipient.publicKey.derRepresentation)

    let ephemeralX963 = sealed.prefix(65)
    let body = sealed.dropFirst(65)
    let ciphertext = body.dropLast(16)
    let tag = body.suffix(16)

    let shared = try recipient.sharedSecretFromKeyAgreement(
        with: P256.KeyAgreement.PublicKey(x963Representation: ephemeralX963)
    )
    let derived = shared.x963DerivedSymmetricKey(
        using: SHA256.self, sharedInfo: ephemeralX963, outputByteCount: 32
    ).withUnsafeBytes { Data($0) }
    let box = try AES.GCM.SealedBox(
        nonce: AES.GCM.Nonce(data: derived.suffix(16)), ciphertext: ciphertext, tag: tag
    )
    let opened = try AES.GCM.open(box, using: SymmetricKey(data: derived.prefix(16)))
    #expect(opened == secret)
}

@Test func rejectsAPublicKeyThatIsntP256() throws {
    let key = try DeviceKey.ephemeralForTesting()
    #expect(throws: DeviceKeyError.self) { try key.sharedSecret(with: Data(repeating: 4, count: 65)) }
    #expect(throws: DeviceKeyError.self) { try DeviceKeySealing.seal(Data(), to: Data("nope".utf8)) }
}
