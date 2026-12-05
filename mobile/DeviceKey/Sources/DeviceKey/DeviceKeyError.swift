// SPDX-License-Identifier: Apache-2.0

import Foundation
import LocalAuthentication
import Security

/// A device key operation that failed.
public enum DeviceKeyError: Error, Sendable, Equatable, CustomStringConvertible {
    /// The person cancelled Face ID, Touch ID or the passcode prompt, or the system did.
    case cancelled
    /// Face ID or Touch ID isn't set up, or is locked out after too many failed tries.
    case biometryUnavailable
    /// This device has no Secure Enclave (the Simulator, or an old Mac).
    case secureEnclaveUnavailable
    /// No key exists with that tag.
    case notFound
    /// A public key or sealed message that isn't a valid P-256 key or ECIES message.
    case invalidInput(String)
    /// Any other failure, with the operation it happened in and the system's message.
    case failed(operation: String, message: String, code: Int)

    init(_ error: CFError?, operation: String) {
        guard let error else {
            self = .failed(operation: operation, message: "unknown error", code: 0)
            return
        }
        let nsError = error as Error as NSError
        if nsError.domain == LAError.errorDomain, let mapped = Self.mapLocalAuthentication(nsError.code) {
            self = mapped
            return
        }
        if nsError.domain == NSOSStatusErrorDomain {
            self = DeviceKeyError(status: OSStatus(nsError.code), operation: operation)
            return
        }
        self = .failed(operation: operation, message: nsError.localizedDescription, code: nsError.code)
    }

    init(status: OSStatus, operation: String) {
        switch status {
        case errSecUserCanceled: self = .cancelled
        case errSecItemNotFound: self = .notFound
        default:
            let message = SecCopyErrorMessageString(status, nil) as String? ?? "OSStatus \(status)"
            self = .failed(operation: operation, message: message, code: Int(status))
        }
    }

    private static func mapLocalAuthentication(_ code: Int) -> DeviceKeyError? {
        switch LAError.Code(rawValue: code) {
        case .userCancel, .systemCancel, .appCancel, .userFallback: .cancelled
        case .biometryNotAvailable, .biometryNotEnrolled, .biometryLockout, .passcodeNotSet: .biometryUnavailable
        default: nil
        }
    }

    public var description: String {
        switch self {
        case .cancelled: "Cancelled."
        case .biometryUnavailable: "Face ID or Touch ID isn't set up, or is locked."
        case .secureEnclaveUnavailable: "This device has no Secure Enclave."
        case .notFound: "No device key found."
        case let .invalidInput(detail): "Invalid input: \(detail)"
        case let .failed(operation, message, code): "Couldn't \(operation): \(message) (\(code))"
        }
    }
}
