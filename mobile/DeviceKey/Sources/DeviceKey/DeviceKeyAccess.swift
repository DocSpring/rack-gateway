// SPDX-License-Identifier: Apache-2.0

import Security

/// Who may use a device key's private key: the check the Secure Enclave makes before each signature or key agreement.
public enum DeviceKeyAccess: Sendable, Equatable {
    /// Face ID or Touch ID, with the faces and fingers enrolled when the key was created. Enrolling another face or
    /// finger makes the key unusable, so someone who learns the passcode can't add their own face and use it.
    case biometryCurrentSet
    /// Face ID or Touch ID, with any face or finger enrolled now.
    case biometryAny
    /// Face ID or Touch ID, or the device passcode.
    case userPresence

    var flags: SecAccessControlCreateFlags {
        switch self {
        case .biometryCurrentSet: [.privateKeyUsage, .biometryCurrentSet]
        case .biometryAny: [.privateKeyUsage, .biometryAny]
        case .userPresence: [.privateKeyUsage, .userPresence]
        }
    }

    /// The key's access control. A key lives only on this device, and only while it has a passcode: removing the
    /// passcode destroys it.
    func accessControl() throws -> SecAccessControl {
        var error: Unmanaged<CFError>?
        guard let access = SecAccessControlCreateWithFlags(
            kCFAllocatorDefault, kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly, flags, &error
        ) else {
            throw DeviceKeyError(error?.takeRetainedValue(), operation: "create the key's access control")
        }
        return access
    }
}
