# Rack Gateway phone apps

The phone apps approve and reject deploys with Face ID, using a key that never leaves the phone. They can't do
anything else: the gateway gives their sessions only the phone's routes. The docs explain the flow from the gateway's
side: `docs/src/content/docs/user-guide/mfa/phone-approvals.mdx`.

- `DeviceKey/`: a Swift package for P-256 keys in the Secure Enclave, behind Face ID or Touch ID: create, load and
  delete by tag, export the public key (DER SubjectPublicKeyInfo), sign (ECDSA over SHA-256, ASN.1 DER), ECDH and
  ECIES sealing. It has no Rack Gateway code, so other apps can use it.
- `ios/`: the iPhone app (SwiftUI, iOS 17+), generated with [XcodeGen](https://github.com/yonaskolb/XcodeGen).

## How the iPhone app works

1. **Sign in.** The person types the gateway's address and signs in with Google in the system browser sheet
   (`ASWebAuthenticationSession`). The app uses PKCE with the gateway's `/auth/mobile/start` and
   `/auth/mobile/complete`, and gets a mobile session token, kept in the keychain on this device only.
2. **Set up the phone.** The app creates a Secure Enclave key (Face ID, with the faces enrolled now), enrolls its
   public key and shows the gateway's confirmation code. The person types the code under Phones on the web UI's
   Account Security page, which needs their usual MFA. That confirms the key and verifies this sign-in.
3. **Later sign-ins** are verified by signing the gateway's statement of the new session with Face ID.
4. **Approve or reject.** The app asks the gateway for a statement of that one action on that one deploy, checks
   it names this gateway, action, deploy, person and key, shows its details, and signs those exact bytes with Face
   ID. The signature goes inline with the session token on the approve or reject request.

Each gateway the phone signs in to gets its own key.

## Building

```sh
brew install xcodegen
cd mobile/ios
xcodegen generate

# Tests in the Simulator (which has no Secure Enclave: Simulator builds use a software key)
xcodebuild -project RackGateway.xcodeproj -scheme RackGateway \
  -destination 'platform=iOS Simulator,name=iPhone 17' -derivedDataPath build test

# A device build, signed with your team
xcodebuild -project RackGateway.xcodeproj -scheme RackGateway -configuration Debug \
  -destination 'generic/platform=iOS' -derivedDataPath build -allowProvisioningUpdates \
  DEVELOPMENT_TEAM=<your team ID> build
xcrun devicectl device install app --device <device ID> build/Build/Products/Debug-iphoneos/RackGateway.app
```

The `DeviceKey` package's tests run on a Mac with `swift test` in `mobile/DeviceKey`.

The app's bundle ID and URL scheme are `com.docspring.rackgateway`. The gateway only redirects mobile sign-ins to
`com.docspring.rackgateway:/auth/callback`.
