# APISentry Beta 5 • Internal device checks

See [candidate acceptance](../docs/ACCEPTANCE34.md) for USB verification, CSV export and signing limits.

Android 9+ with a current Android System WebView. This private test package uses a different app ID from Batch 9, so the earlier preview can remain installed. There is no migration of session data. Use synthetic data and a disposable test viewer. Never use production credentials in this beta.

## First run

1. Verify the APK against SHA256SUMS from the test kit. Use a test phone where local installation is permitted. Respect Android and organization installation warnings.
2. Open APISentry Beta and choose Explore offline demo. Run all checks, inspect a linked incident and export a sample report. The simulation never connects to a workspace.
3. For connected testing, enter only the HTTPS root of a Studio instance you control. Verify the host before continuing. Sign in with a temporary viewer key. The phone needs network access to Studio and must trust its certificate. No backend or workspace credentials are bundled.
4. Tap the bell to opt into foreground alerts. Allow notification permission when prompted. The first snapshot is a baseline. A newly open high priority incident in a fresh live scan triggers a generic Android notification. Repeated snapshots do not trigger another alert for the same unchanged incident. A resolved and reopened item may notify again. Simulation, stale and failed scans do not send system alerts. No background push service is included.
5. On Android 11+ with secure device lock, background the hosted workspace and return. Use Unlock workspace and authenticate through Android with a strong biometric or device credential. Cancelling leaves the dashboard covered. After five minutes away, sign in again. Earlier versions or unsecured devices close the session on background. A process restart always requires a new sign-in. The document picker may trigger the same lock.
6. Exit closes the workspace. Reports saved outside the app survive closing it. Remove any test reports you do not need.

## Build

Use Linux, Node 24, Python 3.12, JDK 21, OpenSSL, zip, Android Platform 35 and Build Tools 35.0.0. Set ANDROID_HOME or set BUILD_TOOLS and ANDROID_JAR individually. If javac is unavailable, set ECJ to the Eclipse compiler JAR (tested with 3.38.0). Run from repository root.

```sh
npm --prefix studio/ui ci
bash mobile/build.sh
python -m pip install playwright
python -m playwright install chromium
python mobile/tests/smoke.py
javac -d mobile/out/tests mobile/src/{Session,Origin}.java mobile/tests/*.java
java -cp mobile/out/tests dev.apisentry.OriginTest
java -cp mobile/out/tests dev.apisentry.SessionTest
```

The default build generates a disposable APK signer and removes the private key. For an ongoing private beta, use a dedicated owner-managed keystore outside this repository. Supply STUDIO_KEYSTORE, STUDIO_KEY_ALIAS and STUDIO_STORE_PASS via a private build environment. Set STUDIO_KEY_PASS separately if needed. Never send credentials through chat or add them to a commit. Back up the keystore and protect access. Increment versionCode before each update and verify the certificate fingerprint against the previous build. A differently signed APK cannot update the current disposable beta in place. Use a clean test profile or uninstall that beta after preserving needed test reports.

## Verification

The Android workflow builds a disposable APK and runs UI and emulator checks. It does not upload, publish or sign with owner secrets. To repeat the native smoke check, boot a clean disposable emulator with no beta already installed, set ANDROID_SERIAL to its emulator serial and run python mobile/tests/device.py. This test removes its own installation on completion.

See docs/BATCH10.md for measured test results. A verified APK signature shows package integrity. It does not prove application correctness or production readiness.

## Owner-controlled updates

The owner build now also requires STUDIO_CERT_SHA256 from an independently recorded public signing certificate. Use a dedicated key outside the repository and a separately secured encrypted backup. Recover it in an offline test location and verify its public fingerprint before signing. Keep the keystore, passwords and recovery codes out of the project and chat. For updates set STUDIO_PREVIOUS_APK to a preserved previous signed APK outside the build output. The build checks the certificate, package and increasing version code before publishing the candidate to mobile/out. It emits update.json. A certificate match alone does not establish on-device update success.

For a disposable empty emulator set ANDROID_SERIAL and BUILD_TOOLS and run python mobile/tests/update_device.py PREVIOUS.apk NEXT.apk --pin PUBLIC_CERT_SHA256. It checks installation, launch, upgrade and the Android 13+ notification grant. It removes the test installation. Separately check app settings, fresh authentication, notification delivery and recovery with a human tester. Never attempt to install a release with a different signer over an existing installation.
