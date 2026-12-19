# Batch 10 • Android Beta 02 test record

13 December 2026 • Local candidate • Package in.apisentry.studio.beta • Version 2.0-beta.2

## What changed

- A returning hosted workspace stays hidden until Android authenticates the user on supported Android 11+ devices. A five-minute timeout discards it. Unsupported or unsecured devices close hosted sessions on background. The app never receives biometric data.
- The notification bell controls native alerts for fresh live traffic while the hosted session is open. Repeated snapshots with identical incidents are deduplicated. The native notification contains no route, actor, key or workspace name. The application does not register for remote push.
- A separate beta application ID keeps Batch 9 installed independently. Owner-controlled builds accept a keystore outside the source tree. The supplied candidate uses a disposable signer. Two test builds used different version codes and matched the same temporary signer. No signing secret was bundled.
- The Android workflow builds, verifies and exercises a disposable emulator on dispatch or a qualifying pull request. This workflow has not been verified on GitHub.

## Local evidence

| Check | Result |
|---|---|
| Studio Python | 73 passed |
| Studio JavaScript | 37 passed |
| Origin validation | 16 JVM assertions passed |
| Session state | 10 JVM assertions passed, including expiry and stale callback refusal |
| Chromium against pages inside the APK | 320, 390 and 430 px passed. Offline flow, exports, mocked rejection and viewer login, alert opt-in, new incident, repeated snapshot, alert opt-out and sign-out |
| APK | Archive integrity, expected contents, demo and hosted isolation, three permissions, SHA-256, zip alignment and v3 signature passed |
| Signing continuity | Test builds with version codes 2 and 3 matched the same certificate. No in-place installation claim |

The packaged-page tests emulate native prompt handling and responses. The JVM tests check logic independently from the OS. Biometric prompts, physical notification delivery, export picker, printing, OEM behavior and real server connectivity require device testing. Use only disposable test accounts. No live deployment or GitHub merge occurred. The earlier interrupted pilot is still incomplete.

## Device acceptance checklist

1. Install and launch on a clean phone. Start the offline demo without connectivity, inspect a linked incident and export a report.
2. Connect to private staging over trusted HTTPS. Verify wrong-key rejection followed by successful temporary viewer login. Check that the workspace is covered on background.
3. Cancel authentication and ensure content remains hidden. Unlock with the system prompt, then repeat after five minutes and require a new workspace login.
4. Allow alerts, create one synthetic high priority incident in staging, confirm one generic notification and observe several unchanged polls. Repeat with permission denied.
5. Test an update signed by the same owner-controlled key on a disposable profile before selecting a distribution channel. Keep the prior approved build and test rollback in a separate profile.

## Android emulator result

The Android 11 software emulator booted twice. In the first run the package service failed during installation. In the second run the input service was missing before installation. Neither run verified app launch. The hosted workflow now waits for both services as well as boot completion. Hardware-accelerated and physical tests remain outstanding.
