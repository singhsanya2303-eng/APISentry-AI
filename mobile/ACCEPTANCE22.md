# Android 2.0 beta 3 • device acceptance

Version code 3, minimum API 28 and target 35. A disposable signing key was used locally. This is a test build for a clean test profile. A different signer prevents an in-place update. Preserve reports and existing installations. Use only synthetic traffic and a private test workspace.

## Local versus device evidence

The signed APK page tests drive Chromium with mocked network and native prompts. They verify invalid login, analyst sign-out followed by viewer login, restricted controls, failed refresh, reconnect, landscape and portrait layout, alert deduplication, JSON export and the print handoff. Java tests cover the session clock, stale callbacks and allowed origins. None of these establish Android OS behavior.

## Device checklist

Record device, API, WebView version, APK digest, date and pass/fail per case. Use a clean emulator or dedicated test phone. Never share keys, production identifiers or report contents.

- API 28–29 or no secure lock. Background a hosted session. Return to the home screen and require a fresh sign-in.
- API 30+ with secure lock. Return within five minutes. Cancel unlock, verify the dashboard stays covered, retry and authenticate. After five minutes require fresh login.
- API 33+ and 35. Deny notification permission. Verify the in-app fallback. Re-enable permission and the incidents channel. With the hosted tab active, create one synthetic high incident. Confirm one generic notification without sensitive text. Refresh without duplication. Clear on sign-out. This is not background push.
- Switch analyst to another workspace's viewer. Check no old history or review data in the new export. Disconnect and reconnect. Verify stale status clears only after a successful refresh.
- Rotate both ways, cancel Back then confirm exit. Exercise Android print preview and the system document picker. Inspect a synthetic export for missing credentials. Test cancellation, lock on return and a fresh login after process death.

Keep acceptance open until native results exist. The emulator script refuses an existing installation and removes only the test package it installed.
