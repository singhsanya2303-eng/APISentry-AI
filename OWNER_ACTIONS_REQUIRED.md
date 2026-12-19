# Owner Actions Required

Updated 2026-12-19 after verification of candidate `a2a40bd`: all nine PR checks passed, as did the push-triggered Android, Studio and source workflows. The existing 24-hour pilot remains active and incomplete; the actions below still require owner-controlled artifacts, approvals, or external evidence.

1. **OWNER REQUIRED:** Provide the missing original `APISentry-B34-Source.zip` if its separate archive verification is still required; no checksum was inferred or fabricated.
2. **OWNER REQUIRED:** Review owner-controlled signing identity, key recovery and update/rollback acceptance before any release signing or distribution.
3. **OWNER REQUIRED:** Approve privacy notice, retention/deletion, support contact, store declarations and staged rollout evidence.
4. **OWNER REQUIRED:** Complete independent security/privacy/label review and collect authorized tester feedback.
5. **OWNER REQUIRED (if the research suite is a release gate):** Provide the absent private model-bundle artifacts; two research cases could not run without them.
6. **OWNER REQUIRED:** Perform physical-device acceptance and any real-provider notification delivery checks; no device/provider evidence is available locally.
7. **OWNER REQUIRED:** Confirm the external Cloudflare Pages PR check is preview-only and does not publish to production, or disable publishing if previews are also disallowed. Its scope is not visible in this repository.
