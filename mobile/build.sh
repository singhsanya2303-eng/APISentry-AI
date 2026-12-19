#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
B=${BUILD_TOOLS:-${ANDROID_HOME:-}/build-tools/35.0.0}
J=${ANDROID_JAR:-${ANDROID_HOME:-}/platforms/android-35/android.jar}
if [[ -n "${STUDIO_KEYSTORE:-}" ]]; then
  : "${STUDIO_CERT_SHA256:?Pin the owner certificate SHA-256 before signing}"
  python3 - <<'CHECK'
from pathlib import Path
import os
key=Path(os.environ["STUDIO_KEYSTORE"])
if not key.is_absolute() or not key.is_file() or key.resolve().is_relative_to(Path.cwd().parent):
    raise SystemExit("Use an absolute keystore path outside the repository")
CHECK
fi
if [[ -n "${STUDIO_PREVIOUS_APK:-}" ]]; then
  : "${STUDIO_KEYSTORE:?Updates require a signing identity}"
  python3 - <<'CHECK'
from pathlib import Path
import os
prior=Path(os.environ["STUDIO_PREVIOUS_APK"])
if not prior.is_absolute() or not prior.is_file() or prior.resolve().is_relative_to(Path("out").resolve()):
    raise SystemExit("Preserve the prior APK outside out/ and use its absolute path")
CHECK
fi
mkdir -p out
rm -f out/APISentry-Beta.apk out/APISentry-Beta.apk.idsig out/update.json out/SHA256SUMS
rm -rf out/classes out/assets out/dex
mkdir -p out/classes out/dex
(cd ../studio/ui && npm run lint && npm run build)
python3 assemble.py
"$B/aapt2" compile --dir res -o out/res.zip
"$B/aapt2" link -I "$J" -o out/app.apk --manifest AndroidManifest.xml -A out/assets out/res.zip
if [ -n "${ECJ:-}" ]; then
  java -jar "$ECJ" -1.8 -proc:none -bootclasspath "$J:$B/core-lambda-stubs.jar" -d out/classes src/*.java
else
  javac -source 8 -target 8 -bootclasspath "$J:$B/core-lambda-stubs.jar" -d out/classes src/*.java
fi
"$B/d8" --min-api 28 --lib "$J" --output out/dex out/classes/dev/apisentry/*.class
(cd out/dex && zip -q -0 ../app.apk classes.dex)
"$B/zipalign" -f 4 out/app.apk out/aligned.apk
temp=$(mktemp -d)
trap 'rm -rf "$temp"' EXIT
if [[ -n "${STUDIO_KEYSTORE:-}" ]]; then
  : "${STUDIO_STORE_PASS:?Set store password}" "${STUDIO_KEY_ALIAS:?Set alias}"
  export STUDIO_KEY_PASS="${STUDIO_KEY_PASS:-$STUDIO_STORE_PASS}"
  signing=(--ks "$STUDIO_KEYSTORE" --ks-key-alias "$STUDIO_KEY_ALIAS" --ks-pass env:STUDIO_STORE_PASS --key-pass env:STUDIO_KEY_PASS)
else
  export PREVIEW_PASS=$(openssl rand -hex 20)
  keytool -genkeypair -keystore "$temp/preview.p12" -storepass:env PREVIEW_PASS -keyalg RSA -keysize 3072 -validity 365 -dname 'CN=APISentry disposable beta' -alias preview >/dev/null
  signing=(--ks "$temp/preview.p12" --ks-pass env:PREVIEW_PASS)
fi
apk="$temp/candidate.apk"
"$B/apksigner" sign "${signing[@]}" --out "$apk" out/aligned.apk
"$B/apksigner" verify --verbose --print-certs "$apk"
"$B/zipalign" -c 4 "$apk"
"$B/aapt" dump badging "$apk" >out/manifest.txt
grep -q "launchable-activity: name='dev.apisentry.Main'" out/manifest.txt
if [[ -n "${STUDIO_KEYSTORE:-}" ]]; then
  args=(--pin "$STUDIO_CERT_SHA256")
  if [[ -n "${STUDIO_PREVIOUS_APK:-}" ]]; then args+=(--previous "$STUDIO_PREVIOUS_APK"); fi
  python3 verify_update.py "$apk" "${args[@]}" >"$temp/update.json"
  mv "$temp/update.json" out/update.json
fi
mv "$apk" out/APISentry-Beta.apk
(cd out && sha256sum APISentry-Beta.apk >SHA256SUMS)
