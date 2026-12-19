"""Validate the distribution APK without installing or executing it."""
from pathlib import Path
from zipfile import ZipFile
import os, subprocess, hashlib
base=Path(__file__).resolve().parents[1]/"out"
apk=base/"APISentry-Beta.apk"
tools=Path(os.environ.get("BUILD_TOOLS",os.environ.get("ANDROID_HOME","")+"/build-tools/35.0.0"))
def run(name,*args):
    return subprocess.check_output([str(tools/name),*args,str(apk)], text=True)
def require(test):
    if not test:raise RuntimeError("APK validation failed")
require(hashlib.sha256(apk.read_bytes()).hexdigest()==(base/"SHA256SUMS").read_text().split()[0])
run("zipalign","-c","4")
signature=run("apksigner","verify","--verbose","--print-certs")
require("Number of signers: 1" in signature)
manifest=run("aapt","dump","badging")
for label in ("name='in.apisentry.studio.beta'","sdkVersion:'28'","targetSdkVersion:'35'","launchable-activity: name='dev.apisentry.Main'"):
    require(label in manifest)
permissions={line.split("'")[1] for line in manifest.splitlines() if line.startswith('uses-permission:')}
require(permissions=={"android.permission."+p for p in ("INTERNET","POST_NOTIFICATIONS","USE_BIOMETRIC")})
with ZipFile(apk) as contents:
    require(contents.testzip() is None)
    require(len(contents.namelist())==len(set(contents.namelist())))
    for f in contents.namelist():
        require(f in {"AndroidManifest.xml","classes.dex","resources.arsc","assets/demo.html","assets/home.html","assets/hosted.html"} or f.startswith(("res/","META-INF/")))
    require(b"window.__PREVIEW__=" not in contents.read("assets/hosted.html"))
    require(b"window.__PREVIEW__=" in contents.read("assets/demo.html"))
    require(b"connect-src 'none'" in contents.read("assets/demo.html"))
    require(b"connect-src 'self'" in contents.read("assets/hosted.html"))
print("APK digest, signature, alignment, component, permissions, files and page isolation passed.")
