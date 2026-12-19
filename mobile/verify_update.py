"""Offline APK certificate continuity and version check. No keys are read."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess

TOOLS = Path(os.getenv("BUILD_TOOLS") or Path(os.environ.get("ANDROID_HOME",""))/"build-tools/35.0.0")
PACKAGE = "in.apisentry.studio.beta"


def inspect(apk):
    result = subprocess.check_output([str(TOOLS/"apksigner"),"verify","--verbose","--print-certs",str(apk)],text=True)
    certs = re.findall(r"^Signer #\d+ certificate SHA-256 digest: ([0-9a-fA-F]{64})$",result,re.M)
    if len(certs)!=1:
        raise ValueError("Expected one signer")
    badging = subprocess.check_output([str(TOOLS/"aapt"),"dump","badging",str(apk)],text=True)
    package = re.search(r"^package: name='([^']+)' versionCode='([0-9]+)' versionName='([^']+)'",badging,re.M)
    if not package or package[1]!=PACKAGE:
        raise ValueError("Unexpected application ID")
    return dict(package=package[1],code=int(package[2]),version=package[3],
                certificate=certs[0].lower(),sha256=hashlib.sha256(apk.read_bytes()).hexdigest())


def verify(candidate, pin, previous=None):
    pin=pin.lower().replace(":","")
    if not re.fullmatch("[0-9a-f]{64}",pin) or candidate["certificate"]!=pin:
        raise ValueError("Certificate does not match independently recorded fingerprint")
    if previous and (previous["certificate"]!=pin or previous["package"]!=candidate["package"]
                     or candidate["code"]<=previous["code"]):
        raise ValueError("Update requires the same signer and package with a higher version code")
    return {"previous":previous,"candidate":candidate,"device_update_verified":False}


if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument("apk",type=Path)
    p.add_argument("--previous",type=Path)
    p.add_argument("--pin",required=True)
    args=p.parse_args()
    print(json.dumps(verify(inspect(args.apk),args.pin,inspect(args.previous) if args.previous else None),indent=2))
