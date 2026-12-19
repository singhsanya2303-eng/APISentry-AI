"""Exercise an in-place update only on a selected empty Android emulator."""
import argparse
import os
from pathlib import Path
import re
import subprocess
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from verify_update import inspect, verify, PACKAGE


def main():
    p = argparse.ArgumentParser()
    p.add_argument("previous", type=Path)
    p.add_argument("candidate", type=Path)
    p.add_argument("--pin", required=True)
    args = p.parse_args()
    serial = os.environ.get("ANDROID_SERIAL", "")
    if not re.fullmatch("emulator-[0-9]+", serial):
        raise SystemExit("Select an empty disposable emulator")
    old, new = inspect(args.previous), inspect(args.candidate)
    verify(new, args.pin, old)

    def adb(*parts):
        return subprocess.check_output(["adb","-s",serial,*parts], timeout=120, text=True)

    def state(code):
        info = adb("shell","dumpsys","package",PACKAGE)
        if not re.search(r"versionCode="+str(code)+r"\b", info):
            raise RuntimeError("Unexpected installed version")
        result = adb("shell","am","start","-W","-n",PACKAGE+"/dev.apisentry.Main")
        if "Status: ok" not in result:
            raise RuntimeError("Launch failed")

    if "package:"+PACKAGE in adb("shell","pm","list","packages","-u",PACKAGE).splitlines():
        raise SystemExit("Existing application or retained data. Use a clean emulator.")
    if "Success" not in adb("install","--no-incremental","--no-streaming",str(args.previous)):
        raise SystemExit("Initial installation failed")
    try:
        state(old["code"])
        sdk = int(adb("shell","getprop","ro.build.version.sdk"))
        if sdk >= 33:
            adb("shell","pm","grant",PACKAGE,"android.permission.POST_NOTIFICATIONS")
        def permission():
            info=adb("shell","dumpsys","package",PACKAGE)
            return bool(re.search(r"android.permission.POST_NOTIFICATIONS: granted=true",info))
        if sdk >= 33 and not permission():
            raise RuntimeError("Notification setting not established")
        if "Success" not in adb("install","-r","--no-incremental","--no-streaming",str(args.candidate)):
            raise RuntimeError("Update failed")
        state(new["code"])
        if sdk >= 33 and not permission():
            raise RuntimeError("Notification setting lost")
        print("Update and launch verified", old["code"], new["code"], "API",sdk,
              "notification grant retained" if sdk>=33 else "permission retention untested")
    finally:
        adb("uninstall", PACKAGE)


if __name__=="__main__":
    main()
