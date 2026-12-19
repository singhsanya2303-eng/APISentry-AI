"""Read only the installed APISentry beta package via an authorized USB device."""
import argparse
import json
from pathlib import Path
import re
import subprocess
import tempfile
from verify_update import inspect, verify, PACKAGE


def read(*args):
    return subprocess.check_output(["adb", "-d", *args], timeout=30,
                                   stderr=subprocess.DEVNULL, text=True).strip()


def check(apk, pin):
    candidate = inspect(apk)
    verify(candidate, pin)
    api = int(read("shell", "getprop", "ro.build.version.sdk"))
    if api < 28 or read("shell", "getprop", "ro.kernel.qemu") == "1":
        raise ValueError("Use a compatible USB device")
    result = read("shell", "pm", "path", PACKAGE)
    match = re.fullmatch(r"package:(/data/app/[a-zA-Z0-9_=+./~-]+/base\.apk)", result)
    if not match or ".." in match[1]:
        raise ValueError("Expected exactly one installed standalone beta APK")
    with tempfile.TemporaryDirectory() as directory:
        installed = Path(directory) / "base.apk"
        read("pull", match[1], str(installed))
        if inspect(installed) != candidate:
            raise ValueError("Installed package differs from candidate")
    return dict(api=api, apk_sha256=candidate["sha256"], code=candidate["code"],
                installed_match=True, functional_acceptance=False)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("apk", type=Path)
    parser.add_argument("--pin", required=True)
    args = parser.parse_args()
    try:
        print(json.dumps(check(args.apk, args.pin), indent=2))
    except (ValueError, OSError, subprocess.SubprocessError):
        raise SystemExit("Unverified. Check Android tools, USB authorization, device, signer and installed build.")
