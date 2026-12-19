"""Install the beta only on an explicitly selected Android emulator."""
import os, subprocess, time, xml.etree.ElementTree as ET, re
from pathlib import Path
serial=os.environ["ANDROID_SERIAL"]
if not re.fullmatch(r"emulator-[0-9]+",serial):
    raise SystemExit("Use a disposable emulator")
def adb(*args):
    return subprocess.check_output(["adb","-s",serial,*args],timeout=90,text=True)
package="in.apisentry.studio.beta"
def locate(text):
    for _ in range(20):
        time.sleep(2)
        adb("shell","uiautomator","dump","/sdcard/beta-screen.xml")
        try:
            tree=ET.fromstring(adb("exec-out","cat","/sdcard/beta-screen.xml"))
        except (ET.ParseError,subprocess.CalledProcessError):
            continue
        for node in tree.iter("node"):
            if (text == "Leave" and node.get("text","").lower()=="leave") or (
                text != "Leave" and text.lower() in (node.get("text","")+" "+node.get("content-desc","")).lower()
            ):
                a,b,c,d=map(int,re.findall(r"\d+",node.get("bounds")))
                return str((a+c)//2),str((b+d)//2)
    raise AssertionError(text)
if "package:"+package in adb("shell","pm","list","packages",package).splitlines():
    raise SystemExit("Use a clean emulator. Existing installation left untouched.")
if "Success" not in adb("install","--no-incremental","--no-streaming",str(Path(__file__).resolve().parents[1]/"out/APISentry-Beta.apk")):
    raise SystemExit("Installation failed")
try:
    adb("shell","am","start","-W","-n",package+"/dev.apisentry.Main")
    adb("shell","input","tap",*locate("Explore offline demo"))
    locate("Security overview")
    adb("shell","input","keyevent","4")
    locate("Leave this workspace?")
    adb("shell","input","tap",*locate("Cancel"))
    locate("Security overview")
    adb("shell","input","keyevent","4")
    adb("shell","input","tap",*locate("Leave"))
    locate("Explore offline demo")
    print("Install, launch, demo, cancel and exit passed")
finally:
    adb("shell","rm","-f","/sdcard/beta-screen.xml")
    adb("uninstall",package)
