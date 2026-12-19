"""Install the beta only on an explicitly selected Android emulator."""
import os, subprocess, time, xml.etree.ElementTree as ET, re
from pathlib import Path
serial=os.environ["ANDROID_SERIAL"]
if not re.fullmatch(r"emulator-[0-9]+",serial):
    raise SystemExit("Use a disposable emulator")
def adb(*args, timeout=90):
    return subprocess.check_output(["adb","-s",serial,*args],timeout=timeout,text=True)
package="in.apisentry.studio.beta"
def wait_for_foreground():
    deadline=time.monotonic()+30
    last_focus=""
    while time.monotonic()<deadline:
        windows=adb("shell","dumpsys","window")
        focus_lines=[line.strip() for line in windows.splitlines()
                     if "mCurrentFocus" in line or "mFocusedApp" in line]
        if any(package in line for line in focus_lines):
            return
        last_focus="; ".join(focus_lines)
        time.sleep(1)
    raise AssertionError(f"APISentry Activity did not become focused; current focus: {last_focus}")
def locate(text):
    deadline=time.monotonic()+90
    last_visible=[]
    scrolls=0
    while time.monotonic()<deadline:
        try:
            adb("shell","rm","-f","/sdcard/beta-screen.xml")
            adb("shell","uiautomator","dump","/sdcard/beta-screen.xml",timeout=15)
            tree=ET.fromstring(adb("exec-out","cat","/sdcard/beta-screen.xml",timeout=15))
        except (ET.ParseError,subprocess.CalledProcessError,subprocess.TimeoutExpired):
            time.sleep(1)
            continue
        labels=[
            (node.get("text","")+" "+node.get("content-desc","")).strip()[:80]
            for node in tree.iter("node")
            if node.get("text") or node.get("content-desc")
        ]
        last_visible=labels[:8]
        for node in tree.iter("node"):
            if (text == "Leave" and node.get("text","").lower()=="leave") or (
                text != "Leave" and text.lower() in (node.get("text","")+" "+node.get("content-desc","")).lower()
            ):
                bounds=re.findall(r"\d+",node.get("bounds",""))
                if len(bounds)!=4:
                    continue
                a,b,c,d=map(int,bounds)
                return str((a+c)//2),str((b+d)//2)
        home_page=text=="Explore offline demo" and (
            any("Connect your workspace" in label for label in labels)
            or any("APISentry" in label for label in labels)
        )
        demo_page=text=="Security overview" and any(
            "APISentry" in label and "Overview" in label for label in labels
        )
        if scrolls<3 and (home_page or demo_page):
            size=re.search(r"(\d+)x(\d+)",adb("shell","wm","size"))
            if not size:
                raise AssertionError("Could not determine emulator display size")
            width,height=map(int,size.groups())
            x=width//2 if demo_page else width-32
            adb("shell","input","swipe",str(x),str(height*7//8),str(x),str(height//4),"400")
            scrolls+=1
            continue
        time.sleep(1)
    errors=[
        line for line in adb("logcat","-d","-t","500",timeout=15).splitlines()
        if "chromium" in line.lower()
        and any(marker in line.lower() for marker in ("error","exception","uncaught"))
    ]
    raise AssertionError(
        f"{text}; visible nodes: {last_visible}; scrolls: {scrolls}; WebView errors: {errors[-12:]}"
    )
if "package:"+package in adb("shell","pm","list","packages",package).splitlines():
    raise SystemExit("Use a clean emulator. Existing installation left untouched.")
if "Success" not in adb("install","--no-incremental","--no-streaming",str(Path(__file__).resolve().parents[1]/"out/APISentry-Beta.apk")):
    raise SystemExit("Installation failed")
try:
    adb("shell","am","start","-W","-n",package+"/dev.apisentry.Main")
    wait_for_foreground()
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
