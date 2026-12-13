"""Generate a standalone preview from synthetic events only."""

from pathlib import Path
import json, tempfile, time
from monitor import Monitor, demo


def synthetic(end):
    return demo(end) + [
        (end - 1, "GET", "/api/v1/orders/1001", "demo-83", 200, 85, "member-83", 0)
    ]


def main():
    root = Path(__file__).parent
    with tempfile.TemporaryDirectory() as folder:
        engine = Monitor(Path(folder) / "demo.sqlite3", synthetic)
        now = int(time.time())
        for i in reversed(range(8)):
            assert engine.scan(now - i * 60)
        fixture = dict(engine.snapshot(), name="Personal", mode="Simulation")
    page = (root / "index.html").read_text(encoding="utf-8")
    assert "/*FIXTURE*/" in page
    out = page.replace(
        "/*FIXTURE*/",
        "window.__PREVIEW__=" + json.dumps(fixture).replace("<", "\\u003c") + ";",
    ).replace(
        "<head>",
        """<head><meta http-equiv="Content-Security-Policy" content="default-src 'none';style-src 'unsafe-inline';script-src 'unsafe-inline';connect-src 'none'">""",
    )
    (root / "Preview.html").write_text(out, encoding="utf-8")


if __name__ == "__main__":
    main()
