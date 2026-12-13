"""Only benchmarks the loopback server created by this script."""

import hashlib, secrets, socket, tempfile, time, threading, json, math
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from http.client import HTTPConnection
import uvicorn
import monitor
from hosted import build


def run():
    with tempfile.TemporaryDirectory() as folder:
        config = {}
        tokens = []
        for n in range(4):
            token = secrets.token_urlsafe(36)
            tokens.append(token)
            config[f"demo{n}"] = dict(
                simulation=True,
                keys={hashlib.sha256(token.encode()).hexdigest(): "viewer"},
            )
        app = build(config, Path(folder), False)
        elapsed = []
        for engine, mode in app.state.tenants.values():
            engine.source = lambda end: (monitor.demo(end) * 8)[:10000]
            begin = time.perf_counter()
            assert engine.scan()
            elapsed.append((time.perf_counter() - begin) * 1000)
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            server = uvicorn.Server(
                uvicorn.Config(app, access_log=False, log_level="error", loop="asyncio")
            )
            thread = threading.Thread(
                target=server.run, kwargs={"sockets": [sock]}, daemon=True
            )
            thread.start()
            for _ in range(200):
                if server.started:
                    break
                time.sleep(0.01)
            assert server.started

            def client(i):
                c = HTTPConnection(*sock.getsockname(), timeout=10)
                times = []
                try:
                    for _ in range(50):
                        start = time.perf_counter()
                        c.request(
                            "GET", "/snapshot", headers={"X-Studio-Key": tokens[i % 4]}
                        )
                        res = c.getresponse()
                        raw = res.read()
                        times.append((time.perf_counter() - start) * 1000)
                        answer = json.loads(raw)
                        assert (
                            res.status == 200
                            and answer["name"] == f"demo{i%4}"
                            and answer["current"]["count"] == 10000
                        )
                finally:
                    c.close()
                return times

            try:
                begin = time.perf_counter()
                with ThreadPoolExecutor(max_workers=20) as pool:
                    durations = sorted(
                        t for g in pool.map(client, range(20)) for t in g
                    )
                seconds = time.perf_counter() - begin
                print(
                    json.dumps(
                        {
                            "workspaces": 4,
                            "concurrent_clients": 20,
                            "events_per_scan": 10000,
                            "requests": len(durations),
                            "validated": len(durations),
                            "requests_per_second": round(len(durations) / seconds, 1),
                            "snapshot_p50_ms": round(durations[499], 1),
                            "snapshot_p95_ms": round(durations[949], 1),
                            "snapshot_p99_ms": round(durations[989], 1),
                            "mean_scan_ms": round(sum(elapsed) / 4, 1),
                        },
                        indent=2,
                    )
                )
            finally:
                server.should_exit = True
                thread.join(5)


if __name__ == "__main__":
    run()
