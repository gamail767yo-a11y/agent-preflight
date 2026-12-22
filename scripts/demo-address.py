#!/usr/bin/env python3
"""Observe our synthetic v4 and v6 listeners on the same port; no connection."""
from contextlib import contextmanager
from pathlib import Path
import json
import selectors
import subprocess
import sys
import tempfile

from compare import ROOT, command

CODE = """
import socket, sys
family = socket.AF_INET6 if sys.argv[1] == "::1" else socket.AF_INET
with socket.socket(family, socket.SOCK_STREAM) as s:
    if family == socket.AF_INET6:
        s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
    s.bind((sys.argv[1], int(sys.argv[2])))
    s.listen(1)
    print(s.getsockname()[1], flush=True)
    sys.stdin.buffer.read(1)
"""


@contextmanager
def listener(cwd, address, port=0):
    with subprocess.Popen(
        [sys.executable, "-c", CODE, address, str(port)],
        cwd=cwd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
    ) as child:
        try:
            with selectors.DefaultSelector() as monitor:
                monitor.register(child.stdout, selectors.EVENT_READ)
                if not monitor.select(5):
                    raise RuntimeError("Fixture listener did not report its port")
                yield int(child.stdout.readline())
        finally:
            child.stdin.close()
            try:
                child.wait(3)
            except subprocess.TimeoutExpired:
                child.terminate()
                child.wait(3)


def inspect(binary, project, port, address):
    flags = ["--address", address] if address else []
    response = command([binary, "--project", str(project), "--port", str(port),
                        "--format", "json", *flags], expected=(0, 1, 2))
    result = json.loads(response.stdout) if response.stdout else None
    return {"address": address or "default IPv4", "exit": response.returncode, "report": result}


def main():
    if not 2 <= len(sys.argv) <= 3:
        raise SystemExit("Usage: python3 scripts/demo-address.py ./agent-preflight [./older-binary]")
    new = str(Path(sys.argv[1]).resolve(strict=True))
    old = str(Path(sys.argv[2]).resolve(strict=True)) if len(sys.argv) == 3 else None
    with tempfile.TemporaryDirectory(prefix="preflight-address-proof-") as folder:
        tree = Path(command(["sh", str(ROOT / "fixtures/create.sh"), str(Path(folder) / "fixture")]).stdout.strip())
        a, b = tree / "project", tree / "project-linked"
        with listener(a, "127.0.0.1") as port:
            with listener(b, "::1", port) as port6:
                assert port == port6
                cases = [
                    {"checkout": "A", **inspect(new, a, port, "127.0.0.1")},
                    {"checkout": "A", **inspect(new, a, port, "::1")},
                    {"checkout": "B", **inspect(new, b, port, "127.0.0.1")},
                    {"checkout": "B", **inspect(new, b, port, "::1")},
                ]
                assert [x["exit"] for x in cases] == [0, 1, 1, 0]
                proved = {"same_numeric_port": True, "new": cases}
                if old:
                    original = [inspect(old, a, port, ""), inspect(old, a, port, "::1")]
                    assert [x["exit"] for x in original] == [0, 2]
                    assert original[1]["report"] is None
                    proved["old"] = original
                print(json.dumps(proved, indent=2))


if __name__ == "__main__":
    main()
