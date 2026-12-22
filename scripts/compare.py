#!/usr/bin/env python3
"""Scoped OS/Git baseline for our own synthetic sockets; no port ranges/requests."""
import argparse
from contextlib import contextmanager
import json
import os
from pathlib import Path
import selectors
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
LISTENER = ("import socket,sys; s=socket.socket(socket.AF_INET,socket.SOCK_STREAM);"
            "s.bind(('127.0.0.1',0));"
            "s.listen(1) if sys.argv[1]=='listening' else None;"
            "print(s.getsockname()[1],flush=True); sys.stdin.buffer.read(1)")
LSOF = shutil.which("lsof")


def command(argv, cwd=None, expected=(0,), env=None):
    done = subprocess.run(argv, cwd=cwd, env=env, capture_output=True, timeout=12, text=True)
    if done.returncode not in expected:
        raise RuntimeError(f"{Path(argv[0]).name} exited {done.returncode}: {done.stderr.strip()}")
    return done


def git(cwd, *args, expected=(0,), ceiling=None):
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull, GIT_OPTIONAL_LOCKS="0", LC_ALL="C")
    if ceiling is not None:
        env["GIT_CEILING_DIRECTORIES"] = str(ceiling)
    return command(["git", "-C", str(cwd), *args], env=env, expected=expected).stdout.strip()


def checkout(path):
    return Path(git(path, "rev-parse", "--show-toplevel")).resolve()


@contextmanager
def child_socket(directory, listens=True):
    # Child owns a unique IPv4 loopback port assigned by the OS. Bound-only
    # control prevents an unrelated process from claiming the no-listener port.
    with subprocess.Popen([sys.executable, "-c", LISTENER,
                           "listening" if listens else "bound-only"],
                          cwd=directory, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, text=True) as child:
        try:
            with selectors.DefaultSelector() as monitor:
                monitor.register(child.stdout, selectors.EVENT_READ)
                assert monitor.select(8), "Fixture did not report its assigned port"
                line = child.stdout.readline()
            port = int(line)
            assert 1024 < port < 65536
            yield child, port
        finally:
            if child.stdin is not None:
                child.stdin.close()
            try:
                child.wait(2)
            except subprocess.TimeoutExpired:
                child.terminate()
                child.wait(3)


def scoped_lsof(child, port):
    # -a intersects PID and port criteria; -nP prevents network/service resolution.
    result = command([LSOF, "-nP", "-a", "-p", str(child.pid),
                      f"-iTCP@127.0.0.1:{port}", "-sTCP:LISTEN", "-Fp"],
                     expected=(0, 1))
    pids = {int(line[1:]) for line in result.stdout.splitlines() if line.startswith("p")}
    assert pids <= {child.pid}, "Baseline should only observe our child"
    if not pids and result.stderr.strip():
        raise RuntimeError("lsof did not provide a reliable selected-fixture observation")
    return bool(pids)


def evaluate(binary, project, port, expected, fixture):
    if binary is None:
        return None
    result = command([binary, "--project", str(project), "--port", str(port),
                      "--format", "json"], fixture, expected=(0, 1, 2))
    content = result.stdout
    report = json.loads(content)
    assert set(report) == {"schema_version", "status", "reason", "endpoint"}
    assert report["schema_version"] == 1
    assert report["endpoint"] == f"127.0.0.1:{port}"
    assert report["status"] == expected, report
    assert result.returncode == {"match": 0, "different": 1, "unknown": 2}[expected]
    assert str(fixture) not in content
    assert not ({"pid", "cwd", "branch", "argv", "environment"} & report.keys())
    return {"status": report["status"], "exit": result.returncode, "reason": report["reason"]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", nargs="?", type=Path, help="built Agent Preflight executable")
    args = parser.parse_args()
    binary = str(args.binary.resolve()) if args.binary else None
    if sys.platform != "linux" or LSOF is None:
        raise SystemExit("This independent baseline requires Linux, Git and lsof.")
    with tempfile.TemporaryDirectory(prefix="preflight-independent-") as scratch:
        fixture = Path(command(["sh", str(ROOT / "fixtures/create.sh"),
                                str(Path(scratch).resolve() / "topology")], ROOT).stdout.strip())
        main_tree = fixture / "project"
        linked = fixture / "project-linked"
        unrelated = fixture / "unrelated"
        nested = main_tree / "src/assets"
        sibling = main_tree / "expected-directory"
        sibling.mkdir()
        assert checkout(main_tree) != checkout(linked)
        assert git(main_tree, "rev-parse", "HEAD") == git(linked, "rev-parse", "HEAD")
        assert git(main_tree, "rev-parse", "--path-format=absolute", "--git-common-dir") == git(
            linked, "rev-parse", "--path-format=absolute", "--git-common-dir")
        rows = []
        with child_socket(nested) as (child, port):
            assert scoped_lsof(child, port), "lsof could not correlate the known fixture listener"
            child_cwd = Path(f"/proc/{child.pid}/cwd").resolve(strict=True)
            assert child_cwd == nested and checkout(child_cwd) == main_tree
            for name, expected_root, expected_status in (
                ("nested listener in expected checkout", main_tree, "match"),
                ("sibling input directory inside the same checkout", sibling, "match"),
                ("other linked checkout, same commit and common Git directory", linked, "different"),
                ("other independent repository", unrelated, "different"),
            ):
                manual = "match" if checkout(child_cwd) == checkout(expected_root) else "different"
                assert manual == expected_status
                rows.append({"case": name, "manual": manual,
                             "cli": evaluate(binary, expected_root, port, manual, fixture)})
            assert scoped_lsof(child, port) and Path(f"/proc/{child.pid}/cwd").resolve(strict=True) == nested
        outside = fixture / "no-repository"
        with child_socket(outside) as (child, port):
            assert scoped_lsof(child, port)
            child_cwd = Path(f"/proc/{child.pid}/cwd").resolve(strict=True)
            assert child_cwd == outside
            assert git(child_cwd, "rev-parse", "--show-toplevel",
                       expected=(128,), ceiling=fixture) == ""
            rows.append({"case": "listener process outside a supported Git checkout",
                         "manual": "unknown",
                         "cli": evaluate(binary, main_tree, port, "unknown", fixture)})
        with child_socket(nested, listens=False) as (child, port):
            assert not scoped_lsof(child, port)
            rows.append({"case": "port reserved by fixture, no TCP listener", "manual": "unknown",
                         "cli": evaluate(binary, main_tree, port, "unknown", fixture)})
        print(json.dumps({"baseline": "lsof on known fixture PID and port; Git checkout roots",
                          "git": command(["git", "--version"]).stdout.strip(),
                          "query_scope": "owned fixture only; no HTTP requests",
                          "cases": rows}, indent=2))


if __name__ == "__main__":
    main()
