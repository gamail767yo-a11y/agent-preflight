"""Launch disposable test-owned app and verify it in a separate local process."""
import argparse
import json
from pathlib import Path
import secrets
import socket
import subprocess
import sys
import threading
from http.server import HTTPServer
from cooperative_http import Registration, make_handler

def run(address):
    class Server(HTTPServer):
        address_family=socket.AF_INET6 if address=="::1" else socket.AF_INET
    with Server((address,0),None) as server:
        # This mock launch assigns trusted opaque checkout label and fresh instance ID.
        # It does not attest a physical Git worktree.
        reg=Registration(secrets.token_bytes(32),address,server.server_port,
                         secrets.token_hex(16),secrets.token_hex(16))
        server.RequestHandlerClass=make_handler(reg)
        worker=threading.Thread(target=server.serve_forever,kwargs={"poll_interval":.01},daemon=True)
        worker.start()
        try:
            config=json.dumps(dict(key=reg.key.hex(),address=reg.address,port=reg.port,
                                   checkout_id=reg.checkout_id,instance_id=reg.instance_id)).encode()
            proc=subprocess.run(
                [sys.executable,"-B",str(Path(__file__).with_name("check_registered.py"))],
                input=config,capture_output=True,timeout=5)
            # Print only verifier's redacted fixed-schema result, not registration.
            sys.stdout.buffer.write(proc.stdout)
            return proc.returncode
        finally:
            server.shutdown()
            worker.join(2)

if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ipv6",action="store_true")
    args=parser.parse_args()
    raise SystemExit(run("::1" if args.ipv6 else "127.0.0.1"))
