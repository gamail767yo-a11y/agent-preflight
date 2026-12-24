import contextlib
import io
import json
import os
import secrets
import socket
import socketserver
import subprocess
import sys
import threading
import time
import unittest
from pathlib import Path
from http.server import HTTPServer
from cooperative_http import (
    Registration, check, fetch, make_handler, parse_response, registration_from_stream,
    protocol_exit, AUTHENTICATED_EXIT, UNKNOWN_EXIT,
)

@contextlib.contextmanager
def app(address="127.0.0.1"):
    class Server(HTTPServer):
        address_family=socket.AF_INET6 if address=="::1" else socket.AF_INET
    server=Server((address,0),None,bind_and_activate=True)
    try:
        reg=Registration(secrets.token_bytes(32),address,server.server_port,
                         secrets.token_hex(16),secrets.token_hex(16))
        server.RequestHandlerClass=make_handler(reg)
        t=threading.Thread(target=server.serve_forever,kwargs={"poll_interval":.01},daemon=True)
        t.start()
        try: yield reg
        finally:
            server.shutdown()
            t.join(2)
    finally: server.server_close()

@contextlib.contextmanager
def raw_app(responder):
    class Handler(socketserver.BaseRequestHandler):
        def handle(self):
            self.request.settimeout(1)
            read=bytearray()
            try:
                while b"\r\n\r\n" not in read and len(read)<4096:
                    data=self.request.recv(4096-len(read))
                    if not data: return
                    read.extend(data)
                responder(self.request,bytes(read))
            except OSError: pass
    with socketserver.TCPServer(("127.0.0.1",0),Handler) as server:
        thread=threading.Thread(target=server.serve_forever,kwargs={"poll_interval":.01},daemon=True)
        thread.start()
        reg=Registration(secrets.token_bytes(32),"127.0.0.1",server.server_address[1],
                         secrets.token_hex(16),secrets.token_hex(16))
        try: yield reg
        finally:
            server.shutdown()
            thread.join(2)

def config(reg):
    return json.dumps(dict(key=reg.key.hex(),address=reg.address,port=reg.port,
                           checkout_id=reg.checkout_id,instance_id=reg.instance_id)).encode()

class TestTransport(unittest.TestCase):
    def assert_status(self,result,auth):
        self.assertEqual(result["worktree_status"],"unknown")
        self.assertEqual(protocol_exit(result),AUTHENTICATED_EXIT if auth else UNKNOWN_EXIT)
        self.assertEqual(set(result),{"diagnostic_schema_version","evidence_kind","worktree_status",
                                      "attestation_status","reason"})
    def test_ipv4_real(self):
        with app() as reg:
            self.assert_status(check(reg),True)
            self.assert_status(check(reg),True)
            with socket.create_connection((reg.address,reg.port)) as conn:
                conn.sendall(b"GET / HTTP/1.0\r\n\r\n")
                data=b""
                while (chunk:=conn.recv(4096)): data+=chunk
            self.assertIn(b"test-owned application",data)
    def test_ipv6_real(self):
        with app("::1") as reg:
            self.assert_status(check(reg),True)
    def test_wrong_instance_or_key(self):
        with app() as reg:
            for bad in (Registration(reg.key,reg.address,reg.port,reg.checkout_id,secrets.token_hex(16)),
                        Registration(secrets.token_bytes(32),reg.address,reg.port,reg.checkout_id,reg.instance_id),
                        Registration(reg.key,reg.address,reg.port,secrets.token_hex(16),reg.instance_id)):
                self.assert_status(check(bad),False)
    def test_no_server(self):
        with socket.socket() as guard:
            guard.bind(("127.0.0.1",0))
            reg=Registration(secrets.token_bytes(32),"127.0.0.1",guard.getsockname()[1],
                             secrets.token_hex(16),secrets.token_hex(16))
            self.assert_status(check(reg),False)
    def test_replay_from_old_challenge(self):
        reg_ref={}
        def send(conn,_):
            reg=reg_ref["reg"]
            body=reg.proof("0"*64)
            conn.sendall(b"HTTP/1.0 200 OK\r\nContent-Type: application/json\r\n"
                         +f"Content-Length: {len(body)}\r\n\r\n".encode()+body)
        with raw_app(send) as reg:
            reg_ref["reg"]=reg
            self.assert_status(check(reg),False)
    def test_redirect_and_chunked_rejected(self):
        for raw in (b"HTTP/1.0 302 Found\r\nLocation: http://example.invalid/\r\n\r\n",
                    b"HTTP/1.0 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
                    b"HTTP/1.0 200 OK\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\n{}",
                    b"HTTP/1.0 200 OK\r\nContent-Length: 2\r\nContent-Type: application/json\r\n\r\n{}extra",
                    b"x"*8192):
            with self.subTest(raw=raw[:20]),raw_app(lambda conn,_:conn.sendall(raw)) as reg:
                self.assert_status(check(reg),False)
    def test_slowloris_total_deadline(self):
        def send(conn,_):
            for _ in range(12):
                conn.sendall(b"x")
                time.sleep(.05)
        with raw_app(send) as reg:
            start=time.monotonic()
            self.assert_status(check(reg,.2),False)
            self.assertLess(time.monotonic()-start,.8)
    def test_proxy_env_ignored_and_cli_status(self):
        with app() as reg:
            env=dict(os.environ,HTTP_PROXY="http://127.0.0.1:1",ALL_PROXY="http://127.0.0.1:1",
                     NO_PROXY="",PYTHONDONTWRITEBYTECODE="1")
            proc=subprocess.run([sys.executable,str(Path(__file__).with_name("check_registered.py"))],
                                input=config(reg),capture_output=True,timeout=5,env=env)
            self.assertEqual(proc.returncode,3,proc.stderr)
            self.assert_status(json.loads(proc.stdout),True)
            self.assertNotIn(reg.key.hex().encode(),proc.stdout+proc.stderr)
            proc=subprocess.run([sys.executable,str(Path(__file__).with_name("check_registered.py"))],
                                input=b"{}",capture_output=True,timeout=5,env=env)
            self.assertEqual(proc.returncode,2,proc.stderr)
            self.assert_status(json.loads(proc.stdout),False)
    def test_bad_registration(self):
        with app() as reg:
            loaded=registration_from_stream(io.BytesIO(config(reg)))
            self.assertEqual(loaded,reg)
            for invalid in (b"{}",b"x"*2049,b'{"key":"a","key":"b"}',config(reg).replace(b"127.0.0.1",b"localhost")):
                with self.subTest(invalid=invalid[:20]):
                    with self.assertRaises(ValueError):
                        registration_from_stream(io.BytesIO(invalid))
    def test_reject_request_injection_and_duplicate_length(self):
        with app() as reg:
            with self.assertRaises(ValueError):
                fetch(reg,"x\r\nHost: invalid")
            with socket.create_connection((reg.address,reg.port),timeout=1) as conn:
                request=(f"GET /.well-known/agent-preflight/v1/{'0'*64} HTTP/1.1\r\nHost: {reg.host}\r\n"
                         "Content-Length: 0\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                conn.sendall(request.encode("ascii"))
                data=b""
                while (chunk:=conn.recv(4096)): data+=chunk
            self.assertTrue(data.startswith(b"HTTP/1.0 400 "))
    def test_strict_parser(self):
        good=b"HTTP/1.0 200 OK\r\nContent-Length: 2\r\nContent-Type: application/json\r\n\r\n{}"
        self.assertEqual(parse_response(good),b"{}")
        for bad in (good.replace(b"2",b"02",1),): # alter status, malformed status
            with self.assertRaises(ValueError): parse_response(bad)

if __name__=="__main__":
    unittest.main()
