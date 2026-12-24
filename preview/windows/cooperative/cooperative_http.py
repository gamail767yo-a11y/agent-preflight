"""Explicit opt-in app-identity evidence over exact loopback HTTP, stdlib only.

This is NOT the passive OS ownership/worktree check. No legacy success.
"""
from __future__ import annotations
from dataclasses import dataclass
import http.server
import json
import socket
import time
import re
from cooperative_protocol import (
    _valid_context, _valid_key, _unique_object, new_challenge, respond, verify,
    MAX_RESPONSE,
)

PATH = "/.well-known/agent-preflight/v1/"
MAX_HEADER = 4096
TIMEOUT = 2.0
AUTHENTICATED_EXIT = 3
UNKNOWN_EXIT = 2
CHALLENGE = re.compile(r"[0-9a-f]{64}\Z")

@dataclass(frozen=True, repr=False)
class Registration:
    """Trusted launch: caller defines opaque checkout ID and per-instance key/ID."""
    key: bytes
    address: str
    port: int
    checkout_id: str
    instance_id: str

    def __post_init__(self):
        if not _valid_key(self.key) or not _valid_context(
            self.address,self.port,self.checkout_id,self.instance_id,"0"*64
        ):
            raise ValueError("invalid registration")

    def proof(self, challenge):
        return respond(self.key,self.address,self.port,self.checkout_id,self.instance_id,challenge)

    def check(self, raw, challenge):
        return verify(raw,self.key,self.address,self.port,self.checkout_id,self.instance_id,challenge)

    @property
    def host(self):
        return f"[::1]:{self.port}" if self.address == "::1" else f"127.0.0.1:{self.port}"

def unknown(reason):
    return dict(diagnostic_schema_version=1, evidence_kind="cooperative_application_response",
                worktree_status="unknown",attestation_status="unknown",reason=reason)

def protocol_exit(result):
    return AUTHENTICATED_EXIT if result.get("attestation_status") == "registered_instance_response_authenticated" else UNKNOWN_EXIT

def parse_response(data):
    """Only accept strict single bounded 200 response; no redirects, chunking, compression."""
    header, sep, body = data.partition(b"\r\n\r\n")
    if not sep or len(header) > MAX_HEADER or len(body) > MAX_RESPONSE:
        raise ValueError("response bounds")
    lines = header.split(b"\r\n")
    if lines[0] not in (b"HTTP/1.0 200 OK",b"HTTP/1.1 200 OK"):
        raise ValueError("status")
    fields={}
    for line in lines[1:]:
        key,sep,value=line.partition(b":")
        if not sep or not re.fullmatch(rb"[!#$%&'*+.^_`|~0-9A-Za-z-]+",key):
            raise ValueError("header")
        key=key.lower()
        if key in fields or any(b<32 or b>126 for b in value):
            raise ValueError("header")
        fields[key]=value.strip()
    if b"transfer-encoding" in fields or b"content-encoding" in fields:
        raise ValueError("unsupported encoding")
    length=fields.get(b"content-length",b"")
    if not re.fullmatch(rb"[0-9]{1,4}",length) or int(length)!=len(body):
        raise ValueError("length")
    if fields.get(b"content-type") != b"application/json":
        raise ValueError("type")
    return body

def fetch(reg, challenge, timeout=TIMEOUT):
    """Direct numeric loopback socket only, no DNS/proxies; total deadline bounds every recv."""
    if not isinstance(reg,Registration) or not isinstance(challenge,str) or not CHALLENGE.fullmatch(challenge):
        raise ValueError("invalid challenge or registration")
    if not 0 < timeout <= TIMEOUT:
        raise ValueError("timeout")
    family=socket.AF_INET6 if reg.address=="::1" else socket.AF_INET
    deadline=time.monotonic()+timeout
    def remaining():
        value=deadline-time.monotonic()
        if value<=0:
            raise TimeoutError
        return value

    addr=(reg.address,reg.port,0,0) if family==socket.AF_INET6 else (reg.address,reg.port)
    with socket.socket(family,socket.SOCK_STREAM) as conn:
        conn.settimeout(remaining())
        conn.connect(addr)
        conn.settimeout(remaining())
        request=(f"GET {PATH}{challenge} HTTP/1.1\r\nHost: {reg.host}\r\n"
                  "Accept: application/json\r\nConnection: close\r\n\r\n").encode("ascii")
        conn.sendall(request)
        buf=bytearray()
        limit=MAX_HEADER+4+MAX_RESPONSE
        while True:
            conn.settimeout(remaining())
            chunk=conn.recv(min(4096,limit+1-len(buf)))
            if not chunk:
                break
            buf.extend(chunk)
            if len(buf)>limit or (b"\r\n\r\n" not in buf and len(buf)>MAX_HEADER):
                raise ValueError("response bounds")
        return parse_response(bytes(buf))

def check(reg, timeout=TIMEOUT):
    fresh=new_challenge()
    try:
        return reg.check(fetch(reg,fresh,timeout),fresh)
    except (OSError, ValueError, OverflowError):
        return unknown("transport_or_response_invalid")

def make_handler(reg):
    """Adapter for test-owned app only. Attach inside the app, not as sidecar."""
    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version="HTTP/1.0"
        def log_message(self,*args):
            pass # no challenge/registration leakage to default request logs
        def setup(self):
            super().setup()
            self.connection.settimeout(TIMEOUT)
        def _reply(self, status, body, content_type):
            self.send_response(status)
            self.send_header("Content-Type",content_type)
            self.send_header("Content-Length",str(len(body)))
            self.send_header("Cache-Control","no-store")
            self.send_header("Connection","close")
            self.end_headers()
            self.wfile.write(body)
            self.close_connection=True
        def do_GET(self):
            if self.path=="/":
                self._reply(200,b"test-owned application","text/plain")
                return
            challenge=self.path.removeprefix(PATH)
            here=self.server.server_address
            # The adapter must serve on the exact attested endpoint, not a wildcard.
            if (not self.path.startswith(PATH) or not CHALLENGE.fullmatch(challenge)
                or here[:2]!=(reg.address,reg.port)
                or self.headers.get_all("Host")!=[reg.host]
                or self.headers.get_all("Transfer-Encoding") is not None
                or self.headers.get_all("Content-Length") not in (None,["0"])):
                self._reply(400,b"invalid challenge request","text/plain")
                return
            self._reply(200,reg.proof(challenge),"application/json")
    return Handler

def registration_from_stream(stream):
    """Read config+secret from private stdin; never argv/env, no secret file created."""
    raw=stream.read(2049)
    if len(raw)>2048:
        raise ValueError("config bounds")
    data=json.loads(raw.decode("ascii"),object_pairs_hook=_unique_object)
    if not isinstance(data,dict) or set(data)!={"key","address","port","checkout_id","instance_id"}:
        raise ValueError("invalid config")
    key=data.pop("key")
    if not isinstance(key,str) or not re.fullmatch(r"[0-9a-f]{64}",key):
        raise ValueError("invalid key")
    return Registration(key=bytes.fromhex(key),**data)
