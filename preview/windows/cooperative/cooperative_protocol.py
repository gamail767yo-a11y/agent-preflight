"""Offline, stdlib-only proof of an explicitly registered application response.

No I/O, process lookup, paths, environment reads or secret persistence.
Not an implementation of native Windows passive worktree ownership.
A trusted launch/integration must provision a fresh secret, distinct opaque
checkout and instance IDs, and transport the challenge to an explicit endpoint.
"""
from __future__ import annotations
import hashlib
import hmac
import json
import re
import secrets

_DOMAIN = b"agent-preflight/cooperative-response/v1\x00"
_FIELDS = frozenset(("schema_version", "address", "port", "checkout_id",
                     "instance_id", "challenge", "tag"))
_HEX32 = re.compile(r"[0-9a-f]{64}\Z")
_HEX16 = re.compile(r"[0-9a-f]{32}\Z")
MAX_RESPONSE = 2048

def _hex(value, pattern):
    return isinstance(value, str) and pattern.fullmatch(value) is not None

def _valid_endpoint(address, port):
    return address in ("127.0.0.1", "::1") and type(port) is int and 1 <= port <= 65535

def _valid_key(key):
    return isinstance(key, bytes) and len(key) == 32

def _valid_context(address, port, checkout_id, instance_id, challenge):
    return (_valid_endpoint(address, port)
            and _hex(checkout_id, _HEX16) and _hex(instance_id, _HEX16)
            and _hex(challenge, _HEX32))

def new_challenge():
    return secrets.token_hex(32)

def _canonical(payload):
    return _DOMAIN + json.dumps(payload, sort_keys=True, separators=(",", ":"),
                                ensure_ascii=True).encode("ascii")

def respond(key, address, port, checkout_id, instance_id, challenge):
    """Called only by an opted-in trusted integration; not a server by itself."""
    if not _valid_key(key) or not _valid_context(address, port, checkout_id, instance_id, challenge):
        raise ValueError("invalid cooperative configuration")
    payload = dict(schema_version=1, address=address, port=port,
                   checkout_id=checkout_id, instance_id=instance_id,
                   challenge=challenge)
    payload["tag"] = hmac.new(key, _canonical(payload), hashlib.sha256).hexdigest()
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("ascii")

def _unique_object(pairs):
    result={}
    for k,v in pairs:
        if k in result:
            raise ValueError("duplicate field")
        result[k]=v
    return result

def verify(raw, key, address, port, checkout_id, instance_id, challenge):
    """Return a typed narrow observation; legacy worktree_status is always unknown.
    Caller generates a fresh single-use challenge for every request.
    Cryptography authenticates possession of the registration key, not CWD or
    single TCP socket ownership. Do not infer a physical checkout identity.
    """
    result = {"diagnostic_schema_version": 1,
              "evidence_kind": "cooperative_application_response",
              "worktree_status": "unknown",
              "attestation_status": "unknown",
              "reason": "response_unverified"}
    if not _valid_key(key) or not _valid_context(address,port,checkout_id,instance_id,challenge):
        result["reason"]="invalid_expected_context"
        return result
    try:
        if not isinstance(raw,bytes) or len(raw)>MAX_RESPONSE:
            return result
        data=json.loads(raw.decode("ascii"), object_pairs_hook=_unique_object)
        if not isinstance(data,dict) or set(data)!=_FIELDS:
            return result
        if (type(data["schema_version"]) is not int or data["schema_version"]!=1
                or not _valid_context(data["address"],data["port"],data["checkout_id"],
                                      data["instance_id"],data["challenge"])
                or not _hex(data["tag"],_HEX32)):
            return result
        tag=data.pop("tag")
        expected=hmac.new(key,_canonical(data),hashlib.sha256).hexdigest()
        if not hmac.compare_digest(tag,expected):
            return result
        if (data["address"],data["port"],data["checkout_id"],data["instance_id"],data["challenge"]) != (
                address,port,checkout_id,instance_id,challenge):
            result["reason"]="response_context_mismatch"
            return result
    except (UnicodeError,ValueError,TypeError,OverflowError,RecursionError):
        return result
    result["attestation_status"]="registered_instance_response_authenticated"
    result["reason"]="valid_expected_challenge_response"
    return result
