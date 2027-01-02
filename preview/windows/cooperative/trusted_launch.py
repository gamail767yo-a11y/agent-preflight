"""Explicit trusted Windows app-child physical checkout-context check."""
from __future__ import annotations
import hashlib,hmac,json,ntpath,os,re,secrets,socket,subprocess,sys,threading,queue
from pathlib import Path
from http.server import HTTPServer
from windows_directory import LocalDirectory,Unknown,components
from cooperative_http import Registration,make_handler,check

AUTH="trusted_child_checkout_context_authenticated"
UNKNOWN="unknown"

def result(status=UNKNOWN,reason="context_unverified"):
    return dict(diagnostic_schema_version=1,evidence_kind="trusted_cooperative_child_context",
                worktree_status="unknown",attestation_status=status,reason=reason)

def label(key,identity):
    if type(key) is not bytes or len(key)!=32 or type(identity) is not bytes or len(identity)!=24:
        raise Unknown("invalid_registration")
    return hmac.new(key,b"agent-preflight/trusted-local-ntfs-checkout/v1\x00"+identity,hashlib.sha256).hexdigest()[:32]

def registration_payload(key,root_id,instance,address):
    return json.dumps(dict(key=key.hex(),root_id=root_id.hex(),instance=instance,address=address),separators=(",",":")).encode()

def parse_payload(raw):
    def pairs(items):
        d={}
        for k,v in items:
            if k in d: raise Unknown("invalid_registration")
            d[k]=v
        return d
    if len(raw)>2048: raise Unknown("invalid_registration")
    obj=json.loads(raw.decode("ascii"),object_pairs_hook=pairs)
    if not isinstance(obj,dict) or set(obj)!={"key","root_id","instance","address"}: raise Unknown("invalid_registration")
    for field,length in (("key",64),("root_id",48),("instance",32)):
        if not isinstance(obj[field],str) or not re.fullmatch(f"[0-9a-f]{{{length}}}",obj[field]): raise Unknown("invalid_registration")
    if obj["address"] not in ("127.0.0.1","::1"): raise Unknown("invalid_registration")
    return bytes.fromhex(obj["key"]),bytes.fromhex(obj["root_id"]),obj["instance"],obj["address"]

class GuardedRegistration:
    def __init__(self,reg,guard): self.reg=reg;self.guard=guard
    def __getattr__(self,name): return getattr(self.reg,name)
    def proof(self,challenge):
        self.guard();out=self.reg.proof(challenge);self.guard();return out

def exclusive_server_class(address):
    if address not in ("127.0.0.1","::1"):
        raise Unknown("invalid_listener_address")
    class Server(HTTPServer):
        address_family=socket.AF_INET6 if address=="::1" else socket.AF_INET
        allow_reuse_address=False
        allow_reuse_port=False
        def server_bind(self):
            # Prevent accidental competing binds; this is not socket-sharing proof.
            if os.name!="nt" or not hasattr(socket,"SO_EXCLUSIVEADDRUSE"):
                raise Unknown("exclusive_bind_unavailable")
            self.socket.setsockopt(socket.SOL_SOCKET,socket.SO_EXCLUSIVEADDRUSE,1)
            super().server_bind()
            if self.socket.getsockopt(socket.SOL_SOCKET,socket.SO_EXCLUSIVEADDRUSE)!=1:
                raise Unknown("exclusive_bind_unavailable")
        def handle_error(self,*args): pass # suppress path/private exception details
    return Server

def child_main():
    """Only the bundled trusted test-owned child; no arbitrary launch executable."""
    try:
        key,expected,instance,address=parse_payload(sys.stdin.buffer.readline(2049))
        with LocalDirectory(os.getcwd()) as current:
            if current.identity!=expected: return 2
            with exclusive_server_class(address)((address,0),None) as server:
                port=server.server_port
                reg=Registration(key,address,port,label(key,current.identity),instance)
                def guard():
                    current.recheck()
                    with LocalDirectory(os.getcwd()) as live:
                        if live.identity!=expected: raise Unknown("child_cwd_changed")
                    if (server.socket.getsockname()[:2]!=(address,port) or
                        not server.socket.getsockopt(socket.SOL_SOCKET,socket.SO_ACCEPTCONN) or
                        server.socket.getsockopt(socket.SOL_SOCKET,socket.SO_EXCLUSIVEADDRUSE)!=1):
                        raise Unknown("child_socket_changed")
                guard()
                server.RequestHandlerClass=make_handler(GuardedRegistration(reg,guard))
                print(json.dumps({"port":port}),flush=True)
                # Bound lifetime; launcher owns disposable child and terminates if needed.
                server.timeout=4
                server.handle_request()
                # After challenge, independently verify same local root/listener again.
                guard()
                print(json.dumps({"complete":True}),flush=True)
                if sys.stdin.buffer.readline(8)!=b"done\n": return 2
                guard()
                return 0
    except (OSError,ValueError,TypeError,RecursionError): return 2

def readline_deadline(stream,timeout=5,readers=None):
    q=queue.Queue(maxsize=1)
    def read():
        try:q.put(stream.readline(1025))
        except (OSError,ValueError):q.put(b"")
    reader=threading.Thread(target=read,daemon=True)
    try: reader.start()
    except RuntimeError: raise Unknown("child_reader_unavailable") from None
    if readers is not None: readers.append(reader)
    try: raw=q.get(timeout=timeout)
    except queue.Empty: raise Unknown("child_timeout") from None
    reader.join(timeout=.1)
    if not raw or len(raw)>1024 or not raw.endswith(b"\n"): raise Unknown("child_protocol_unknown")
    return json.loads(raw.decode("ascii"))

def close_child(proc,readers):
    """Best effort only on our child; never wait indefinitely on a blocked reader."""
    clean=True
    try:
        if proc.poll() is None: proc.kill()
    except OSError:
        clean=False
    try:
        proc.wait(timeout=5)
    except (OSError,subprocess.TimeoutExpired):
        clean=False
    pending=False
    for reader in readers:
        reader.join(timeout=.2)
        pending=pending or reader.is_alive()
    # Closing a buffered pipe while another thread reads it can block on its
    # internal lock. On cleanup failure leave that reader/stream to unwind on
    # EOF rather than wait without bound. No successful attestation in this case.
    for stream in (proc.stdin,None if pending else proc.stdout):
        if stream is not None:
            try: stream.close()
            except (OSError,ValueError): clean=False
    return clean and not pending

def git_root(path,git):
    # Explicit trusted git executable, no shell. Strip caller GIT_* overrides.
    env={k:v for k,v in os.environ.items() if not k.upper().startswith("GIT_")}
    env.update(GIT_CONFIG_NOSYSTEM="1",GIT_CONFIG_GLOBAL=os.devnull,GIT_TERMINAL_PROMPT="0",GIT_OPTIONAL_LOCKS="0")
    proc=subprocess.run([git,"-C",path,"rev-parse","--show-toplevel"],shell=False,env=env,
                        timeout=5,capture_output=True,check=False)
    if proc.returncode or not 0<len(proc.stdout)<=32768: raise Unknown("git_root_unknown")
    return proc.stdout.decode("utf-8").rstrip("\r\n").replace("/","\\")

def launch(project,git,address="127.0.0.1",*,fixture_cwd=None,fixture_kill_after_ready=False):
    """Public CLI permits project only; fixture hooks solely for native tests."""
    if os.name!="nt" or address not in ("127.0.0.1","::1"): return result(reason="native_windows_required")
    proc=None;readers=[]
    try:
        components(project);components(git)
        if not ntpath_is_exe(git): raise Unknown("trusted_git_executable_required")
        with LocalDirectory(ntpath.dirname(git)) as git_dir, LocalDirectory(project) as expected:
            root=git_root(project,git)
            git_dir.recheck()
            with LocalDirectory(root) as resolved:
                if expected.identity!=resolved.identity: raise Unknown("project_not_git_root")
                expected.recheck();resolved.recheck()
                key=secrets.token_bytes(32);instance=secrets.token_hex(16)
                # Popen owns native process handle; trusted child script path is absolute.
                script=str(Path(__file__).resolve())
                proc=subprocess.Popen([sys.executable,"-E","-s","-S","-B",script,"--child"],
                    cwd=project if fixture_cwd is None else fixture_cwd,stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,close_fds=True)
                proc.stdin.write(registration_payload(key,expected.identity,instance,address)+b"\n");proc.stdin.flush()
                ready=readline_deadline(proc.stdout,readers=readers)
                if (not isinstance(ready,dict) or set(ready)!={"port"} or type(ready["port"]) is not int
                    or not 1<=ready["port"]<=65535 or proc.poll() is not None): raise Unknown("child_not_live")
                if fixture_kill_after_ready:
                    proc.kill();proc.wait(timeout=5) # disposable test-owned child, never arbitrary PID
                if proc.poll() is not None: raise Unknown("child_not_live")
                expected.recheck();resolved.recheck()
                reg=Registration(key,address,ready["port"],label(key,expected.identity),instance)
                observed=check(reg)
                if observed.get("attestation_status")!="registered_instance_response_authenticated":
                    raise Unknown("child_response_unverified")
                # Child reports guard completion on private pipe before waiting for normal exit.
                if readline_deadline(proc.stdout,readers=readers)!={"complete":True} or proc.poll() is not None:
                    raise Unknown("child_context_changed")
                expected.recheck();resolved.recheck()
                if proc.poll() is not None: raise Unknown("child_not_live")
                proc.stdin.write(b"done\n");proc.stdin.flush();proc.stdin.close()
                if proc.wait(timeout=5)!=0: raise Unknown("child_failed")
                expected.recheck();resolved.recheck()
                return result(AUTH,"authenticated_physical_root_and_child_listener_context")
    except (OSError,ValueError,TypeError,RecursionError,subprocess.SubprocessError):
        return result()
    finally:
        if proc is not None and not close_child(proc,readers):
            return result(reason="child_cleanup_unknown")

def ntpath_is_exe(path):
    return path.lower().endswith("\\git.exe")

if __name__=="__main__":
    if sys.argv[1:]==["--child"]:
        raise SystemExit(child_main())
    import argparse
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--project",required=True,help="explicitly trusted local NTFS Git root")
    p.add_argument("--git",required=True,help="trusted absolute git.exe path")
    p.add_argument("--ipv6",action="store_true")
    a=p.parse_args()
    out=launch(a.project,a.git,"::1" if a.ipv6 else "127.0.0.1")
    print(json.dumps(out,sort_keys=True))
    raise SystemExit(4 if out["attestation_status"]==AUTH else 2)
