"""Native Windows clean-observer loader/privacy gate; disposable CI fixtures only."""
from __future__ import annotations
import argparse,hashlib,json,os,socket,struct,subprocess,sys,tempfile,uuid
from pathlib import Path

MACHINE={'amd64':0x8664,'arm64':0xaa64}
USAGE='Expected one literal loopback address (127.0.0.1 or ::1) and one port (1-65535).'

def sha(data): return hashlib.sha256(data).hexdigest()

def pe(data,arch,dll):
    if len(data)<64 or data[:2]!=b'MZ': raise ValueError('missing DOS signature')
    offset=struct.unpack_from('<I',data,60)[0]
    if offset>len(data)-26 or data[offset:offset+4]!=b'PE\0\0': raise ValueError('missing PE signature')
    if struct.unpack_from('<H',data,offset+4)[0]!=MACHINE[arch]: raise ValueError('PE machine mismatch')
    if struct.unpack_from('<H',data,offset+24)[0]!=0x20b: raise ValueError('not PE32+')
    if bool(struct.unpack_from('<H',data,offset+22)[0]&0x2000)!=dll: raise ValueError('not expected PE kind')

def unique(pairs):
    d={}
    for k,v in pairs:
        if k in d: raise ValueError('duplicate report field')
        d[k]=v
    return d

def assert_positive(proc,address,port):
    expected={
        'diagnostic_schema_version':1,'evidence_kind':'windows_tcp_table_observation',
        'worktree_status':'unknown','reason':'binding_context_observed',
        'endpoint':f'[{address}]:{port}' if address=='::1' else f'{address}:{port}',
    }
    if proc.returncode!=2 or proc.stderr: raise ValueError('unsafe observer return/stderr')
    if len(proc.stdout)>512 or len(proc.stdout.splitlines())!=1: raise ValueError('unexpected observer output framing')
    report=json.loads(proc.stdout.decode('ascii'),object_pairs_hook=unique)
    if type(report) is not dict or type(report.get('diagnostic_schema_version')) is not int or report!=expected:
        raise ValueError('unexpected observer report schema or evidence')

def assert_invalid(proc):
    if proc.returncode!=2 or proc.stdout or proc.stderr.decode('ascii').splitlines()!=[USAGE]:
        raise ValueError('invalid input not redacted/fail-closed')

def assert_redacted(proc,tokens):
    raw=(proc.stdout+proc.stderr).lower()
    if any(t.encode('ascii').lower() in raw for t in tokens): raise ValueError('private canary leaked')

def run(exe,args,cwd,env):
    return subprocess.run([str(exe),*args],cwd=str(cwd),env=env,shell=False,
                         capture_output=True,timeout=10,check=False)

def fixture_socket(address,family):
    s=socket.socket(family,socket.SOCK_STREAM)
    try:
        s.setsockopt(socket.SOL_SOCKET,socket.SO_EXCLUSIVEADDRUSE,1)
        if family==socket.AF_INET6: s.setsockopt(socket.IPPROTO_IPV6,socket.IPV6_V6ONLY,1)
        s.bind((address,0));s.listen(1)
        return s
    except BaseException:
        s.close();raise

def native(exe,canary,arch,expected_sha):
    if os.name!='nt': raise ValueError('native Windows required')
    pe(Path(sys.executable).read_bytes(),arch,False)
    exe=exe.resolve(strict=True);canary=canary.resolve(strict=True)
    exe_data=exe.read_bytes();canary_data=canary.read_bytes()
    pe(exe_data,arch,False);pe(canary_data,arch,True)
    if sha(exe_data)!=expected_sha: raise ValueError('clean observer checksum mismatch')
    if canary.name.lower()!='iphlpapi.dll' or canary.parent==exe.parent:
        raise ValueError('canary must be separate from trusted observer folder')
    if (exe.parent/'iphlpapi.dll').exists(): raise ValueError('trusted observer directory not clean')
    token='AP_OBSERVER_PRIVATE_'+uuid.uuid4().hex
    with tempfile.TemporaryDirectory(prefix=token+'-') as td:
        root=Path(td);project=root/(token+'-project');path_dir=root/(token+'-path')
        project.mkdir();path_dir.mkdir()
        for dest in (project/'iphlpapi.dll',path_dir/'iphlpapi.dll'):
            dest.write_bytes(canary_data)
            if sha(dest.read_bytes())!=sha(canary_data): raise ValueError('canary copy mismatch')
        normal=dict(os.environ)
        poisoned=dict(normal)
        poisoned['PATH']=os.pathsep.join((str(path_dir),str(project),normal.get('PATH','')))
        poisoned['AP_OBSERVER_PRIVACY_FIXTURE']=token+'-private-env'
        tokens=(token,token+'-project',token+'-path',token+'-private-env')
        for address,family in (('127.0.0.1',socket.AF_INET),('::1',socket.AF_INET6)):
            with fixture_socket(address,family) as listener, fixture_socket(address,family):
                port=listener.getsockname()[1]
                base=run(exe,[address,str(port)],exe.parent,normal)
                altered=run(exe,[address,str(port)],project,poisoned)
                assert_positive(base,address,port);assert_positive(altered,address,port)
                if base.stdout!=altered.stdout: raise ValueError('observer output changed under canary')
                assert_redacted(base,tokens);assert_redacted(altered,tokens)
        for args in ((token+'-invalid-address','3000'),('127.0.0.1',token+'-invalid-port')):
            proc=run(exe,list(args),project,poisoned)
            assert_invalid(proc);assert_redacted(proc,tokens)
        # No listener accepts requests; no raw table, path, PID, key or private
        # input emitted; exact schema/endpoint is stronger than substring PID test.
    if sha(exe.read_bytes())!=expected_sha: raise ValueError('observer changed')
    print('native observer loader/privacy gate PASS (IPv4 + IPv6 clean vs project CWD/PATH canary; invalid input redaction; not exclusive ownership proof)')

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--observer',type=Path,required=True)
    p.add_argument('--canary',type=Path,required=True)
    p.add_argument('--arch',choices=MACHINE,required=True)
    p.add_argument('--sha256',required=True)
    a=p.parse_args()
    if len(a.sha256)!=64 or not all(c in '0123456789abcdef' for c in a.sha256):
        raise SystemExit('Invalid expected SHA256')
    try: native(a.observer,a.canary,a.arch,a.sha256)
    except (OSError,ValueError,subprocess.SubprocessError,struct.error):
        raise SystemExit('Native observer loader/privacy gate failed') from None
