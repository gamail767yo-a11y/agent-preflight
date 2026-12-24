"""Deterministic, source-only cooperative Windows preview archive from tracked Git blobs."""
from __future__ import annotations
import argparse,hashlib,json,re,subprocess,zipfile
from pathlib import Path

DIR='preview/windows/cooperative/'
NAMES=(
    'README.md','TRUSTED-LAUNCHER.md','check_registered.py','cooperative_http.py',
    'cooperative_protocol.py','demo_registered.py','native_trusted_test.py',
    'test_cooperative_protocol.py','test_http_runtime.py','test_trusted_context.py',
    'trusted_launch.py','windows_directory.py',
)
FILES={name: DIR+name for name in NAMES}|{'LICENSE':'LICENSE'}
STEM='agent-preflight-v0.3.0-preview.1-windows-cooperative-preview'
META='SOURCE-MANIFEST.json'

def digest(data): return hashlib.sha256(data).hexdigest()
def blob(data): return hashlib.sha1(b'blob '+str(len(data)).encode()+b'\0'+data).hexdigest()

def git_files(repo,commit):
    if not re.fullmatch(r'[0-9a-f]{40}',commit): raise ValueError('full Git commit required')
    def run(*args): return subprocess.check_output(['git','-C',str(repo),*args],timeout=20)
    if run('rev-parse','HEAD').strip().decode()!=commit: raise ValueError('checkout HEAD differs')
    out={}
    for name,path in FILES.items():
        entry=run('ls-tree',commit,'--',path).decode('ascii').rstrip('\n')
        match=re.fullmatch(r'100644 blob ([0-9a-f]{40})\t'+re.escape(path),entry)
        if not match: raise ValueError('missing/nonregular tracked source: '+name)
        data=run('cat-file','blob',match.group(1))
        if blob(data)!=match.group(1): raise ValueError('tracked blob mismatch: '+name)
        out[name]=data
    return out

def build(commit,files,output):
    if not re.fullmatch(r'[0-9a-f]{40}',commit) or set(files)!=set(FILES): raise ValueError('invalid source manifest')
    output.mkdir(parents=True,exist_ok=False)
    manifest={'format_version':1,'scope':'trusted-cooperative-source-preview-not-passive-worktree-support',
              'source_commit':commit,'release_version':'0.3.0-preview.1','python_runtime':'native CPython 3.13 tested candidate; documented minimum 3.11 untested',
              'files':{n:{'bytes':len(files[n]),'sha256':digest(files[n]),'git_blob':blob(files[n])} for n in sorted(files)}}
    all_files=dict(files);all_files[META]=(json.dumps(manifest,sort_keys=True,indent=2)+'\n').encode('ascii')
    archive=output/(STEM+'.zip')
    with zipfile.ZipFile(archive,'w',compression=zipfile.ZIP_STORED) as z:
        for name in sorted(all_files):
            zi=zipfile.ZipInfo(name,date_time=(1980,1,1,0,0,0));zi.create_system=3
            zi.external_attr=0o100644<<16;zi.compress_type=zipfile.ZIP_STORED
            z.writestr(zi,all_files[name])
    archive_hash=digest(archive.read_bytes())
    (output/(archive.name+'.sha256')).write_bytes((archive_hash+'  '+archive.name+'\n').encode('ascii'))
    consumer=output/'consumer';consumer.mkdir()
    with zipfile.ZipFile(archive) as z:
        expected=sorted(all_files)
        if z.namelist()!=expected or z.testzip() is not None: raise ValueError('archive members differ')
        for name in expected:
            data=z.read(name)
            if data!=all_files[name]: raise ValueError('extracted content differs: '+name)
            # Never extract arbitrary archive paths, exact flat names only.
            (consumer/name).write_bytes(data)
    for name in all_files:
        if (consumer/name).read_bytes()!=all_files[name]: raise ValueError('consumer mismatch')
    print(json.dumps({'archive':archive.name,'bytes':archive.stat().st_size,'sha256':archive_hash,'source_commit':commit,'members':len(all_files)},sort_keys=True))
    return archive_hash

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--commit',required=True);p.add_argument('--output',required=True,type=Path)
    a=p.parse_args();repo=Path(__file__).resolve().parent.parent
    build(a.commit,git_files(repo,a.commit),a.output)
