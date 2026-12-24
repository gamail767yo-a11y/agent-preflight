"""Measure bytes/hash/native architecture and round-trip a preview archive."""
import argparse
import hashlib
import json
import struct
import subprocess
import zipfile
from pathlib import Path

p=argparse.ArgumentParser()
p.add_argument("--platform",choices=("linux","darwin","windows"),required=True)
p.add_argument("--arch",choices=("amd64","arm64"),required=True)
p.add_argument("--binary",type=Path,required=True)
p.add_argument("--name",required=True)
p.add_argument("--output",type=Path,required=True)
p.add_argument("--include",action="append",type=Path,default=[])
p.add_argument("--go-version-check",action="store_true")
p.add_argument("--expected-go-version")
a=p.parse_args()
if a.go_version_check != bool(a.expected_go_version):
    p.error("--go-version-check and --expected-go-version must be used together")
def machine(data):
    if data[:4]==b"\x7fELF":
        if data[4:6]!=b"\x02\x01": raise ValueError("Not native 64-bit little-endian ELF")
        return ("linux", {62:"amd64",183:"arm64"}.get(struct.unpack_from("<H",data,18)[0]))
    if data[:4]==b"\xcf\xfa\xed\xfe":
        return ("darwin", {0x1000007:"amd64",0x100000c:"arm64"}.get(struct.unpack_from("<I",data,4)[0]))
    if data[:2]==b"MZ":
        off=struct.unpack_from("<I",data,60)[0]
        if data[off:off+4]!=b"PE\0\0": raise ValueError("Missing PE header")
        if struct.unpack_from("<H",data,off+24)[0]!=0x20b: raise ValueError("Not PE32+")
        return ("windows", {0x8664:"amd64",0xaa64:"arm64"}.get(struct.unpack_from("<H",data,off+4)[0]))
    raise ValueError("Unrecognized native binary")
def sha(path): return hashlib.sha256(path.read_bytes()).hexdigest()

a.output.mkdir(parents=True,exist_ok=True)
archive=a.output/(a.name+".zip")
actual=machine(a.binary.read_bytes())
if actual!=(a.platform,a.arch): raise SystemExit(f"Unexpected binary architecture {actual}, required {(a.platform,a.arch)}")
inputs=[a.binary]+a.include
if len({x.name for x in inputs})!=len(inputs): raise ValueError("duplicate archive name")
with zipfile.ZipFile(archive,"w",zipfile.ZIP_DEFLATED,compresslevel=9) as z:
    for f in inputs:z.write(f,f.name)
consumer=a.output/"consumer"
consumer.mkdir()
with zipfile.ZipFile(archive) as z:
    if set(z.namelist())!={f.name for f in inputs} or len(z.namelist())!=len(inputs):
        raise SystemExit("Unexpected archive members")
    if a.platform!="windows" and not ((z.getinfo(a.binary.name).external_attr>>16)&0o111):
        raise SystemExit("Archived native CLI is not executable")
    z.extractall(consumer)
extracted=consumer/a.binary.name
for f in inputs:
    if sha(consumer/f.name)!=sha(f): raise SystemExit(f"Extracted archive member differs: {f.name}")
if a.platform!="windows":extracted.chmod(a.binary.stat().st_mode)
if a.go_version_check:
    version=lambda f:subprocess.check_output([str(f.resolve()),"--version"],text=True,timeout=5).strip()
    if version(extracted)!=a.expected_go_version or version(a.binary)!=a.expected_go_version:
        raise SystemExit("Go artifact does not report the exact requested version")
record={"platform":actual[0],"architecture":actual[1],"binary":{"name":a.binary.name,"bytes":a.binary.stat().st_size,"sha256":sha(a.binary)},"archive":{"name":archive.name,"bytes":archive.stat().st_size,"sha256":sha(archive)}}
if a.go_version_check:
    record["go_version"]=a.expected_go_version
(a.output/(a.name+".json")).write_text(json.dumps(record,indent=2)+"\n",encoding="utf-8")
(a.output/(archive.name+".sha256")).write_text(sha(archive)+"  "+archive.name+"\n",encoding="utf-8")
print(json.dumps(record))
