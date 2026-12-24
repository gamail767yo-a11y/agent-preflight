"""Constrained Windows local NTFS physical directory observation (opt-in only)."""
from __future__ import annotations
import ctypes as C
from ctypes import wintypes as W
import ntpath
import os
import re
from contextlib import ExitStack

class Unknown(ValueError): pass

_RESERVED=re.compile(r"(?:CON|PRN|AUX|NUL|COM[1-9¹²³]|LPT[1-9¹²³])(?:\..*)?\Z",re.I)
def components(path):
    """Strict drive-letter paths only, no normalization of ambiguous spelling."""
    if not isinstance(path,str) or len(path)>32760 or not re.match(r"^[A-Za-z]:\\",path):
        raise Unknown("unsupported_directory")
    drive=path[:3]
    parts=path[3:].split("\\") if path[3:] else []
    for part in parts:
        if (not part or part in (".","..") or part[-1] in " ." or _RESERVED.fullmatch(part)
            or any(ord(ch)<32 or ch in ':*?"<>|/' for ch in part)):
            raise Unknown("unsupported_directory")
    return drive,parts

class FileId(C.Structure):
    _fields_=[("volume",C.c_uint64),("identifier",C.c_ubyte*16)]
class Tag(C.Structure):
    _fields_=[("attributes",W.DWORD),("tag",W.DWORD)]

if os.name=="nt":
    K=C.WinDLL("kernel32",use_last_error=True)
    def bind(name,restype,argtypes):
        f=getattr(K,name);f.restype=restype;f.argtypes=argtypes;return f
    CreateFile=bind("CreateFileW",W.HANDLE,[W.LPCWSTR,W.DWORD,W.DWORD,C.c_void_p,W.DWORD,W.DWORD,W.HANDLE])
    CloseHandle=bind("CloseHandle",W.BOOL,[W.HANDLE])
    Info=bind("GetFileInformationByHandleEx",W.BOOL,[W.HANDLE,C.c_int,C.c_void_p,W.DWORD])
    DriveType=bind("GetDriveTypeW",W.UINT,[W.LPCWSTR])
    QueryDos=bind("QueryDosDeviceW",W.DWORD,[W.LPCWSTR,W.LPWSTR,W.DWORD])
    FinalPath=bind("GetFinalPathNameByHandleW",W.DWORD,[W.HANDLE,W.LPWSTR,W.DWORD,W.DWORD])
    VolumeInfo=bind("GetVolumeInformationByHandleW",W.BOOL,[W.HANDLE,W.LPWSTR,W.DWORD,C.POINTER(W.DWORD),C.POINTER(W.DWORD),C.POINTER(W.DWORD),W.LPWSTR,W.DWORD])

INVALID=C.c_void_p(-1).value

def _open(path):
    # Read attributes only; no write, no backup privilege, no follow final reparse.
    h=CreateFile(path,0x80,0x7,None,3,0x02000000|0x00200000,None)
    if h is None or h==INVALID:
        raise Unknown("directory_open_failed")
    return h

def _check(h):
    tag=Tag()
    if (not Info(h,9,C.byref(tag),C.sizeof(tag)) or not tag.attributes&0x10
        or tag.attributes&0x400):
        raise Unknown("directory_type_unknown")
    fs=C.create_unicode_buffer(32)
    if not VolumeInfo(h,None,0,None,None,None,fs,len(fs)) or fs.value.upper()!="NTFS":
        raise Unknown("directory_volume_unknown")
    final=C.create_unicode_buffer(32768)
    n=FinalPath(h,final,len(final),1) # VOLUME_NAME_GUID, FILE_NAME_NORMALIZED
    if not 0<n<len(final) or not re.match(r"^\\\\\?\\Volume\{[0-9a-fA-F-]{36}\}\\",final.value):
        raise Unknown("directory_final_path_unknown")
    value=FileId()
    if not Info(h,18,C.byref(value),C.sizeof(value)):
        raise Unknown("directory_identity_unknown")
    raw=bytes(value.identifier)
    if value.volume==0 or value.volume==(1<<64)-1 or raw in (bytes(16),b'\xff'*16):
        raise Unknown("directory_identity_unknown")
    return value.volume.to_bytes(8,"big")+raw, final.value.split("}",1)[0].casefold()

class LocalDirectory:
    """Hold component handles; compare physical ID after re-opening path.

    Scope: trusted stable local filesystem, no adversarial ancestor mutation.
    Open-handle checking is not an atomic path traversal or kernel proof.
    """
    def __init__(self,path):
        self.path=path;self.stack=ExitStack();self.identity=None
    def __enter__(self):
        if os.name!="nt": raise Unknown("native_windows_required")
        try:
            drive,parts=components(self.path)
            if DriveType(drive)!=3: raise Unknown("directory_volume_unknown") # DRIVE_FIXED
            target=C.create_unicode_buffer(4096)
            if not QueryDos(drive[:2],target,len(target)) or not re.fullmatch(r"\\Device\\HarddiskVolume[0-9]+",target.value,re.I):
                raise Unknown("directory_drive_mapping_unknown")
            current=drive;volume=None
            for part in [None,*parts]:
                if part is not None: current=ntpath.join(current,part)
                h=_open(current);self.stack.callback(CloseHandle,h)
                identity,actual_volume=_check(h)
                if volume is not None and volume!=actual_volume: raise Unknown("directory_volume_changed")
                volume=actual_volume
            self.identity=identity
            return self
        except BaseException:
            self.stack.close();raise
    def __exit__(self,*exc): self.stack.close()
    def recheck(self):
        with LocalDirectory(self.path) as now:
            if self.identity!=now.identity: raise Unknown("directory_identity_changed")
