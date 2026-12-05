#!/usr/bin/env python3
"""Windows-only read-only 71240 code-page entropy witness; no byte dumps or hooks."""
import argparse
import ctypes
from ctypes import wintypes as w
import json
import ipaddress
import re
import math
import os
from pathlib import Path
import struct
import sys
from inspect_retail71240 import inspect, InspectionError

SHA = "706ddd955877fec3befb6e0e026503638ee3843f6995d54f537956a37b75f132"
BUILD_INFO_SHA = "d3fc3611ede614ab7888562e7995ae2fd38bac3ed5f975466c0866e9ae5b91b7"
PAGE = 4096
MAX_PAGES = 128

class Refused(ValueError):
    pass

def entropy(data):
    if not data:
        raise Refused("empty sample")
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    n = len(data)
    return -sum((v/n) * math.log2(v/n) for v in counts if v)

def indexes(pages, limit=MAX_PAGES):
    if not 1 <= pages or not 1 <= limit <= MAX_PAGES:
        raise Refused("invalid page count")
    n = min(pages, limit)
    return sorted({i * (pages-1) // (n-1) for i in range(n)}) if n > 1 else [0]

def summarize(disk, read_page, limit=MAX_PAGES):
    ids = indexes(len(disk)//PAGE, limit)
    read = drops = low = 0
    before = after = 0.0
    for idx in ids:
        original = disk[idx*PAGE:(idx+1)*PAGE]
        current = read_page(idx)
        if current is None or len(current) != PAGE:
            continue
        a, b = entropy(original), entropy(current)
        read += 1
        before += a
        after += b
        drops += (a-b >= 0.35)
        low += (b < 7.5)
    return dict(sampled=len(ids), readable=read, unreadable=len(ids)-read,
                entropy_drop_pages=drops, low_entropy_pages=low,
                mean_disk_entropy=round(before/read, 4) if read else None,
                mean_memory_entropy=round(after/read, 4) if read else None,
                raw_bytes_exported=False)

def get_text(exe):
    raw = Path(exe).read_bytes()
    if raw[:2] != b"MZ" or len(raw) < 64:
        raise Refused("not PE")
    pos = struct.unpack_from("<I",raw,60)[0]
    if pos + 24 > len(raw) or raw[pos:pos+4] != b"PE\x00\x00":
        raise Refused("invalid PE")
    n, width = struct.unpack_from("<H",raw,pos+6)[0], struct.unpack_from("<H",raw,pos+20)[0]
    first = pos+24+width
    if not 1 <= n <= 96 or first+n*40 > len(raw):
        raise Refused("section table")
    sections=[]
    for i in range(n):
        p=first+i*40
        if raw[p:p+8].split(b"\0",1)[0] == b".text":
            rva=struct.unpack_from("<I",raw,p+12)[0]
            size,off=struct.unpack_from("<II",raw,p+16)
            if size < PAGE or off < first+n*40 or size > len(raw)-off:
                raise Refused("invalid .text")
            sections.append((rva,raw[off:off+size]))
    if len(sections)!=1:
        raise Refused("expected one .text section")
    return sections[0]

def require_private_portal(executable):
    """Fail closed: only explicit loopback/RFC1918 portal in this exact copy.
    Never export the Config.wtf contents or attempt network DNS resolution.
    """
    config = Path(executable).parent / "WTF" / "Config.wtf"
    try:
        lines = config.read_text(encoding="utf-8-sig").splitlines()
    except (OSError, UnicodeError) as exc:
        raise Refused("QA copy must have an explicit private portal") from exc
    entries = []
    for line in lines:
        if re.match(r"^\s*SET\s+portal\b", line, re.I):
            match = re.fullmatch(r'\s*SET\s+portal\s+"?([^\s"]+)"?\s*', line, re.I)
            if not match:
                raise Refused("invalid private portal directive")
            entries.append(match.group(1))
    if len(entries) != 1:
        raise Refused("exactly one private portal directive is required")
    host = entries[0]
    if host.lower() == "localhost":
        return True
    # Deliberately refuse domains, IPv6, public IPs, and ambiguous formats.
    try:
        address = ipaddress.IPv4Address(host)
    except ipaddress.AddressValueError as exc:
        raise Refused("portal is not an explicit private IPv4 destination") from exc
    accepted = (ipaddress.ip_network("127.0.0.0/8"),
                ipaddress.ip_network("10.0.0.0/8"),
                ipaddress.ip_network("172.16.0.0/12"),
                ipaddress.ip_network("192.168.0.0/16"))
    if not any(address in network for network in accepted):
        raise Refused("portal points outside loopback or RFC1918")
    return True


def run(pid,exe,build_info):
    if os.name!="nt" or not 0<pid<2147483648:
        raise Refused("unsupported OS/PID")
    fp=inspect(exe,build_info)
    if fp["build"]!="12.1.7.71240" or fp["binary_sha256"]!=SHA or fp["build_info_sha256"]!=BUILD_INFO_SHA:
        raise Refused("wrong executable")
    require_private_portal(exe)
    rva,disk=get_text(exe)
    k=ctypes.WinDLL("kernel32",use_last_error=True)
    class MOD(ctypes.Structure):
        _fields_=[("dwSize",w.DWORD),("th32ModuleID",w.DWORD),("th32ProcessID",w.DWORD),
                  ("GlblcntUsage",w.DWORD),("ProccntUsage",w.DWORD),("modBaseAddr",ctypes.c_void_p),
                  ("modBaseSize",w.DWORD),("hModule",w.HMODULE),("szModule",w.WCHAR*256),("szExePath",w.WCHAR*260)]
    k.OpenProcess.argtypes=[w.DWORD,w.BOOL,w.DWORD]
    k.OpenProcess.restype=w.HANDLE
    k.QueryFullProcessImageNameW.argtypes=[w.HANDLE,w.DWORD,w.LPWSTR,ctypes.POINTER(w.DWORD)]
    k.QueryFullProcessImageNameW.restype=w.BOOL
    k.CreateToolhelp32Snapshot.argtypes=[w.DWORD,w.DWORD]
    k.CreateToolhelp32Snapshot.restype=w.HANDLE
    k.Module32FirstW.argtypes=[w.HANDLE,ctypes.POINTER(MOD)]
    k.Module32FirstW.restype=w.BOOL
    k.Module32NextW.argtypes=[w.HANDLE,ctypes.POINTER(MOD)]
    k.Module32NextW.restype=w.BOOL
    k.ReadProcessMemory.argtypes=[w.HANDLE,ctypes.c_void_p,ctypes.c_void_p,ctypes.c_size_t,ctypes.POINTER(ctypes.c_size_t)]
    k.ReadProcessMemory.restype=w.BOOL
    k.CloseHandle.argtypes=[w.HANDLE]
    expected=os.path.normcase(os.path.realpath(str(exe)))
    handle=k.OpenProcess(0x1010,False,pid) # QUERY_LIMITED_INFORMATION + VM_READ only
    if not handle:
        raise Refused("no read-only access")
    try:
        pathbuf=ctypes.create_unicode_buffer(32768)
        pathlen=w.DWORD(len(pathbuf))
        if not k.QueryFullProcessImageNameW(handle,0,pathbuf,ctypes.byref(pathlen)) or os.path.normcase(os.path.realpath(pathbuf.value))!=expected:
            raise Refused("PID path mismatch")
        snap=k.CreateToolhelp32Snapshot(0x18,pid) # read-only module enumeration
        if snap==ctypes.c_void_p(-1).value:
            raise Refused("no module snapshot")
        try:
            mod=MOD()
            mod.dwSize=ctypes.sizeof(MOD)
            found=bool(k.Module32FirstW(snap,ctypes.byref(mod)))
            base=None
            while found:
                if os.path.normcase(os.path.realpath(mod.szExePath))==expected:
                    base=int(mod.modBaseAddr)
                    break
                found=bool(k.Module32NextW(snap,ctypes.byref(mod)))
            if base is None:
                raise Refused("no matching image base")
        finally:
            k.CloseHandle(snap)
        def read(index):
            buffer=ctypes.create_string_buffer(PAGE)
            transferred=ctypes.c_size_t()
            ok=k.ReadProcessMemory(handle,ctypes.c_void_p(base+rva+index*PAGE),buffer,PAGE,ctypes.byref(transferred))
            return buffer.raw if ok and transferred.value==PAGE else None
        stats=summarize(disk,read)
    finally:
        k.CloseHandle(handle)
    return dict(schema="tc-71240-readonly-runtime-entropy-v1",build="12.1.7.71240",
                exe_sha256=SHA,status="ENTROPY_TRIAGE_ONLY_NOT_KEY_OR_OPCODE_EVIDENCE",
                game_launched=False,client_or_memory_modified=False,
                captured_bytes_exported=False,auth_key_verified=False,opcodes_verified=False,
                stats=stats)

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pid",type=int,required=True)
    parser.add_argument("--exe",type=Path,required=True)
    parser.add_argument("--build-info",type=Path,required=True)
    args=parser.parse_args()
    try:
        print(json.dumps(run(args.pid,args.exe,args.build_info),sort_keys=True,indent=2))
    except (Refused,InspectionError,OSError,UnicodeError,struct.error):
        print("READONLY_CAPTURE_REFUSED: identity or access mismatch",file=sys.stderr)
        return 2
    return 0
if __name__=="__main__":
    sys.exit(main())
