"""Minidump ingestion: parse memory ranges and stream them without loading whole dumps."""
from __future__ import annotations

import os
import struct
from dataclasses import dataclass, field
from typing import Iterator

MDMP_SIGNATURE = 0x504D444D  # 'MDMP'
STREAM_MODULE_LIST = 4
STREAM_MEMORY_LIST = 5
STREAM_MEMORY64_LIST = 9
MINIDUMP_MODULE_SIZE = 108


@dataclass
class MemoryRange:
    start_va: int
    size: int
    file_offset: int
    kind: str = "heap"  # "heap" | "module" | "raw"
    module: str = ""


@dataclass
class DumpInfo:
    path: str
    file_size: int
    is_minidump: bool
    version: int = 0
    ranges: list[MemoryRange] = field(default_factory=list)
    modules: list[tuple[int, int, str]] = field(default_factory=list)


def _read_exact(f, offset: int, size: int) -> bytes:
    f.seek(offset)
    data = f.read(size)
    if len(data) != size:
        raise ValueError(f"short read at {offset}: wanted {size}, got {len(data)}")
    return data


def read_header(path: str) -> dict:
    with open(path, "rb") as f:
        head = f.read(32)
    if len(head) < 32 or struct.unpack_from("<I", head, 0)[0] != MDMP_SIGNATURE:
        return {"is_minidump": False, "file_size": os.path.getsize(path)}
    version, _impl, nstreams, dir_rva, checksum, timestamp, flags = struct.unpack_from("<HHIIIIQ", head, 4)
    return {
        "is_minidump": True,
        "file_size": os.path.getsize(path),
        "version": version & 0xFFFF,
        "nstreams": nstreams,
        "dir_rva": dir_rva,
        "checksum": checksum,
        "timestamp": timestamp,
        "flags": flags,
    }


def _read_directory(f, info: dict) -> dict[int, tuple[int, int]]:
    streams = {}
    for i in range(info["nstreams"]):
        stype, dsize, rva = struct.unpack("<III", _read_exact(f, info["dir_rva"] + i * 12, 12))
        streams[stype] = (rva, dsize)
    return streams


def read_modules(path: str, info: dict, streams: dict[int, tuple[int, int]]) -> list[tuple[int, int, str]]:
    if STREAM_MODULE_LIST not in streams:
        return []
    rva, size = streams[STREAM_MODULE_LIST]
    if size < 4:
        return []
    count = struct.unpack_from("<I", _read_exact(f := open(path, "rb"), rva, 4), 0)[0]
    modules = []
    for i in range(min(count, 4096)):
        entry = _read_exact(f, rva + 4 + i * MINIDUMP_MODULE_SIZE, MINIDUMP_MODULE_SIZE)
        base, imagesize, _chk, _ts, namerva = struct.unpack_from("<QIIII", entry, 0)
        name = ""
        if 0 < namerva < info["file_size"] - 8:
            try:
                nchars = struct.unpack("<I", _read_exact(f, namerva, 4))[0]
                if 0 < nchars < 1024:
                    name = _read_exact(f, namerva + 4, nchars * 2).decode("utf-16le", "replace")
            except (ValueError, OSError):
                pass
        modules.append((base, imagesize, name))
    f.close()
    return modules


def read_memory_ranges(path: str, info: dict | None = None) -> DumpInfo:
    info = info or read_header(path)
    result = DumpInfo(path=path, file_size=info["file_size"], is_minidump=info["is_minidump"],
                      version=info.get("version", 0))
    if not info["is_minidump"]:
        result.ranges.append(MemoryRange(0, info["file_size"], 0, "raw"))
        return result

    with open(path, "rb") as f:
        streams = _read_directory(f, info)
        result.modules = read_modules(path, info, streams)
        raw_ranges: list[MemoryRange] = []

        if STREAM_MEMORY64_LIST in streams:
            rva, dsize = streams[STREAM_MEMORY64_LIST]
            count, base_rva = struct.unpack("<QQ", _read_exact(f, rva, 16))
            count = min(count, max(0, (dsize - 16) // 16))
            cur = base_rva
            for i in range(count):
                start_va, size = struct.unpack("<QQ", _read_exact(f, rva + 16 + i * 16, 16))
                if size > 0:
                    raw_ranges.append(MemoryRange(start_va, size, cur))
                cur += size
        elif STREAM_MEMORY_LIST in streams:
            rva, dsize = streams[STREAM_MEMORY_LIST]
            count = struct.unpack_from("<I", _read_exact(f, rva, 4), 0)[0]
            for i in range(min(count, 200000)):
                start_va, size, data_rva = struct.unpack("<QII",
                    _read_exact(f, rva + 4 + i * 16, 16))
                if size > 0:
                    raw_ranges.append(MemoryRange(start_va, size, data_rva))
        else:
            # Minidump without a memory list (e.g. MiniDumpNormal with only thread stacks):
            # fall back to scanning the file from offset 32.
            raw_ranges.append(MemoryRange(0, info["file_size"] - 32, 32, "raw"))

    # Tag ranges that fall inside loaded module images (chrome.dll, resources, fonts, ...)
    modules_sorted = sorted(result.modules, key=lambda m: m[0])
    for r in raw_ranges:
        lo, hi = 0, len(modules_sorted) - 1
        while lo <= hi:
            mid = (lo + hi) // 2
            base, size, name = modules_sorted[mid]
            if r.start_va < base:
                hi = mid - 1
            elif r.start_va >= base + size:
                lo = mid + 1
            else:
                r.kind = "module"
                r.module = name
                break
    result.ranges = sorted(raw_ranges, key=lambda r: r.file_offset)
    return result


def iter_chunks(path: str, ranges: list[MemoryRange], chunk_size: int = 32 * 1024 * 1024,
                overlap: int = 65536, include_modules: bool = False) -> Iterator[tuple[int, bytes, MemoryRange]]:
    """Yield (absolute_file_offset, bytes, range) for each range in file order."""
    with open(path, "rb") as f:
        for r in ranges:
            if r.kind == "module" and not include_modules:
                continue
            end = r.file_offset + r.size
            pos = r.file_offset
            tail = b""
            while pos < end:
                want = min(chunk_size, end - pos)
                f.seek(pos)
                data = f.read(want)
                if not data:
                    break
                buf = tail + data
                yield pos - len(tail), buf, r
                tail = buf[-overlap:] if overlap else b""
                pos += len(data)


def iter_regions(path: str, ranges: list[MemoryRange], region_bytes: int = 1024 * 1024,
                 include_modules: bool = False) -> Iterator[tuple[int, bytes, MemoryRange]]:
    """Yield fixed-size (~1 MB) windows within each range, for fast triage."""
    with open(path, "rb") as f:
        for r in ranges:
            if r.kind == "module" and not include_modules:
                continue
            pos = r.file_offset
            end = r.file_offset + r.size
            while pos < end:
                data = f.read(min(region_bytes, end - pos))
                if not data:
                    break
                yield pos, data, r
                pos += len(data)
