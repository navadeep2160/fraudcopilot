"""Minimal, dependency-free DEX reader: strings and referenced methods (method_ids table).
Used for LAMDA/Drebin-style API tokens and URL strings. Reads headers only; never executes anything."""
from __future__ import annotations
import struct


def _uleb(b: bytes, p: int):
    r = s = 0
    while True:
        x = b[p]; p += 1
        r |= (x & 0x7F) << s
        if not x & 0x80:
            return r, p
        s += 7


def parse_dex(data: bytes):
    """Return (strings, method_refs) where method_refs = set of (class_descriptor, method_name)."""
    if len(data) < 0x70 or data[:4] != b"dex\n":
        raise ValueError("not a DEX file")
    str_n, str_off, typ_n, typ_off = struct.unpack_from("<IIII", data, 0x38)
    meth_n, meth_off = struct.unpack_from("<II", data, 0x58)
    if str_n > 2_000_000 or typ_n > 2_000_000 or meth_n > 2_000_000:
        raise ValueError("implausible DEX table sizes")
    strings = []
    for i in range(str_n):
        (off,) = struct.unpack_from("<I", data, str_off + 4 * i)
        _, p = _uleb(data, off)
        end = data.index(b"\x00", p)
        strings.append(data[p:end].decode("utf-8", "replace"))
    types = [strings[struct.unpack_from("<I", data, typ_off + 4 * i)[0]] for i in range(typ_n)]
    refs = set()
    for i in range(meth_n):
        cls_idx, _proto, name_idx = struct.unpack_from("<HHI", data, meth_off + 8 * i)
        refs.add((types[cls_idx], strings[name_idx]))
    return strings, refs
