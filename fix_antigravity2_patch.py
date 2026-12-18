#!/usr/bin/env python3
"""Fix OpenAG-style Antigravity 2.0 language_server patch for newer builds.

OpenAG 1.3.8's x64 signature expects:
    cmp byte [rax+8],0 ; je short ; mov r,[rsp+disp8] ; mov [rax+0x60],r

Antigravity 2.41.3's language_server.exe changed the token copy to a disp32
load (mov rdx,[rsp+0x88]) and also writes [rax+0x68], so that signature no
longer matches.

This tool keeps the same semantic patch:
    cmp byte [rax+8],0 ; je ...
 -> mov byte [rax+8],1 ; nop ; nop

and supports both the old and the new x64 code layout.
"""
from __future__ import annotations

import argparse
import mmap
import os
import re
import shutil
import struct
import sys
from pathlib import Path

FIX = b"\xc6\x40\x08\x01\x90\x90"  # mov byte [rax+8], 1 ; nop ; nop


class Gate:
    def __init__(self, name: str, sig: bytes, patched: bytes) -> None:
        self.name = name
        self.sig = re.compile(sig, re.S)
        self.patched = re.compile(patched, re.S)

    def find(self, data: bytes | mmap.mmap) -> tuple[str, int] | None:
        m = self.patched.search(data)
        if m:
            return "patched", m.start()
        m = self.sig.search(data)
        if not m:
            return None
        if self.sig.search(data, m.end()):
            raise RuntimeError(
                f"gate signature is not unique for {self.name}; refusing to patch"
            )
        return "unpatched", m.start()


GATES = [
    # Old OpenAG-compatible layout (disp8 token copy)
    Gate(
        "x64 legacy (disp8)",
        rb"\x80\x78\x08\x00\x74.\x48\x8b.\x24.\x48\x89.\x60",
        rb"\xc6\x40\x08\x01\x90\x90\x48\x8b.\x24.\x48\x89.\x60",
    ),
    # Antigravity 2.41.3 layout (disp32 token copy + extra +0x68 field)
    Gate(
        "x64 2.41.3+ (disp32)",
        rb"\x80\x78\x08\x00\x74.\x48\x8b\x94\x24\x88\x00\x00\x00\x48\x89\x50\x60",
        rb"\xc6\x40\x08\x01\x90\x90\x48\x8b\x94\x24\x88\x00\x00\x00\x48\x89\x50\x60",
    ),
]


def find_target(path: Path) -> Path:
    if path.is_file():
        return path
    if path.is_dir():
        for rel in (
            Path("resources/bin/language_server.exe"),
            Path("resources/bin/language_server"),
            Path("language_server.exe"),
            Path("language_server"),
        ):
            p = path / rel
            if p.is_file():
                return p
    raise FileNotFoundError(f"language_server target not found under: {path}")


def pe_machine(data: bytes) -> int:
    if data[:2] != b"MZ":
        raise RuntimeError("not a PE executable")
    pe_off = struct.unpack_from("<I", data, 0x3C)[0]
    if data[pe_off : pe_off + 4] != b"PE\0\0":
        raise RuntimeError("invalid PE header")
    return struct.unpack_from("<H", data, pe_off + 4)[0]


def read_version(server: Path) -> str | None:
    cur = server.parent
    for _ in range(8):
        asar = cur / "app.asar"
        if asar.is_file():
            break
        cur = cur.parent
    else:
        return None
    try:
        import json

        with open(asar, "rb") as f:
            _, header_size, _, json_size = struct.unpack("<IIII", f.read(16))
            header = json.loads(f.read(json_size).decode("utf-8"))
            pkg = header["files"]["package.json"]
            f.seek(header_size + int(pkg["offset"]))
            return json.loads(f.read(pkg["size"]).decode("utf-8")).get("version")
    except Exception:
        return None


def detect(data: bytes | mmap.mmap) -> tuple[str, int | None, Gate | None]:
    for gate in GATES:
        try:
            found = gate.find(data)
        except RuntimeError as e:
            raise RuntimeError(str(e)) from e
        if found is not None:
            state, off = found
            return state, off, gate
    return "unknown", None, None


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument(
        "target",
        nargs="?",
        default=r"D:\agv_fd\antigravity",
        help="language_server.exe or Antigravity installation folder",
    )
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args()

    target = find_target(Path(args.target))
    size = target.stat().st_size
    version = read_version(target)
    print(f"Target : {target}")
    print(f"Size   : {size}")
    if version:
        print(f"Version: {version}")

    # Quick architecture sanity check without loading all 239MB twice.
    with open(target, "rb") as f:
        head = f.read(0x1000)
    machine = pe_machine(head)
    print(f"Machine: 0x{machine:04x} ({'x64' if machine == 0x8664 else 'other'})")
    if machine != 0x8664:
        print("Only x64 layout is provided in this fix script.", file=sys.stderr)
        return 2

    with open(target, "rb") as f:
        mm = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
        try:
            state, off, gate = detect(mm)
        finally:
            mm.close()

    if state == "patched":
        print(f"Status : already patched ({gate.name}) at file 0x{off:x}")
        return 0
    if state != "unpatched" or off is None or gate is None:
        print("Status : gate signature not found (unsupported build)")
        return 1

    print(f"Status : unpatched")
    print(f"Gate   : {gate.name}")
    print(f"Offset : file 0x{off:x}")
    print(f"Before : {argv_bytes(off, target)}")

    if args.dry_run:
        print("Dry run: no changes written.")
        return 0

    bak = Path(str(target) + ".agybak")
    if bak.exists() and bak.stat().st_size == size:
        if file_equal(target, bak):
            print(f"Backup : existing {bak}")
        else:
            print(f"Backup : stale, refreshing {bak}")
            shutil.copy2(target, bak)
    else:
        print(f"Backup : creating {bak}")
        shutil.copy2(target, bak)

    # Verify original bytes right before writing.
    with open(target, "rb") as f:
        f.seek(off)
        orig = f.read(len(FIX))
    if orig != b"\x80\x78\x08\x00\x74" + orig[5:6]:
        raise RuntimeError(f"unexpected bytes before patch: {orig.hex()}")

    with open(target, "r+b") as f:
        f.seek(off)
        f.write(FIX)
        f.flush()
        os.fsync(f.fileno())

    # Verify result by re-detecting.
    with open(target, "rb") as f:
        mm = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
        try:
            state2, off2, gate2 = detect(mm)
            before_after = bytes(mm[off : off + 24])
        finally:
            mm.close()
    if state2 != "patched" or gate2 is None:
        raise RuntimeError("verification failed after write")

    print(f"After  : {before_after.hex()}")
    print(f"Result : PATCH COMPLETE ({gate2.name}) at file 0x{off2:x}")
    print("Restart Antigravity for the change to take effect.")
    return 0


def file_equal(a: Path, b: Path) -> bool:
    with open(a, "rb") as fa, open(b, "rb") as fb:
        while True:
            ca = fa.read(1024 * 1024)
            cb = fb.read(1024 * 1024)
            if ca != cb:
                return False
            if not ca:
                return True


def argv_bytes(off: int, target: Path) -> str:
    with open(target, "rb") as f:
        f.seek(off)
        return f.read(24).hex()


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        raise SystemExit(1)
