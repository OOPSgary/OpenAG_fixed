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

and supports both the old and the new x64 code layout. When no path is given
it auto-detects Antigravity using the same discovery rules as the old patcher
(PATH, registry uninstall entries, LOCALAPPDATA/Program Files/Scoop, etc.).
"""
from __future__ import annotations

import argparse
import glob
import json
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


# ---------------------------------------------------------------------------
# Auto-detection (same rules as the old OpenAG patcher manager/discovery.py)
# ---------------------------------------------------------------------------

def clean_path(raw_path: str) -> str:
    return raw_path.strip().strip('"').strip("'")


def dedup_newest(paths: list[str]) -> list[str]:
    existing = {p for p in paths if p and os.path.exists(p)}
    out: list[str] = []
    seen: set[str] = set()
    for p in sorted(existing, key=lambda x: os.path.getmtime(x), reverse=True):
        key = os.path.normcase(os.path.realpath(p))
        if key in seen:
            continue
        seen.add(key)
        out.append(p)
    return out


def win_candidate_roots() -> list[str]:
    out: list[str] = []
    for var in ("LOCALAPPDATA", "PROGRAMFILES", "PROGRAMFILES(X86)", "ProgramData", "APPDATA"):
        p = os.environ.get(var)
        if p:
            out.append(os.path.join(p, "Programs"))
            out.append(p)
    up = os.environ.get("USERPROFILE", "")
    if up:
        out.append(os.path.join(up, "scoop", "apps"))
    scoop = os.environ.get("SCOOP", "")
    if scoop:
        out.append(os.path.join(scoop, "apps"))
    try:
        import winreg

        hives = [winreg.HKEY_CURRENT_USER, winreg.HKEY_LOCAL_MACHINE]
        subkeys = [
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
            r"SOFTWARE\Wow6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
        ]
        for hive in hives:
            for subkey in subkeys:
                try:
                    with winreg.OpenKey(hive, subkey) as key:
                        info_key = winreg.QueryInfoKey(key)
                    for i in range(info_key[0]):
                        try:
                            name = winreg.EnumKey(key, i)
                            with winreg.OpenKey(key, name) as sub:
                                try:
                                    disp, _ = winreg.QueryValueEx(sub, "DisplayName")
                                except OSError:
                                    continue
                                if disp and "antigravity" in str(disp).lower():
                                    try:
                                        loc, _ = winreg.QueryValueEx(sub, "InstallLocation")
                                    except OSError:
                                        continue
                                    if loc:
                                        out.append(loc)
                        except OSError:
                            continue
                except OSError:
                    continue
    except ImportError:
        pass
    return [p for p in out if p and os.path.isdir(p)]


def posix_candidate_roots() -> list[str]:
    home = os.path.expanduser("~")
    if os.environ.get("SUDO_USER"):
        try:
            import pwd

            home = pwd.getpwnam(os.environ["SUDO_USER"]).pw_dir
        except Exception:
            pass
    out = ["/opt", "/usr/share", "/usr/lib", "/usr/local/share", "/usr/local/lib"]
    if sys.platform == "darwin":
        out.append("/Applications")
        if home:
            out.append(os.path.join(home, "Applications"))
    else:
        out.append(os.path.expanduser("~/Applications"))
    if home:
        out.append(os.path.join(home, ".local/share"))
    else:
        out.append(os.path.expanduser("~/.local/share"))
    return [p for p in out if p and os.path.isdir(p)]


def find_manager_binary() -> Path | None:
    rel = os.path.join(
        "resources", "bin", "language_server" + (".exe" if os.name == "nt" else "")
    )
    w = shutil.which("language_server")
    if w:
        return Path(w)

    cands: list[str] = []
    if os.name == "nt":
        for root in win_candidate_roots():
            cands += glob.glob(os.path.join(root, "*ntigravity*", rel))
            cands += glob.glob(os.path.join(root, "*ntigravity*", "*", rel))
            direct = os.path.join(root, rel)
            if os.path.isfile(direct):
                cands.append(direct)
    else:
        for root in posix_candidate_roots():
            cands += glob.glob(os.path.join(root, "*ntigravity*", rel))
            cands += glob.glob(os.path.join(root, "*ntigravity*", "*", rel))
            if sys.platform == "darwin":
                cands += glob.glob(
                    os.path.join(root, "*ntigravity*.app", "Contents", "Resources", "bin", "language_server")
                )
                cands += glob.glob(
                    os.path.join(root, "*ntigravity*.app", "Contents", "resources", "bin", "language_server")
                )
            direct = os.path.join(root, rel)
            if os.path.isfile(direct):
                cands.append(direct)

    deduped = dedup_newest(cands)
    return Path(deduped[0]) if deduped else None


def find_target(path: str | Path | None) -> Path:
    if path is None:
        detected = find_manager_binary()
        if detected is None:
            raise FileNotFoundError(
                "Antigravity language_server not found automatically; "
                "pass the Antigravity installation folder or language_server path"
            )
        print(f"Auto-detected Antigravity: {detected}")
        return detected

    p = Path(path)
    if p.is_file():
        return p
    if p.is_dir():
        for rel in (
            Path("resources/bin/language_server.exe"),
            Path("resources/bin/language_server"),
            Path("language_server.exe"),
            Path("language_server"),
        ):
            q = p / rel
            if q.is_file():
                return q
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


def file_equal(a: Path, b: Path) -> bool:
    with open(a, "rb") as fa, open(b, "rb") as fb:
        while True:
            ca = fa.read(1024 * 1024)
            cb = fb.read(1024 * 1024)
            if ca != cb:
                return False
            if not ca:
                return True


def hexdump_at(off: int, target: Path, n: int = 24) -> str:
    with open(target, "rb") as f:
        f.seek(off)
        return f.read(n).hex()


def main() -> int:
    ap = argparse.ArgumentParser(
        description="Fix/patch Antigravity 2.0 language_server.exe (auto-detects install path if omitted)"
    )
    ap.add_argument(
        "target",
        nargs="?",
        default=None,
        help="optional language_server.exe or Antigravity installation folder",
    )
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args()

    target = find_target(args.target)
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

    print("Status : unpatched")
    print(f"Gate   : {gate.name}")
    print(f"Offset : file 0x{off:x}")
    print(f"Before : {hexdump_at(off, target)}")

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
    if orig[:5] != b"\x80\x78\x08\x00\x74":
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
            after_bytes = bytes(mm[off : off + 24])
        finally:
            mm.close()
    if state2 != "patched" or gate2 is None:
        raise RuntimeError("verification failed after write")

    print(f"After  : {after_bytes.hex()}")
    print(f"Result : PATCH COMPLETE ({gate2.name}) at file 0x{off2:x}")
    print("Restart Antigravity for the change to take effect.")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        raise SystemExit(1)
