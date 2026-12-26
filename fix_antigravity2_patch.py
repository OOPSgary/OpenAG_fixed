#!/usr/bin/env python3
"""Fix OpenAG-style Antigravity 2.0 language_server patch for newer builds.

OpenAG 1.3.8's x64 signature expects:
    cmp byte [rax+8],0 ; je short ; mov r,[rsp+disp8] ; mov [rax+0x60],r

Antigravity 2.41.3's language_server.exe changed the token copy to a disp32
load (mov rdx,[rsp+0x88]) and also writes [rax+0x68], so that signature no
longer matches. Antigravity 2.43.1 moved the second arg from [rsp+0x88] to
[rsp+0x98] (and the other one to [rsp+0xa0]), so the offsets are matched as
wildcards in the newest gate.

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
        "x64 2.41.3 (disp32)",
        rb"\x80\x78\x08\x00\x74.\x48\x8b\x94\x24\x88\x00\x00\x00\x48\x89\x50\x60",
        rb"\xc6\x40\x08\x01\x90\x90\x48\x8b\x94\x24\x88\x00\x00\x00\x48\x89\x50\x60",
    ),
    # Antigravity 2.43.1+ layout: two disp32 stack loads, copied to
    # [rax+0x60] and [rax+0x68].
    Gate(
        "x64 2.43.1+ (disp32, +0x60/+0x68)",
        rb"\x80\x78\x08\x00\x74.\x48\x8b\x94\x24....\x48\x89\x50\x60\x48\x8b\x94\x24....\x48\x89\x50\x68",
        rb"\xc6\x40\x08\x01\x90\x90\x48\x8b\x94\x24....\x48\x89\x50\x60\x48\x8b\x94\x24....\x48\x89\x50\x68",
    ),
]


# ---------------------------------------------------------------------------
# Version-agnostic discovery: locate the Go function by name via gopclntab and
# scan its machine code for the semantic gate (register/stack-offset agnostic).
# This is what the original OpenAG patcher does; the static GATES above remain
# as a fallback.
# ---------------------------------------------------------------------------

_PCLNTAB_MAGIC_X64 = b"\xf1\xff\xff\xff\x00\x00\x01\x08"
_VALIDATOR_SYMBOL = b"authclient.(*PersonalAuthValidator).Validate"
_X64_BASE_REGS = (0, 1, 2, 3, 6, 7, 8, 9, 10, 11, 14, 15)


def _pe_sections(data: bytes | mmap.mmap) -> list[tuple[int, int, int, int, int]]:
    pe_off = struct.unpack_from("<I", data, 0x3C)[0]
    if data[pe_off : pe_off + 4] != b"PE\0\0":
        return []
    nsec = struct.unpack_from("<H", data, pe_off + 6)[0]
    opt_size = struct.unpack_from("<H", data, pe_off + 20)[0]
    sec_off = pe_off + 24 + opt_size
    out: list[tuple[int, int, int, int, int]] = []
    for i in range(nsec):
        o = sec_off + i * 40
        vsize, va, raw_size, raw = struct.unpack_from("<IIII", data, o + 8)
        chars = struct.unpack_from("<I", data, o + 36)[0]
        out.append((va, vsize, raw, raw_size, chars))
    return out


def _go_function_range(
    data: bytes | mmap.mmap, symbol: bytes
) -> tuple[int, int] | None:
    """Find a Go function's executable file range via gopclntab (Go 1.18+)."""
    n = len(data)
    pos = 0
    while True:
        idx = data.find(_PCLNTAB_MAGIC_X64, pos)
        if idx == -1 or idx + 72 > n:
            return None
        pos = idx + 8
        try:
            (
                nfunc,
                _nfiles,
                text_start,
                fn_off,
                cu_off,
                file_off,
                pctab_off,
                pcln_off,
            ) = struct.unpack_from("<QQQQQQQQ", data, idx + 8)
        except struct.error:
            continue
        if not (1 <= nfunc <= 10_000_000):
            continue
        if not (0x48 <= fn_off < cu_off <= file_off <= pctab_off <= pcln_off):
            continue
        ftab = idx + pcln_off
        ftab_end = ftab + (nfunc + 1) * 8
        if ftab_end > n:
            continue
        first = struct.unpack_from("<I", data, ftab)[0]
        last = struct.unpack_from("<I", data, ftab + (nfunc - 1) * 8)[0]
        end = struct.unpack_from("<I", data, ftab + nfunc * 8)[0]
        if not (first <= last < end):
            continue

        secs = _pe_sections(data)
        text_base: int | None = None
        if text_start:
            for sva, vsize, raw, raw_size, _ in secs:
                if sva <= text_start < sva + max(vsize, raw_size):
                    text_base = raw + (text_start - sva)
                    break
        if text_base is None:
            for sva, vsize, raw, raw_size, chars in secs:
                if chars & 0x20000000:  # IMAGE_SCN_MEM_EXECUTE
                    text_base = raw
                    break
        if text_base is None:
            return None

        fn_start = idx + fn_off
        fn_end = idx + cu_off
        needle = symbol + b"\0"
        target_offs: set[int] = set()
        search = fn_start
        while True:
            hit = data.find(needle, search, fn_end)
            if hit == -1:
                break
            if hit == fn_start or data[hit - 1] == 0x2F:  # start or '/'
                ns = data.rfind(b"\0", fn_start, hit)
                name_start = ns + 1 if ns != -1 else fn_start
                target_offs.add(name_start - fn_start)
            search = hit + 1
        if not target_offs:
            return None

        matches: list[tuple[int, int]] = []
        for base in (ftab, idx):
            for i in range(nfunc):
                entry_off, func_off = struct.unpack_from("<II", data, ftab + i * 8)
                fpos = base + func_off
                if fpos + 8 > n:
                    continue
                name_off = struct.unpack_from("<i", data, fpos + 4)[0]
                if name_off in target_offs:
                    next_off = struct.unpack_from("<I", data, ftab + (i + 1) * 8)[0]
                    matches.append((text_base + entry_off, text_base + next_off))
            if matches:
                break
        if len(matches) != 1:
            return None
        fs, fe = matches[0]
        if fs >= fe or fe > n:
            return None
        return fs, fe


def _read_x64_jcc(
    buf: bytes, pos: int, short_op: int, near_op2: int
) -> tuple[int, int] | None:
    if pos + 2 <= len(buf) and buf[pos] == short_op:
        rel = struct.unpack_from("<b", buf, pos + 1)[0]
        return pos + 2, pos + 2 + rel
    if pos + 6 <= len(buf) and buf[pos] == 0x0F and buf[pos + 1] == near_op2:
        rel = struct.unpack_from("<i", buf, pos + 2)[0]
        return pos + 6, pos + 6 + rel
    return None


def _match_x64_token_attach(code: bytes, pos: int, base_reg: int) -> int | None:
    """Match mov tmp,[rsp+disp] ; mov [base_reg+0x60],tmp and return end offset."""
    limit = len(code)
    if pos + 8 > limit:
        return None
    rex = code[pos]
    if rex not in (0x48, 0x4C) or code[pos + 1] != 0x8B:
        return None
    modrm = code[pos + 2]
    mod = modrm >> 6
    if mod == 3 or (modrm & 7) != 4 or code[pos + 3] != 0x24:  # SIB [rsp]
        return None
    disp_len = 0 if mod == 0 else (1 if mod == 1 else 4)
    tmp_reg = ((modrm >> 3) & 7) + (8 if rex == 0x4C else 0)
    store_pos = pos + 4 + disp_len
    if store_pos + 4 > limit:
        return None
    store_rex = 0x48 | (4 if tmp_reg >= 8 else 0) | (1 if base_reg >= 8 else 0)
    store_modrm = 0x40 | ((tmp_reg & 7) << 3) | (base_reg & 7)
    if code[store_pos : store_pos + 4] != bytes((store_rex, 0x89, store_modrm, 0x60)):
        return None
    return store_pos + 4


def _scan_validator_x64_code(
    code: bytes, func_start: int
) -> tuple[str, int, bytes] | None:
    """Locate the Validate gate (x64, register & stack-offset agnostic).

    Matches: cmp byte[reg+8],0 ; je skip ; mov tmp,[rsp+disp] ; mov [reg+0x60],tmp
    -> mov byte[reg+8],1 ; nop*jump_len (forces hasValidAuth=true).
    """
    matches: list[tuple[str, int, bytes]] = []
    limit = len(code)
    for pos in range(limit - 12):
        if code[pos] == 0x41 and pos + 5 <= limit and code[pos + 1] in (0x80, 0xC6):
            op = code[pos + 1]
            modrm = code[pos + 2]
            imm_off = pos + 3
            prefix_len = 5
            reg_hi = 8
        elif code[pos] in (0x80, 0xC6) and pos + 4 <= limit:
            op = code[pos]
            modrm = code[pos + 1]
            imm_off = pos + 2
            prefix_len = 4
            reg_hi = 0
        else:
            continue
        low = modrm & 7
        reg = low + reg_hi
        if reg not in _X64_BASE_REGS:
            continue
        if op == 0x80 and (modrm & 0xF8) == 0x78 and code[imm_off : imm_off + 2] == b"\x08\x00":
            je = _read_x64_jcc(code, pos + prefix_len, 0x74, 0x84)
            if je is None:
                continue
            after_jcc, je_target = je
            after_store = _match_x64_token_attach(code, after_jcc, reg)
            if after_store is None or not (after_store <= je_target < limit):
                continue
            jump_len = after_jcc - (pos + prefix_len)
            mov_head = (
                bytes((0x41, 0xC6, 0x40 | low, 0x08, 0x01))
                if reg_hi
                else bytes((0xC6, 0x40 | low, 0x08, 0x01))
            )
            matches.append(("unpatched", func_start + pos, mov_head + b"\x90" * jump_len))
        elif op == 0xC6 and (modrm & 0xF8) == 0x40 and code[imm_off : imm_off + 2] == b"\x08\x01":
            for jump_len in (2, 6):
                after_nops = pos + prefix_len + jump_len
                if code[pos + prefix_len : after_nops] != b"\x90" * jump_len:
                    continue
                if _match_x64_token_attach(code, after_nops, reg) is not None:
                    matches.append(
                        ("patched", func_start + pos, bytes(code[pos:after_nops]))
                    )
                    break
    if not matches:
        return None
    if len(matches) > 1:
        raise RuntimeError(
            "gate signature is not unique for Go validator scan; refusing to patch"
        )
    return matches[0]


def resolve_go_gate(
    data: bytes | mmap.mmap,
) -> tuple[str, int, str, bytes] | None:
    """Symbol-scoped, version-agnostic gate resolution."""
    rng = _go_function_range(data, _VALIDATOR_SYMBOL)
    if rng is None:
        return None
    func_start, func_end = rng
    res = _scan_validator_x64_code(bytes(data[func_start:func_end]), func_start)
    if res is None:
        return None
    state, off, fix = res
    desc = "Go symbol scan: authclient.(*PersonalAuthValidator).Validate"
    return state, off, desc, fix


# ---------------------------------------------------------------------------
# CLI eligibility-screen gate: backend.(*ServerBackend).handleAuthResult.func1
# (only present in agy.exe; neutralizes the local "Eligibility Check" screen)
# ---------------------------------------------------------------------------

_CLI_HANDLE_AUTH_SYMBOL = b"backend.(*ServerBackend).handleAuthResult.func1"
_CLI_INELIGIBLE_SYMBOL = b"backend.IneligibilityFromResult"

_X64_NOPS = (
    b"\x66\x0f\x1f\x84\x00\x00\x00\x00\x00",
    b"\x0f\x1f\x84\x00\x00\x00\x00\x00",
    b"\x0f\x1f\x80\x00\x00\x00\x00",
    b"\x66\x0f\x1f\x44\x00\x00",
    b"\x0f\x1f\x44\x00\x00",
    b"\x0f\x1f\x40\x00",
    b"\x0f\x1f\x00",
    b"\x66\x90",
    b"\x90",
)


def _skip_x64_nops(buf: bytes, pos: int, max_bytes: int = 16) -> int:
    limit = min(len(buf), pos + max_bytes)
    while pos < limit:
        for nop in _X64_NOPS:
            if pos + len(nop) <= limit and buf[pos : pos + len(nop)] == nop:
                pos += len(nop)
                break
        else:
            break
    return pos


def _scan_cli_x64_code(
    code: bytes, func_start: int, inelig_off: int
) -> tuple[str, int, bytes] | None:
    """Locate the CLI eligibility gate inside handleAuthResult.func1 (x64).

    Matches: test reg,reg ; je eligible ; (cmp byte[reg+8],0 | test reg,reg ; nop*) ;
    jne eligible ; [mov rax,reg] ; [nop*] ; call IneligibilityFromResult.
    """
    matches: list[tuple[str, int, bytes]] = []
    limit = len(code)
    for pos in range(limit - 12):
        rex = code[pos]
        if rex not in (0x48, 0x4D) or code[pos + 1] != 0x85:
            continue
        modrm = code[pos + 2]
        if (modrm & 0xC0) != 0xC0:
            continue
        low = modrm & 7
        if ((modrm >> 3) & 7) != low:
            continue
        reg = low + (8 if rex == 0x4D else 0)
        if reg not in _X64_BASE_REGS:
            continue
        je = _read_x64_jcc(code, pos + 3, 0x74, 0x84)
        if je is None:
            continue
        cmp_pos, je_target = je
        if reg < 8:
            cmp_bytes = bytes((0x80, 0x78 | reg, 0x08, 0x00))
            fix_bytes = bytes((0x48, 0x85, modrm, 0x90))
            mov_to_rax = b"" if reg == 0 else bytes((0x48, 0x89, 0xC0 | (reg << 3)))
        else:
            cmp_bytes = bytes((0x41, 0x80, 0x78 | low, 0x08, 0x00))
            fix_bytes = bytes((0x4D, 0x85, modrm, 0x90, 0x90))
            mov_to_rax = bytes((0x4C, 0x89, 0xC0 | (low << 3)))
        flag_slice = code[cmp_pos : cmp_pos + len(cmp_bytes)]
        if flag_slice == cmp_bytes:
            state = "unpatched"
        elif flag_slice == fix_bytes:
            state = "patched"
        else:
            continue
        jne = _read_x64_jcc(code, cmp_pos + len(cmp_bytes), 0x75, 0x85)
        if jne is None:
            continue
        after_jne, jne_target = jne
        if jne_target != je_target or not (after_jne < je_target < limit):
            continue
        p = after_jne
        if mov_to_rax:
            if code[p : p + len(mov_to_rax)] != mov_to_rax:
                continue
            p += len(mov_to_rax)
        p = _skip_x64_nops(code, p)
        if p + 5 > limit or code[p] != 0xE8:
            continue
        call_rel = struct.unpack_from("<i", code, p + 1)[0]
        if func_start + p + 5 + call_rel != inelig_off:
            continue
        matches.append((state, func_start + cmp_pos, fix_bytes))
    if not matches:
        return None
    if len(matches) > 1:
        raise RuntimeError(
            "CLI eligibility gate is not unique; refusing to patch"
        )
    return matches[0]


def resolve_cli_gate(
    data: bytes | mmap.mmap,
) -> tuple[str, str, int, bytes] | None:
    rng = _go_function_range(data, _CLI_HANDLE_AUTH_SYMBOL)
    if rng is None:
        return None
    inelig = _go_function_range(data, _CLI_INELIGIBLE_SYMBOL)
    if inelig is None:
        return None
    func_start, func_end = rng
    res = _scan_cli_x64_code(bytes(data[func_start:func_end]), func_start, inelig[0])
    if res is None:
        return None
    state, off, fix = res
    desc = "Go symbol scan: backend.(*ServerBackend).handleAuthResult.func1"
    return desc, state, off, fix


def resolve_validate_gate(
    data: bytes | mmap.mmap,
) -> tuple[str, str, int, bytes] | None:
    """Resolve PersonalAuthValidator.Validate gate (generic scan, static fallback)."""
    res = resolve_go_gate(data)
    if res is not None:
        state, off, desc, fix = res
        return desc, state, off, fix
    for gate in GATES:
        found = gate.find(data)
        if found is not None:
            state, off = found
            return gate.name, state, off, FIX
    return None


def detect(data: bytes | mmap.mmap) -> list[tuple[str, str, int, bytes]]:
    """Return all applicable gates as [(desc, state, offset, fix_bytes)]."""
    gates: list[tuple[str, str, int, bytes]] = []
    validate = resolve_validate_gate(data)
    if validate is not None:
        gates.append(validate)
    cli = resolve_cli_gate(data)
    if cli is not None:
        gates.append(cli)
    return gates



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


def find_cli_binaries() -> list[Path]:
    """Locate Antigravity CLI / extension binaries (agy / agy.exe)."""
    name = "agy" + (".exe" if os.name == "nt" else "")
    home = os.path.expanduser("~")
    cands: list[str] = [os.path.join(home, ".gemini", "bin", name)]
    if os.name == "nt":
        for var in ("LOCALAPPDATA", "APPDATA"):
            base = os.environ.get(var)
            if base:
                cands.append(os.path.join(base, "agy", "bin", name))
                cands.append(os.path.join(base, "Programs", "agy", "bin", name))
    else:
        cands.append(os.path.join(home, ".local", "share", "agy", "bin", name))
    w = shutil.which("agy")
    if w:
        cands.append(w)
    existing = [p for p in cands if os.path.isfile(p)]
    out: list[Path] = []
    seen: set[str] = set()
    for p in sorted(existing, key=lambda x: os.path.getmtime(x), reverse=True):
        key = os.path.normcase(os.path.realpath(p))
        if key in seen:
            continue
        seen.add(key)
        out.append(Path(p))
    return out


def _kind_of(target: Path) -> str:
    name = target.name.lower()
    if "language_server" in name:
        return "Antigravity app (language_server)"
    if "agy" in name:
        return "Antigravity CLI (agy)"
    return "target"


def find_targets(path: str | Path | None) -> list[tuple[Path, str]]:
    """Return [(path, kind)] to patch. With no path, auto-detect both the
    desktop app's language_server and the CLI's agy.exe."""
    if path is None:
        out: list[tuple[Path, str]] = []
        seen: set[str] = set()
        detected = find_manager_binary()
        if detected is not None:
            print(f"Auto-detected Antigravity app: {detected}")
            out.append((detected, "Antigravity app (language_server)"))
            seen.add(os.path.normcase(os.path.realpath(detected)))
        for cli in find_cli_binaries():
            key = os.path.normcase(os.path.realpath(cli))
            if key in seen:
                continue
            seen.add(key)
            print(f"Auto-detected Antigravity CLI: {cli}")
            out.append((cli, "Antigravity CLI (agy)"))
        if not out:
            raise FileNotFoundError(
                "Antigravity language_server / agy.exe not found automatically; "
                "pass the Antigravity installation folder, language_server path or agy.exe path"
            )
        return out

    p = Path(path)
    if p.is_file():
        return [(p, _kind_of(p))]
    if p.is_dir():
        found: list[tuple[Path, str]] = []
        for rel in (
            Path("resources/bin/language_server.exe"),
            Path("resources/bin/language_server"),
            Path("language_server.exe"),
            Path("language_server"),
        ):
            q = p / rel
            if q.is_file():
                found.append((q, "Antigravity app (language_server)"))
                break
        for rel in (Path("agy") + (".exe" if os.name == "nt" else ""), Path("bin") / ("agy" + (".exe" if os.name == "nt" else ""))):
            q = p / rel
            if q.is_file():
                found.append((q, "Antigravity CLI (agy)"))
                break
        if found:
            return found
    raise FileNotFoundError(f"Antigravity target not found under: {path}")


def pe_machine(data: bytes) -> int:
    if data[:2] != b"MZ":
        raise RuntimeError("not a PE executable")
    pe_off = struct.unpack_from("<I", data, 0x3C)[0]
    if data[pe_off : pe_off + 4] != b"PE\0\0":
        raise RuntimeError("invalid PE header")
    return struct.unpack_from("<H", data, pe_off + 4)[0]


def read_version(server: Path) -> str | None:
    meta = server.parent / "agy.version.json"
    if meta.is_file():
        try:
            return "agy " + str(json.loads(meta.read_text(encoding="utf-8")).get("version", "?"))
        except Exception:
            pass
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


def patch_one(target: Path, dry_run: bool) -> int:
    size = target.stat().st_size
    version = read_version(target)
    print(f"Target : {target}")
    print(f"Size   : {size}")
    if version:
        print(f"Version: {version}")

    # Quick architecture sanity check without loading the whole binary twice.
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
            gates = detect(mm)
            origs = [
                bytes(mm[off : off + len(fix)])
                for desc, state, off, fix in gates
                if state == "unpatched"
            ]
        finally:
            mm.close()

    if not gates:
        print("Status : gate signature not found (unsupported build)")
        return 1

    if all(g[1] == "patched" for g in gates):
        print("Status : already patched")
        for desc, state, off, fix in gates:
            print(f"Gate   : {desc} at file 0x{off:x}")
        return 0

    any_patched = any(g[1] == "patched" for g in gates)
    print("Status : " + ("partially patched" if any_patched else "unpatched"))
    for desc, state, off, fix in gates:
        print(f"Gate   : {desc} -> {state} at file 0x{off:x}")
        if state == "unpatched":
            print(f"Before : {hexdump_at(off, target)}")

    if dry_run:
        print("Dry run: no changes written.")
        return 0

    # Fail before creating a backup if the binary is in use.
    try:
        with open(target, "r+b"):
            pass
    except PermissionError as exc:
        raise RuntimeError(
            f"target is in use; close Antigravity / language_server / agy first: {target}"
        ) from exc

    bak = Path(str(target) + ".agybak")
    if bak.exists() and bak.stat().st_size == size:
        print(f"Backup : existing {bak}")
    else:
        print(f"Backup : creating {bak}")
        shutil.copy2(target, bak)

    unpatched = [g for g in gates if g[1] == "unpatched"]

    # Verify original bytes right before writing each gate.
    with open(target, "rb") as f:
        for (desc, state, off, fix), orig in zip(unpatched, origs):
            f.seek(off)
            cur = f.read(len(fix))
            if cur != orig:
                raise RuntimeError(f"unexpected bytes before patch ({desc}): {cur.hex()}")

    with open(target, "r+b") as f:
        for desc, state, off, fix in unpatched:
            f.seek(off)
            f.write(fix)
        f.flush()
        os.fsync(f.fileno())

    # Verify result by re-detecting.
    with open(target, "rb") as f:
        mm = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
        try:
            gates2 = detect(mm)
            after = (
                bytes(mm[gates2[0][2] : gates2[0][2] + 24]) if gates2 else b""
            )
        finally:
            mm.close()
    if len(gates2) != len(gates) or not all(g[1] == "patched" for g in gates2):
        raise RuntimeError("verification failed after write")

    print(f"After  : {after.hex()}")
    print("Result : PATCH COMPLETE")
    for desc, state, off, fix in gates2:
        print(f"  - {desc} at file 0x{off:x}")
    print("Restart Antigravity / CLI session for the change to take effect.")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(
        description=(
            "Patch Antigravity app language_server.exe and/or CLI agy.exe "
            "(auto-detects installed locations if no target is given)"
        )
    )
    ap.add_argument(
        "target",
        nargs="?",
        default=None,
        help="optional language_server.exe, agy.exe, or Antigravity installation folder",
    )
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args()

    targets = find_targets(args.target)
    rc = 0
    for i, (target, kind) in enumerate(targets):
        if i:
            print()
        print(f"[{kind}]")
        try:
            res = patch_one(target, args.dry_run)
        except Exception as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            res = 1
        if res:
            rc = res
    return rc


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        raise SystemExit(1)
