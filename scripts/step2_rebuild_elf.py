#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Step 2 [Semi-Universal]: Scan dumped pre-init SOs and rebuild standard Android ARM64 ELF libraries.

Capabilities:
  - scan    : Auto-detect .init_array candidate spans, FairGuard-hooked GOT entries, and stale .bss heap ptrs.
  - rebuild : Reconstruct clean libunity.so & libil2cpp.so from a relative-path JSON profile (e.g. configs/profile.6.0.1.json).
"""

import argparse
import json
import os
import struct
from pathlib import Path

from .common import resolve_path


def elf_hash(name_bytes: bytes) -> int:
    h = 0
    for b in name_bytes:
        h = ((h << 4) + b) & 0xFFFFFFFF
        g = h & 0xF0000000
        if g:
            h ^= (g >> 24)
        h &= ~g & 0xFFFFFFFF
    return h


def load_sys_syms(maps_path: Path, syslib_dir: Path) -> dict[int, tuple[str, str]]:
    """Map runtime virtual addresses of Android system library exports back to (soname, symbol)."""
    mod_bases: dict[str, int] = {}
    with open(maps_path, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            parts = line.strip().split(None, 5)
            if len(parts) == 6 and parts[5].endswith(".so"):
                fn = parts[5].rsplit("/", 1)[-1]
                s = int(parts[0].split("-")[0], 16)
                if fn not in mod_bases:
                    mod_bases[fn] = s

    addr_to_sym: dict[int, tuple[str, str]] = {}
    for fn in os.listdir(syslib_dir):
        if fn not in mod_bases:
            continue
        base = mod_bases[fn]
        d = (syslib_dir / fn).read_bytes()
        e_shoff = struct.unpack_from("<Q", d, 40)[0]
        e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", d, 58)
        shstr_off, shstr_sz = struct.unpack_from("<QQ", d, e_shoff + e_shstrndx * e_shentsize + 24)
        shstr = d[shstr_off : shstr_off + shstr_sz]
        ds_off = ds_sz = st_off = st_sz = 0
        for i in range(e_shnum):
            off = e_shoff + i * e_shentsize
            sh_name, _, _, _, sh_offset, sh_size = struct.unpack_from("<IIQQQQ", d, off)
            nm = shstr[sh_name : shstr.find(b"\x00", sh_name)]
            if nm == b".dynsym":
                ds_off, ds_sz = sh_offset, sh_size
            elif nm == b".dynstr":
                st_off, st_sz = sh_offset, sh_size
        dstr = d[st_off : st_off + st_sz]
        for o in range(ds_off, ds_off + ds_sz, 24):
            st_name, _, _, st_shndx, st_val, _ = struct.unpack_from("<IBBHQQ", d, o)
            if st_shndx != 0 and st_val != 0 and st_name < len(dstr):
                nm = dstr[st_name : dstr.find(b"\x00", st_name)].decode("utf-8", "replace")
                if nm:
                    addr_to_sym[base + st_val] = (fn, nm)
    return addr_to_sym


def extract_orig_exports(d: bytes) -> list[tuple[str, int, int, int, int, int]]:
    e_phoff = struct.unpack_from("<Q", d, 32)[0]
    e_phentsize, e_phnum = struct.unpack_from("<HH", d, 54)
    dyn_off = dyn_sz = 0
    for i in range(e_phnum):
        pt, _, poff, _, _, pfsz, _, _ = struct.unpack_from("<IIQQQQQQ", d, e_phoff + i * e_phentsize)
        if pt == 2:
            dyn_off, dyn_sz = poff, pfsz
            break
    tags: dict[int, int] = {}
    for o in range(dyn_off, dyn_off + dyn_sz, 16):
        t, v = struct.unpack_from("<qQ", d, o)
        if t == 0:
            break
        tags[t] = v
    strtab = tags[5]
    strsz = tags[10]
    symtab = tags[6]
    dstr = d[strtab : strtab + strsz]
    exps = []
    seen: set[str] = set()
    nsyms = (strtab - symtab) // 24
    for i in range(nsyms):
        st_name, st_info, st_other, st_shndx, st_val, st_size = struct.unpack_from("<IBBHQQ", d, symtab + i * 24)
        if st_shndx != 0 and st_val != 0 and st_name < len(dstr):
            nm = dstr[st_name : dstr.find(b"\x00", st_name)].decode("utf-8", "replace")
            if nm and nm not in seen and ("\x00" not in nm) and all(32 <= ord(c) < 127 for c in nm):
                if not nm.endswith(".so") and nm not in ("tan", "tTracer", "Swappy_version"):
                    exps.append((nm, st_info, st_other, st_shndx, st_val, st_size))
                    seen.add(nm)
    return exps


def rebuild_single_elf(
    in_path: Path,
    out_path: Path,
    own_base: int,
    soname: str,
    data_split_va: int,
    addr_to_sym: dict[int, tuple[str, str]],
    extra_needed: list[str],
    export_overrides: dict[str, int] | None = None,
    drop_exports: set[str] | None = None,
    bss_range: tuple[int, int] | None = None,
    ref_path: Path | None = None,
    clean_bss_range: tuple[int, int] | None = None,
    extra_zero_addrs: list[int] | None = None,
    reloc_ref_path: Path | None = None,
    exec_tail_va: int | None = None,
    got_overrides: dict[int, tuple[str, str]] | None = None,
    init_array: tuple[int, int] | None = None,
) -> None:
    raw = bytearray(in_path.read_bytes())
    ref_raw = ref_path.read_bytes() if ref_path else bytes(raw)
    reloc_raw = reloc_ref_path.read_bytes() if reloc_ref_path else bytes(raw)
    own_end = own_base + len(reloc_raw)
    got_overrides = got_overrides or {}

    if bss_range:
        b_start, b_end = bss_range
        raw[b_start:b_end] = b"\x00" * (b_end - b_start)
        print(f"[{soname}] Zeroed .bss 0x{b_start:X}..0x{b_end:X} ({b_end - b_start} bytes)")

    if clean_bss_range:
        cb_start, cb_end = clean_bss_range
        cleaned = 0
        for off in range(cb_start, cb_end, 8):
            v = struct.unpack_from("<Q", raw, off)[0]
            top = v >> 56
            addr = v & 0x00FFFFFFFFFFFFFF
            if (
                top in (0x00, 0xB4)
                and 0x7000000000 <= addr <= 0x7F00000000
                and (addr & 0xFFFFFFFF) >= 0x10000
                and not (own_base <= addr < own_end)
            ):
                v_ref = struct.unpack_from("<Q", ref_raw, off)[0] if off < len(ref_raw) - 8 else 0
                if v_ref not in addr_to_sym:
                    struct.pack_into("<Q", raw, off, 0)
                    cleaned += 1
        for za in (extra_zero_addrs or []):
            struct.pack_into("<Q", raw, za, 0)
        print(f"[{soname}] Cleaned {cleaned} stale runtime ptrs in 0x{cb_start:X}..0x{cb_end:X}")

    # 1. Extract clean exports
    raw_exports = extract_orig_exports(ref_raw)
    export_overrides = export_overrides or {}
    drop_exports = drop_exports or set()
    bss_names = {"_bss_end__", "__bss_start__", "__bss_end__", "__bss_start", "__end__", "_edata", "_end"}
    exports = []
    for nm, st_info, st_other, st_shndx, st_val, st_size in raw_exports:
        if nm in drop_exports:
            continue
        if nm in export_overrides:
            st_val = export_overrides[nm]
        elif nm not in bss_names and st_val >= data_split_va:
            continue
        exports.append((nm, st_info, st_other, st_shndx, st_val, st_size))
    print(f"[{soname}] Extracted {len(exports)} clean exports")

    # 2. Scan internal R_AARCH64_RELATIVE and external R_AARCH64_GLOB_DAT slots
    e_phoff = struct.unpack_from("<Q", raw, 32)[0]
    e_phentsize, e_phnum = struct.unpack_from("<HH", raw, 54)
    phdrs = [list(struct.unpack_from("<IIQQQQQQ", raw, e_phoff + i * e_phentsize)) for i in range(e_phnum)]

    relatives: list[tuple[int, int]] = []
    ext_relocs: list[tuple[int, str]] = []
    needed_libs = set(extra_needed)

    scan_limit = min(len(raw), len(ref_raw), len(reloc_raw)) - 8
    for off in range(data_split_va, scan_limit, 8):
        v = struct.unpack_from("<Q", raw, off)[0]
        v_ref = struct.unpack_from("<Q", ref_raw, off)[0]
        v_rel = struct.unpack_from("<Q", reloc_raw, off)[0]
        if off in got_overrides:
            lib, sym = got_overrides[off]
            ext_relocs.append((off, sym))
            needed_libs.add(lib)
            struct.pack_into("<Q", raw, off, 0)
        elif v_ref in addr_to_sym:
            lib, sym = addr_to_sym[v_ref]
            ext_relocs.append((off, sym))
            needed_libs.add(lib)
            struct.pack_into("<Q", raw, off, 0)
        elif own_base <= v_rel < own_end:
            rva = v_rel - own_base
            if not reloc_ref_path or v == rva or (v == 0 and exec_tail_va and rva >= exec_tail_va):
                relatives.append((off, rva))
                struct.pack_into("<Q", raw, off, rva)
            elif reloc_ref_path and exec_tail_va and 0x10000 <= v < exec_tail_va:
                relatives.append((off, v))
                struct.pack_into("<Q", raw, off, v)

    print(f"[{soname}] Relocations: {len(relatives)} RELATIVE, {len(ext_relocs)} GLOB_DAT")
    print(f"[{soname}] DT_NEEDED: {sorted(needed_libs)}")

    # 3. Append fresh page-aligned PT_LOAD with PHDR / .dynstr / .dynsym / .hash / .rela.dyn / .dynamic
    new_seg_off = (len(raw) + 0xFFF) & ~0xFFF
    if len(raw) < new_seg_off:
        raw.extend(b"\x00" * (new_seg_off - len(raw)))

    loads = [p for p in phdrs if p[0] == 1]
    p0, p1 = loads[0], loads[1]
    assert data_split_va % 0x1000 == 0, f"data_split_va must be page-aligned: 0x{data_split_va:x}"

    new_phdrs_reserve = 12 * 56
    meta_start = new_seg_off + new_phdrs_reserve

    dynstr = bytearray(b"\x00")
    str_offs: dict[str, int] = {}

    def add_str(s: str) -> int:
        if s in str_offs:
            return str_offs[s]
        o = len(dynstr)
        dynstr.extend(s.encode("utf-8") + b"\x00")
        str_offs[s] = o
        return o

    soname_off = add_str(soname)
    needed_offs = [add_str(lib) for lib in sorted(needed_libs)]

    dynsym = bytearray(24)
    sym_idx_map: dict[str, int] = {}
    for nm, st_info, st_other, st_shndx, st_val, st_size in exports:
        idx = len(dynsym) // 24
        dynsym.extend(struct.pack("<IBBHQQ", add_str(nm), st_info, st_other, st_shndx, st_val, st_size))
        sym_idx_map[nm] = idx

    for nm in sorted(set(sym for _, sym in ext_relocs)):
        if nm in sym_idx_map:
            continue
        idx = len(dynsym) // 24
        dynsym.extend(struct.pack("<IBBHQQ", add_str(nm), 0x12, 0, 0, 0, 0))
        sym_idx_map[nm] = idx

    nsyms = len(dynsym) // 24
    nbucket = max(nsyms | 1, 67)
    buckets = [0] * nbucket
    chains = [0] * nsyms
    for i in range(1, nsyms):
        st_name = struct.unpack_from("<I", dynsym, i * 24)[0]
        nm_bytes = bytes(dynstr[st_name : dynstr.find(b"\x00", st_name)])
        h = elf_hash(nm_bytes) % nbucket
        chains[i] = buckets[h]
        buckets[h] = i
    hash_bytes = struct.pack("<II", nbucket, nsyms) + struct.pack(f"<{nbucket}I", *buckets) + struct.pack(f"<{nsyms}I", *chains)

    rela_bytes = bytearray()
    for off, rva in relatives:
        rela_bytes.extend(struct.pack("<QQq", off, 1027, rva))
    for off, sym in ext_relocs:
        rela_bytes.extend(struct.pack("<QQq", off, (sym_idx_map[sym] << 32) | 1025, 0))

    def align8(x: int) -> int:
        return (x + 7) & ~7

    cur = meta_start
    dynstr_off = cur; cur = align8(cur + len(dynstr))
    dynsym_off = cur; cur = align8(cur + len(dynsym))
    hash_off = cur;   cur = align8(cur + len(hash_bytes))
    rela_off = cur;   cur = align8(cur + len(rela_bytes))
    dyn_off = cur

    dyn_entries = [(1, noff) for noff in needed_offs]
    dyn_entries.extend([
        (14, soname_off),
        (4, hash_off),
        (5, dynstr_off),
        (6, dynsym_off),
        (10, len(dynstr)),
        (11, 24),
        (7, rela_off),
        (8, len(rela_bytes)),
        (9, 24),
    ])
    if init_array:
        dyn_entries.append((25, init_array[0]))
        dyn_entries.append((27, init_array[1]))
    dyn_entries.append((0, 0))
    dyn_bytes = b"".join(struct.pack("<qQ", t, v) for t, v in dyn_entries)

    shdr_off = align8(dyn_off + len(dyn_bytes))
    end_off = shdr_off + 192

    raw.extend(b"\x00" * (end_off - len(raw)))
    raw[dynstr_off : dynstr_off + len(dynstr)] = dynstr
    raw[dynsym_off : dynsym_off + len(dynsym)] = dynsym
    raw[hash_off : hash_off + len(hash_bytes)] = hash_bytes
    raw[rela_off : rela_off + len(rela_bytes)] = rela_bytes
    raw[dyn_off : dyn_off + len(dyn_bytes)] = dyn_bytes

    new_seg_sz = end_off - new_seg_off
    final_phdrs = [
        (6, 4, new_seg_off, new_seg_off, new_seg_off, new_phdrs_reserve, new_phdrs_reserve, 8),
        (1, 5, 0, 0, 0, data_split_va, data_split_va, 0x1000),
    ]
    if exec_tail_va and p0[5] > exec_tail_va:
        final_phdrs.append((1, 6, data_split_va, data_split_va, data_split_va, exec_tail_va - data_split_va, exec_tail_va - data_split_va, 0x1000))
        final_phdrs.append((1, 5, exec_tail_va, exec_tail_va, exec_tail_va, p0[5] - exec_tail_va, p0[5] - exec_tail_va, 0x1000))
    else:
        final_phdrs.append((1, 6, data_split_va, data_split_va, data_split_va, p0[5] - data_split_va, p0[5] - data_split_va, 0x1000))
    if p1[2] + p1[5] <= new_seg_off:
        final_phdrs.append((1, 6, p1[2], p1[3], p1[4], p1[5], p1[6], 0x1000))
    final_phdrs.extend([
        (1, 6, new_seg_off, new_seg_off, new_seg_off, new_seg_sz, new_seg_sz, 0x1000),
        (2, 6, dyn_off, dyn_off, dyn_off, len(dyn_bytes), len(dyn_bytes), 8),
    ])
    for p in phdrs:
        if p[0] in (0x6474E550, 0x6474E551):
            final_phdrs.append(tuple(p))

    for i, p in enumerate(final_phdrs):
        struct.pack_into("<IIQQQQQQ", raw, new_seg_off + i * 56, *p)

    struct.pack_into("<QQ", raw, 32, new_seg_off, shdr_off)
    struct.pack_into("<IIQQQQIIQQ", raw, shdr_off + 64, 0, 3, 0, dynstr_off, dynstr_off, len(dynstr), 0, 0, 1, 0)
    struct.pack_into("<IIQQQQIIQQ", raw, shdr_off + 128, 0, 6, 3, dyn_off, dyn_off, len(dyn_bytes), 1, 0, 8, 16)
    struct.pack_into("<HHHH", raw, 56, len(final_phdrs), 64, 3, 1)

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(raw)
    print(f"[{soname}] Rebuilt -> {out_path} ({len(raw) / 1048576:.2f} MB)")


def scan_dumped_elf(so_path: Path, own_base_hex: str, maps_path: Path | None = None, syslib_dir: Path | None = None) -> None:
    """Scan a dumped pre_*.so to suggest .init_array spans, FairGuard GOT hooks, and .bss stale ptrs."""
    data = so_path.read_bytes()
    e_phoff = struct.unpack_from("<Q", data, 32)[0]
    e_phentsize, e_phnum = struct.unpack_from("<HH", data, 54)
    phdrs = [struct.unpack_from("<IIQQQQQQ", data, e_phoff + i * e_phentsize) for i in range(e_phnum)]
    loads = [p for p in phdrs if p[0] == 1]
    exec_seg = next((p for p in loads if (p[1] & 1)), loads[0])
    exec_start, exec_end = exec_seg[3], exec_seg[3] + exec_seg[5]
    rw_segs = [p for p in loads if (p[1] & 2) and p[2] < len(data) and p[4] > 0x10000]
    if not rw_segs:
        rw_segs = [(1, 6, 0, 0, len(data), len(data))]

    addr_to_sym = load_sys_syms(maps_path, syslib_dir) if (maps_path and syslib_dir) else {}
    own_base = int(own_base_hex, 16)
    own_end = own_base + max(p[3] + p[5] for p in loads)

    init_cands = []
    hook_cands = []
    bss_ptrs = []
    for p in rw_segs:
        vstart, foff, fsz = p[3], p[2], p[4]
        run_start = None
        run_cnt = 0
        limit = min(fsz, len(data) - foff) - 7
        for off in range(0, limit, 8):
            val = struct.unpack_from("<Q", data, foff + off)[0]
            if (own_base + exec_start <= val < own_base + exec_end) and (val % 4 == 0):
                if run_start is None:
                    run_start, run_cnt = vstart + off, 1
                else:
                    run_cnt += 1
            else:
                if run_cnt >= 8:
                    init_cands.append((run_start, run_cnt * 8, run_cnt))
                run_start, run_cnt = None, 0

            if val != 0:
                top = (val >> 48) & 0xFFFF
                raw_addr = val & 0xFFFFFFFFFFFF
                if top in (0x0000, 0x00B4) and 0x5000000000 <= raw_addr <= 0x7FFFFFFFFF:
                    if not (own_base <= raw_addr < own_end) and raw_addr not in addr_to_sym:
                        if top == 0x00B4 or off > (fsz // 2):
                            bss_ptrs.append((vstart + off, val))
                        else:
                            hook_cands.append((vstart + off, val))
        if run_cnt >= 8:
            init_cands.append((run_start, run_cnt * 8, run_cnt))

    print(f"=== ELF Scan: {so_path} ===")
    print(f"Exec VA range: 0x{exec_start:x} .. 0x{exec_end:x}")
    print("Candidate .init_array spans (stop BEFORE .fini_array / __cxa_finalize!):")
    for va, sz, cnt in init_cands[:10]:
        print(f"  start=0x{va:x}  size=0x{sz:x}  ({cnt} ptrs)")
    print(f"Potential hooked GOT slots (non-syslib external ptrs): {len(hook_cands)}")
    for va, val in hook_cands[:20]:
        print(f"  VA 0x{va:x} -> 0x{val:x}")
    if bss_ptrs:
        print(f"Stale runtime/heap ptrs in RW/BSS: {len(bss_ptrs)} (VA 0x{bss_ptrs[0][0]:x} .. 0x{bss_ptrs[-1][0] + 8:x})")


def rebuild_from_profile(profile_path: Path, force: bool = False) -> None:
    cfg = json.loads(profile_path.read_text(encoding="utf-8"))
    maps_path = resolve_path(cfg["maps"])
    syslib_dir = resolve_path(cfg["syslib_dir"])

    outputs = [resolve_path(m["out_so"]) for m in cfg["modules"]]
    if not force and all(p.is_file() for p in outputs) and not maps_path.is_file():
        print(f"[step2:rebuild] Reusing existing rebuilt ELF outputs (maps.txt not present; pass --force to require rebuild).")
        return
    if not maps_path.is_file():
        raise FileNotFoundError(f"Missing maps file: {maps_path} (run Step 1 on device first)")

    addr_to_sym = load_sys_syms(maps_path, syslib_dir)
    for mod in cfg["modules"]:
        got_overrides = {int(k, 16): tuple(v) for k, v in mod.get("got_overrides", {}).items()}
        export_overrides = {
            k: (int(v, 16) if isinstance(v, str) else v)
            for k, v in mod.get("export_overrides", {}).items()
        }
        init_arr = mod.get("init_array")
        if init_arr:
            init_arr = tuple(int(x, 16) if isinstance(x, str) else x for x in init_arr)
        clean_bss = mod.get("clean_bss_range")
        if clean_bss:
            clean_bss = tuple(int(x, 16) if isinstance(x, str) else x for x in clean_bss)

        rebuild_single_elf(
            in_path=resolve_path(mod["in_so"]),
            out_path=resolve_path(mod["out_so"]),
            own_base=int(mod["own_base"], 16) if isinstance(mod["own_base"], str) else mod["own_base"],
            soname=mod["soname"],
            data_split_va=int(mod["data_start_va"], 16) if isinstance(mod["data_start_va"], str) else mod["data_start_va"],
            addr_to_sym=addr_to_sym,
            extra_needed=mod["needed_libs"],
            export_overrides=export_overrides or None,
            drop_exports=set(mod.get("drop_exports", [])),
            ref_path=resolve_path(mod["ref_path"]) if mod.get("ref_path") else None,
            reloc_ref_path=resolve_path(mod["reloc_ref_path"]) if mod.get("reloc_ref_path") else None,
            exec_tail_va=int(mod["exec_tail_va"], 16) if isinstance(mod.get("exec_tail_va"), str) else mod.get("exec_tail_va"),
            clean_bss_range=clean_bss,
            got_overrides=got_overrides or None,
            init_array=init_arr,
        )


def main() -> None:
    p = argparse.ArgumentParser(description="Step 2: Scan dumped pre-init SOs and rebuild clean ARM64 ELFs")
    sub = p.add_subparsers(dest="action", required=True)

    ps = sub.add_parser("scan", help="Auto-scan dumped pre_*.so for .init_array, GOT hooks, .bss range")
    ps.add_argument("--so", required=True)
    ps.add_argument("--own-base", required=True, help="Hex load base from maps.txt")
    ps.add_argument("--maps")
    ps.add_argument("--syslib-dir")

    pr = sub.add_parser("rebuild", help="Rebuild clean libunity.so and libil2cpp.so from JSON profile")
    pr.add_argument("--profile", default="configs/profile.6.0.1.json")
    pr.add_argument("--force", action="store_true")

    args = p.parse_args()
    if args.action == "scan":
        scan_dumped_elf(
            resolve_path(args.so),
            args.own_base,
            maps_path=resolve_path(args.maps) if args.maps else None,
            syslib_dir=resolve_path(args.syslib_dir) if args.syslib_dir else None,
        )
    elif args.action == "rebuild":
        rebuild_from_profile(resolve_path(args.profile), force=args.force)


if __name__ == "__main__":
    main()
