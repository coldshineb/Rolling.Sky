#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Step 1 [On-Device Required]: Extract FairGuard-protected binaries & assets on a rooted ARM64 device.

Why this step cannot be purely static:
  FairGuard encrypts disk copies of libunity.so, libil2cpp.so, and assets/bin/Data/*
  (including global-metadata.dat) using runtime keys unpacked inside libFairGuard.so.
  This step automates the host-side orchestration for:
    1) gen-asset-list  : Read exact byte sizes of assets/bin/Data/* from the original APK.
    2) compile-dumpers : Cross-compile ARM64 C dumpers/injector with Android NDK.
    3) dump-runtime    : Dump runtime libil2cpp.so, global-metadata.dat, maps.txt, and system libs.
    4) dump-assets     : Inject unity_asset_dumper into running original APK to decrypt all assets.
"""

import argparse
import os
import re
import time
import zipfile
from pathlib import Path

from .common import (
    DEFAULT_PACKAGE,
    PROJECT_ROOT,
    adb_cmd,
    ensure_tmp_dir,
    find_adb,
    find_ndk_clang,
    resolve_path,
    run_cmd,
)

CORE_SYSLIBS = [
    "libc.so", "libm.so", "libdl.so", "liblog.so", "libz.so",
    "libandroid.so", "libEGL.so", "libGLESv2.so", "libGLESv3.so",
    "libOpenSLES.so", "libstdc++.so", "libsigchain.so",
]


def generate_asset_list(apk_path: Path, out_list: Path) -> int:
    """Write `<exact_byte_size> <rel_path_under_assets>` for every file in assets/bin/Data/."""
    entries: list[str] = []
    with zipfile.ZipFile(apk_path, "r") as z:
        for info in z.infolist():
            if info.filename.startswith("assets/bin/Data/") and not info.filename.endswith("/"):
                rel = info.filename[len("assets/"):]
                entries.append(f"{info.file_size} {rel}")
    out_list.parent.mkdir(parents=True, exist_ok=True)
    out_list.write_text("\n".join(entries) + "\n", encoding="utf-8", newline="\n")
    print(f"[step1:gen-asset-list] Wrote {len(entries)} entries -> {out_list}")
    return len(entries)


def compile_dumpers(out_bin_dir: Path, ndk_clang: str | None = None) -> dict[str, Path]:
    """Compile ptrace_inject, runtime_mem_dumper, libpreinit_dumper.so, libunity_asset_dumper.so."""
    clang = find_ndk_clang(api_level=24, explicit=ndk_clang)
    src_dir = PROJECT_ROOT / "native" / "dumper"
    out_bin_dir.mkdir(parents=True, exist_ok=True)
    tmp_dir = ensure_tmp_dir()

    targets = {
        "ptrace_inject": (src_dir / "ptrace_inject.c", out_bin_dir / "ptrace_inject", ["-O2"]),
        "runtime_mem_dumper": (src_dir / "runtime_mem_dumper.c", out_bin_dir / "runtime_mem_dumper", ["-O2"]),
        "libpreinit_dumper.so": (src_dir / "preinit_dumper.c", out_bin_dir / "libpreinit_dumper.so", ["-O2", "-shared", "-fPIC", "-pthread"]),
        "libunity_asset_dumper.so": (src_dir / "unity_asset_dumper.c", out_bin_dir / "libunity_asset_dumper.so", ["-O2", "-shared", "-fPIC", "-pthread", "-llog", "-ldl"]),
    }
    built: dict[str, Path] = {}
    for name, (src, out, flags) in targets.items():
        if not src.is_file():
            raise FileNotFoundError(f"Missing dumper source: {src}")
        print(f"[step1:compile] {src.name} -> {out}")
        run_cmd(clang + flags + [str(src), "-o", str(out)], tmp_dir=tmp_dir)
        built[name] = out
    return built


def pull_syslibs(maps_path: Path, syslib_dir: Path, adb_path: str | None = None, device: str | None = None) -> None:
    """Pull actual mapped ARM64 system libraries referenced in maps.txt (handles Android 10+ APEX bionic paths)."""
    adb = find_adb(adb_path)
    base_cmd = adb_cmd(adb, device)
    syslib_dir.mkdir(parents=True, exist_ok=True)

    mapped_paths: dict[str, str] = {}
    if maps_path.is_file():
        for line in maps_path.read_text(encoding="utf-8", errors="ignore").splitlines():
            parts = line.strip().split(None, 5)
            if len(parts) == 6 and parts[5].startswith("/") and parts[5].endswith(".so"):
                fn = parts[5].rsplit("/", 1)[-1]
                if fn in CORE_SYSLIBS and fn not in mapped_paths:
                    mapped_paths[fn] = parts[5]

    for fn in CORE_SYSLIBS:
        remote = mapped_paths.get(fn, f"/system/lib64/{fn}")
        dst = syslib_dir / fn
        tmp_remote = f"/data/local/tmp/_sys_{fn}"
        try:
            run_cmd(base_cmd + ["shell", f"su -c 'cp {remote} {tmp_remote} && chmod 644 {tmp_remote}'"])
            run_cmd(base_cmd + ["pull", tmp_remote, str(dst)])
            run_cmd(base_cmd + ["shell", f"rm -f {tmp_remote}"])
        except Exception as e:
            print(f"[step1:syslib] WARN: failed to pull {fn} ({remote}): {e}")
    print(f"[step1:syslib] Saved system libraries -> {syslib_dir}")


def dump_runtime_from_device(
    dump_dir: Path,
    pkg: str = DEFAULT_PACKAGE,
    adb_path: str | None = None,
    device: str | None = None,
    ndk_clang: str | None = None,
) -> None:
    """Dump runtime libil2cpp.so, global-metadata.dat, /proc/<pid>/maps, and syslibs from running original APK."""
    adb = find_adb(adb_path)
    base_cmd = adb_cmd(adb, device)
    dump_dir.mkdir(parents=True, exist_ok=True)

    bin_dir = dump_dir / "bin"
    dumper_bin = bin_dir / "runtime_mem_dumper"
    if not dumper_bin.is_file():
        compile_dumpers(bin_dir, ndk_clang=ndk_clang)

    run_cmd(base_cmd + ["push", str(dumper_bin), "/data/local/tmp/runtime_mem_dumper"])
    run_cmd(base_cmd + ["shell", f"su -c 'chmod +x /data/local/tmp/runtime_mem_dumper && /data/local/tmp/runtime_mem_dumper {pkg}'"])
    run_cmd(base_cmd + ["shell", f"su -c 'PID=$(pidof {pkg}); cp /proc/$PID/maps /data/local/tmp/maps.txt && chmod 644 /data/local/tmp/maps.txt'"])

    pulls = [
        ("/data/local/tmp/libil2cpp_dump.so", dump_dir / "runtime_libil2cpp.so"),
        ("/data/local/tmp/global-metadata_dump.dat", dump_dir / "global-metadata.dat"),
        ("/data/local/tmp/maps.txt", dump_dir / "maps.txt"),
        ("/data/local/tmp/dump_info.txt", dump_dir / "dump_info.txt"),
    ]
    for remote, local in pulls:
        run_cmd(base_cmd + ["pull", remote, str(local)])

    run_cmd(base_cmd + ["shell", "rm -f /data/local/tmp/runtime_mem_dumper /data/local/tmp/libil2cpp_dump.so /data/local/tmp/global-metadata_dump.dat /data/local/tmp/maps.txt /data/local/tmp/dump_info.txt"])
    pull_syslibs(dump_dir / "maps.txt", dump_dir / "syslib", adb_path=adb_path, device=device)
    print(f"[step1:dump-runtime] Completed -> {dump_dir}")


def dump_decrypted_assets(
    apk_path: Path,
    dump_dir: Path,
    pkg: str = DEFAULT_PACKAGE,
    adb_path: str | None = None,
    device: str | None = None,
    ndk_clang: str | None = None,
    timeout_sec: int = 120,
) -> None:
    """Inject libunity_asset_dumper.so into running original APK to export exact-size decrypted assets/bin/Data/*."""
    adb = find_adb(adb_path)
    base_cmd = adb_cmd(adb, device)
    dump_dir.mkdir(parents=True, exist_ok=True)

    asset_list = dump_dir / "asset_list.txt"
    generate_asset_list(apk_path, asset_list)

    bin_dir = dump_dir / "bin"
    inj = bin_dir / "ptrace_inject"
    so = bin_dir / "libunity_asset_dumper.so"
    if not (inj.is_file() and so.is_file()):
        compile_dumpers(bin_dir, ndk_clang=ndk_clang)

    run_cmd(base_cmd + ["push", str(asset_list), "/data/local/tmp/enc_list.txt"])
    run_cmd(base_cmd + ["push", str(inj), "/data/local/tmp/ptrace_inject"])
    run_cmd(base_cmd + ["push", str(so), "/data/local/tmp/libunity_asset_dumper.so"])

    # Clean stale dump markers, inject via ptrace dlopen
    run_cmd(base_cmd + [
        "shell",
        f"su -c 'chmod 755 /data/local/tmp/ptrace_inject /data/local/tmp/libunity_asset_dumper.so && "
        f"rm -rf /data/data/{pkg}/files/dec_assets /data/data/{pkg}/files/dump.log && "
        f"PID=$(pidof {pkg}); echo Injecting PID=$PID; /data/local/tmp/ptrace_inject $PID /data/local/tmp/libunity_asset_dumper.so'"
    ])

    print(f"[step1:dump-assets] Waiting up to {timeout_sec}s for decrypted assets DONE.txt...")
    deadline = time.time() + timeout_sec
    done = False
    while time.time() < deadline:
        try:
            run_cmd(base_cmd + ["shell", f"su -c 'test -f /data/data/{pkg}/files/dec_assets/DONE.txt'"])
            done = True
            break
        except Exception:
            time.sleep(2)
    if not done:
        raise TimeoutError(f"Timed out waiting for /data/data/{pkg}/files/dec_assets/DONE.txt (check dump.log on device)")

    out_tar = dump_dir / "decrypted_assets.tar"
    out_dir = dump_dir / "decrypted_assets" / "assets"
    out_dir.mkdir(parents=True, exist_ok=True)
    run_cmd(base_cmd + [
        "shell",
        f"su -c 'tar -cf /data/local/tmp/dec_assets.tar -C /data/data/{pkg}/files/dec_assets bin && chmod 644 /data/local/tmp/dec_assets.tar'"
    ])
    run_cmd(base_cmd + ["pull", "/data/local/tmp/dec_assets.tar", str(out_tar)])
    run_cmd(base_cmd + ["shell", "rm -f /data/local/tmp/dec_assets.tar /data/local/tmp/enc_list.txt /data/local/tmp/ptrace_inject /data/local/tmp/libunity_asset_dumper.so"])

    import tarfile
    with tarfile.open(out_tar, "r") as tf:
        tf.extractall(out_dir)
    out_tar.unlink(missing_ok=True)
    print(f"[step1:dump-assets] Extracted decrypted assets -> {out_dir / 'bin' / 'Data'}")


def main() -> None:
    p = argparse.ArgumentParser(description="Step 1 [On-Device]: FairGuard asset list & rooted memory/asset dumpers")
    sub = p.add_subparsers(dest="action", required=True)

    p1 = sub.add_parser("gen-asset-list", help="Generate exact-size assets/bin/Data/* manifest from original APK")
    p1.add_argument("--apk", required=True)
    p1.add_argument("--out", default="workspace/dump/asset_list.txt")

    p2 = sub.add_parser("compile-dumpers", help="Cross-compile ARM64 C dumpers & ptrace injector")
    p2.add_argument("--out-dir", default="workspace/dump/bin")
    p2.add_argument("--ndk-clang")

    p3 = sub.add_parser("dump-runtime", help="Dump runtime libil2cpp.so, global-metadata.dat, maps.txt, syslibs")
    p3.add_argument("--dump-dir", default="workspace/dump")
    p3.add_argument("--package", default=DEFAULT_PACKAGE)
    p3.add_argument("--adb")
    p3.add_argument("--device")
    p3.add_argument("--ndk-clang")

    p4 = sub.add_parser("dump-assets", help="Inject asset dumper into running original APK & pull decrypted assets")
    p4.add_argument("--apk", required=True)
    p4.add_argument("--dump-dir", default="workspace/dump")
    p4.add_argument("--package", default=DEFAULT_PACKAGE)
    p4.add_argument("--adb")
    p4.add_argument("--device")
    p4.add_argument("--ndk-clang")
    p4.add_argument("--timeout", type=int, default=120)

    args = p.parse_args()
    if args.action == "gen-asset-list":
        generate_asset_list(resolve_path(args.apk), resolve_path(args.out))
    elif args.action == "compile-dumpers":
        compile_dumpers(resolve_path(args.out_dir), ndk_clang=args.ndk_clang)
    elif args.action == "dump-runtime":
        dump_runtime_from_device(resolve_path(args.dump_dir), pkg=args.package, adb_path=args.adb, device=args.device, ndk_clang=args.ndk_clang)
    elif args.action == "dump-assets":
        dump_decrypted_assets(resolve_path(args.apk), resolve_path(args.dump_dir), pkg=args.package, adb_path=args.adb, device=args.device, ndk_clang=args.ndk_clang, timeout_sec=args.timeout)


if __name__ == "__main__":
    main()
