#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Unified end-to-end CLI for Rolling Sky FairGuard shell-free, purified, modded APK pipeline.

Subcommands:
  [On-Device Dump - Step 1]
    gen-asset-list  : Generate exact byte-size assets/bin/Data/* list from original APK
    compile-dumpers : Cross-compile ARM64 C dumpers & ptrace injector with NDK
    dump-runtime    : Dump runtime libil2cpp.so, global-metadata.dat, maps.txt, syslibs
    dump-assets     : Inject unity_asset_dumper to decrypt assets/bin/Data/* on device

  [ELF Rebuild - Step 2]
    scan-elf        : Scan dumped pre_*.so for .init_array, hooked GOT slots, stale .bss
    rebuild-elf     : Rebuild standard Android ELF libunity.so & libil2cpp.so from JSON profile

  [Universal Static & Mod Build - Steps 3..5]
    patch-smali     : Decompile original APK, strip TapSDK/ads/telemetry/splash, unlock IAP, purify Manifest
    patch-il2cpp    : Auto-resolve IL2CPP metadata RVAs, silence telemetry/boot-notice, compile libgodmode.so + overlay DEX
    repack          : Assemble shell-free purified APK, zipalign, optionally sign & Root-install
    build           : One-click end-to-end pipeline (Step 2 -> Step 3 -> Step 4 -> Step 5) from original APK

  [Optional Offline Levels - Step 6]
    offline-levels  : Batch download remote level assets and push single-copy tar to device
"""

import argparse
from pathlib import Path

from scripts import (
    step1_device_dump,
    step2_rebuild_elf,
    step3_patch_smali,
    step4_patch_il2cpp,
    step5_repack_apk,
    step6_offline_levels,
)
from scripts.common import DEFAULT_PACKAGE, resolve_path


def cmd_build(args: argparse.Namespace) -> None:
    src_apk = resolve_path(args.apk)
    out_apk = resolve_path(args.out_apk)
    profile = resolve_path(args.profile)

    print("============================================================")
    print(" Rolling Sky End-to-End Shell-Free & Purification Pipeline")
    print("============================================================")

    # Step 2: Rebuild clean ELF (reuses existing rebuilt_elf/*.so when maps.txt absent unless --force-elf)
    if not args.skip_elf:
        print("\n>>> [Step 2/5] Rebuilding clean ARM64 ELF libraries...")
        step2_rebuild_elf.rebuild_from_profile(profile, force=args.force_elf)

    # Step 3: Decompile original APK -> patch TapSDK/IAP/Splash -> purge 47 SDKs & Manifest
    dex_dir = resolve_path(args.patched_dex_dir)
    if not args.skip_smali:
        print("\n>>> [Step 3/5] Patching smali, disabling splash & purging ad/telemetry SDKs from original APK...")
        step3_patch_smali.run_step3(
            src_apk=src_apk,
            out_dir=dex_dir,
            apktool_jar=args.apktool_jar,
            java_exe=args.java,
            clean_splash=not args.keep_splash,
            attach_mod=not args.no_mod,
        )

    # Step 4: Cross-version IL2CPP silencer + boot-notice remover + native mod/settings builder
    il2cpp_out = resolve_path(args.patched_il2cpp_dir)
    meta_path = resolve_path(args.metadata)
    if not meta_path.is_file():
        fb = resolve_path("workspace/dump/global-metadata.dat")
        if fb.is_file():
            meta_path = fb
    if not args.skip_il2cpp:
        print("\n>>> [Step 4/5] Resolving IL2CPP metadata, silencing telemetry/boot-notice & compiling mod...")
        step4_patch_il2cpp.run_step4(
            il2cpp_so=resolve_path(args.il2cpp_so),
            metadata_path=meta_path,
            out_dir=il2cpp_out,
            prop_max=args.prop_max,
            remove_boot_notice=not args.keep_boot_notice,
            build_mod=not args.no_mod,
            ndk_clang=args.ndk_clang,
            javac_exe=args.javac,
            d8_exe=args.d8,
            android_jar=args.android_jar,
        )

    # Step 5: Repack, zipalign, sign, optionally Root install & launch
    print("\n>>> [Step 5/5] Repacking, zipaligning, signing & deploying...")
    step5_repack_apk.run_step5(
        src_apk=src_apk,
        out_apk=out_apk,
        unity_so=resolve_path(args.unity_so),
        il2cpp_so=il2cpp_out / "libil2cpp_purged.so",
        assets_data_dir=resolve_path(args.assets_dir),
        patched_dex_dir=dex_dir,
        godmode_so=None if args.no_mod else (il2cpp_out / "libgodmode.so"),
        godmode_dex=None if args.no_mod else (il2cpp_out / "classes5_godmode.dex"),
        zipalign_exe=args.zipalign,
        apksigner_exe=args.apksigner,
        keystore=resolve_path(args.keystore) if args.keystore else None,
        ks_pass=args.ks_pass,
        ks_alias=args.ks_alias,
        key_pass=args.key_pass,
        install=args.install,
        launch=args.launch,
        adb_exe=args.adb,
        device=args.device,
    )


def main() -> None:
    p = argparse.ArgumentParser(description="Rolling Sky Shell-Free & Purification Pipeline")
    sub = p.add_subparsers(dest="cmd", required=True)

    # Step 1 subcommands
    p1a = sub.add_parser("gen-asset-list", help="[Step 1a] Extract exact-size assets/bin/Data/* manifest from original APK")
    p1a.add_argument("--apk", required=True)
    p1a.add_argument("--out", default="workspace/dump/asset_list.txt")
    p1a.set_defaults(func=lambda a: step1_device_dump.generate_asset_list(resolve_path(a.apk), resolve_path(a.out)))

    p1b = sub.add_parser("compile-dumpers", help="[Step 1b] Cross-compile ARM64 C dumpers & ptrace injector")
    p1b.add_argument("--out-dir", default="workspace/dump/bin")
    p1b.add_argument("--ndk-clang")
    p1b.set_defaults(func=lambda a: step1_device_dump.compile_dumpers(resolve_path(a.out_dir), ndk_clang=a.ndk_clang))

    p1c = sub.add_parser("dump-runtime", help="[Step 1c] Dump runtime libil2cpp.so, metadata, maps.txt, syslibs")
    p1c.add_argument("--dump-dir", default="workspace/dump")
    p1c.add_argument("--package", default=DEFAULT_PACKAGE)
    p1c.add_argument("--adb"); p1c.add_argument("--device"); p1c.add_argument("--ndk-clang")
    p1c.set_defaults(func=lambda a: step1_device_dump.dump_runtime_from_device(resolve_path(a.dump_dir), pkg=a.package, adb_path=a.adb, device=a.device, ndk_clang=a.ndk_clang))

    p1d = sub.add_parser("dump-assets", help="[Step 1d] Inject unity_asset_dumper & pull decrypted assets")
    p1d.add_argument("--apk", required=True)
    p1d.add_argument("--dump-dir", default="workspace/dump")
    p1d.add_argument("--package", default=DEFAULT_PACKAGE)
    p1d.add_argument("--adb"); p1d.add_argument("--device"); p1d.add_argument("--ndk-clang")
    p1d.add_argument("--timeout", type=int, default=120)
    p1d.set_defaults(func=lambda a: step1_device_dump.dump_decrypted_assets(resolve_path(a.apk), resolve_path(a.dump_dir), pkg=a.package, adb_path=a.adb, device=a.device, ndk_clang=a.ndk_clang, timeout_sec=a.timeout))

    # Step 2 subcommands
    p2a = sub.add_parser("scan-elf", help="[Step 2a] Scan dumped pre_*.so for .init_array / hooked GOT / .bss")
    p2a.add_argument("--so", required=True)
    p2a.add_argument("--own-base", required=True)
    p2a.add_argument("--maps"); p2a.add_argument("--syslib-dir")
    p2a.set_defaults(func=lambda a: step2_rebuild_elf.scan_dumped_elf(resolve_path(a.so), a.own_base, resolve_path(a.maps) if a.maps else None, resolve_path(a.syslib_dir) if a.syslib_dir else None))

    p2b = sub.add_parser("rebuild-elf", help="[Step 2b] Rebuild clean ARM64 libunity.so & libil2cpp.so from JSON profile")
    p2b.add_argument("--profile", default="configs/profile.6.0.1.json")
    p2b.add_argument("--force", action="store_true")
    p2b.set_defaults(func=lambda a: step2_rebuild_elf.rebuild_from_profile(resolve_path(a.profile), force=a.force))

    # Step 3
    p3 = sub.add_parser("patch-smali", help="[Step 3] Patch original APK DEX & Manifest (TapSDK/IAP/splash/ads purge)")
    p3.add_argument("--apk", required=True)
    p3.add_argument("--out-dir", default="workspace/patched_dex")
    p3.add_argument("--apktool-jar"); p3.add_argument("--java")
    p3.add_argument("--keep-splash", action="store_true")
    p3.add_argument("--no-mod-hook", action="store_true")
    p3.add_argument("--keep-work", action="store_true")
    p3.set_defaults(func=lambda a: step3_patch_smali.run_step3(resolve_path(a.apk), resolve_path(a.out_dir), a.apktool_jar, a.java, not a.keep_splash, not a.no_mod_hook, a.keep_work))

    # Step 4
    p4 = sub.add_parser("patch-il2cpp", help="[Step 4] Silence C# telemetry/boot-notice & build libgodmode.so + overlay DEX")
    p4.add_argument("--il2cpp-so", default="workspace/rebuilt_elf/libil2cpp.so")
    p4.add_argument("--metadata", default="workspace/dump/decrypted_assets/assets/bin/Data/Managed/Metadata/global-metadata.dat")
    p4.add_argument("--out-dir", default="workspace/patched_il2cpp")
    p4.add_argument("--base-va", default="0x0")
    p4.add_argument("--prop-max", type=int, default=step4_patch_il2cpp.DEFAULT_PROP_MAX)
    p4.add_argument("--keep-boot-notice", action="store_true")
    p4.add_argument("--no-mod", action="store_true")
    p4.add_argument("--ndk-clang"); p4.add_argument("--javac"); p4.add_argument("--d8"); p4.add_argument("--android-jar")
    p4.set_defaults(func=lambda a: step4_patch_il2cpp.run_step4(resolve_path(a.il2cpp_so), resolve_path(a.metadata), resolve_path(a.out_dir), int(a.base_va, 16), a.prop_max, not a.keep_boot_notice, not a.no_mod, a.ndk_clang, a.javac, a.d8, a.android_jar))

    # Step 5
    p5 = sub.add_parser("repack", help="[Step 5] Repack purified APK, zipalign, sign, and optionally Root-install")
    p5.add_argument("--apk", required=True)
    p5.add_argument("--out-apk", default="dist/RollingSky-6.0.1-noshell.apk")
    p5.add_argument("--unity-so", default="workspace/rebuilt_elf/libunity.so")
    p5.add_argument("--il2cpp-so", default="workspace/patched_il2cpp/libil2cpp_purged.so")
    p5.add_argument("--assets-dir", default="workspace/dump/decrypted_assets/assets/bin/Data")
    p5.add_argument("--patched-dex-dir", default="workspace/patched_dex")
    p5.add_argument("--godmode-so", default="workspace/patched_il2cpp/libgodmode.so")
    p5.add_argument("--godmode-dex", default="workspace/patched_il2cpp/classes5_godmode.dex")
    p5.add_argument("--no-mod", action="store_true")
    p5.add_argument("--keystore"); p5.add_argument("--ks-pass"); p5.add_argument("--ks-alias"); p5.add_argument("--key-pass")
    p5.add_argument("--zipalign"); p5.add_argument("--apksigner")
    p5.add_argument("--install", action="store_true"); p5.add_argument("--launch", action="store_true")
    p5.add_argument("--adb"); p5.add_argument("--device")
    p5.set_defaults(func=lambda a: step5_repack_apk.run_step5(resolve_path(a.apk), resolve_path(a.out_apk), resolve_path(a.unity_so), resolve_path(a.il2cpp_so), resolve_path(a.assets_dir), resolve_path(a.patched_dex_dir), None if a.no_mod else resolve_path(a.godmode_so), None if a.no_mod else resolve_path(a.godmode_dex), a.zipalign, a.apksigner, resolve_path(a.keystore) if a.keystore else None, a.ks_pass, a.ks_alias, a.key_pass, a.install, a.launch, a.adb, a.device))

    # End-to-End Build (Steps 2 -> 3 -> 4 -> 5)
    pb = sub.add_parser("build", help="End-to-end build (Step 2 -> Step 3 -> Step 4 -> Step 5) from original APK")
    pb.add_argument("--apk", default="input/RollingSky-6.0.1-orig.apk")
    pb.add_argument("--out-apk", default="dist/RollingSky-6.0.1-noshell.apk")
    pb.add_argument("--profile", default="configs/profile.6.0.1.json")
    pb.add_argument("--unity-so", default="workspace/rebuilt_elf/libunity.so")
    pb.add_argument("--il2cpp-so", default="workspace/rebuilt_elf/libil2cpp.so")
    pb.add_argument("--metadata", default="workspace/dump/decrypted_assets/assets/bin/Data/Managed/Metadata/global-metadata.dat")
    pb.add_argument("--assets-dir", default="workspace/dump/decrypted_assets/assets/bin/Data")
    pb.add_argument("--patched-dex-dir", default="workspace/patched_dex")
    pb.add_argument("--patched-il2cpp-dir", default="workspace/patched_il2cpp")
    pb.add_argument("--prop-max", type=int, default=step4_patch_il2cpp.DEFAULT_PROP_MAX)
    pb.add_argument("--skip-elf", action="store_true")
    pb.add_argument("--force-elf", action="store_true")
    pb.add_argument("--skip-smali", action="store_true")
    pb.add_argument("--skip-il2cpp", action="store_true")
    pb.add_argument("--keep-splash", action="store_true")
    pb.add_argument("--keep-boot-notice", action="store_true")
    pb.add_argument("--no-mod", action="store_true")
    pb.add_argument("--keystore"); pb.add_argument("--ks-pass"); pb.add_argument("--ks-alias"); pb.add_argument("--key-pass")
    pb.add_argument("--apktool-jar")
    pb.add_argument("--java"); pb.add_argument("--javac"); pb.add_argument("--d8"); pb.add_argument("--android-jar")
    pb.add_argument("--ndk-clang"); pb.add_argument("--zipalign"); pb.add_argument("--apksigner")
    pb.add_argument("--install", action="store_true"); pb.add_argument("--launch", action="store_true")
    pb.add_argument("--adb"); pb.add_argument("--device")
    pb.set_defaults(func=cmd_build)

    # Step 6
    p6 = sub.add_parser("offline-levels", help="[Step 6] Batch download offline level assets & push single-copy tar")
    p6.add_argument("--manifest", default="workspace/offline_levels/manifest.tsv")
    p6.add_argument("--out-dir", default="workspace/offline_levels")
    p6.add_argument("--workers", type=int, default=24)
    p6.add_argument("--push", action="store_true")
    p6.add_argument("--package", default=DEFAULT_PACKAGE)
    p6.add_argument("--adb"); p6.add_argument("--device")
    p6.set_defaults(func=lambda a: step6_offline_levels.run_step6(resolve_path(a.manifest), resolve_path(a.out_dir), a.workers, a.push, a.package, a.adb, a.device))

    args = p.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
