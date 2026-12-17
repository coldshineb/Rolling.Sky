#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Step 5 [Universal]: Repack purified shell-free APK, zipalign, optionally sign with apksigner, and Root-install."""

import argparse
import os
import zipfile
from pathlib import Path

from .common import (
    DEFAULT_ACTIVITY,
    adb_cmd,
    ensure_tmp_dir,
    find_adb,
    find_apksigner,
    find_zipalign,
    resolve_path,
    run_cmd,
)

SKIP_PREFIXES = (
    "assets/bin/Data/",
    "assets/gdt_plugin/",
    "lib/armeabi-v7a/",
    "META-INF/",
)

SKIP_EXACT = {
    # FairGuard shell artifacts
    "assets/na.czl",
    "assets/zlsioh.dat",
    "lib/arm64-v8a/libFairGuard.so",
    # Ad / anti-addiction / GDPR junk assets
    "assets/ksad_common_encrypt_image.png",
    "assets/ksad_idc.json",
    "assets/hykb_anti_1.0.6.0.xml",
    "assets/consentform.html",
    "assets/adapters.json",
    "assets/networks.json",
    # TapSDK / anti-addiction / ad / crash-reporter / fingerprinter native libs
    "lib/arm64-v8a/libtapsdkcore.so",
    "lib/arm64-v8a/libthemis.so",
    "lib/arm64-v8a/libantiaddi.so",
    "lib/arm64-v8a/libttmplayer_lite.so",
    "lib/arm64-v8a/libPglbizssdk_ml.so",
    "lib/arm64-v8a/libavmdl_lite.so",
    "lib/arm64-v8a/libtt_ugen_layout.so",
    "lib/arm64-v8a/libplt-base.so",
    "lib/arm64-v8a/libsecsdk.so",
    "lib/arm64-v8a/libpanglearmor.so",
    "lib/arm64-v8a/libCrasheyeNDK.so",
    "lib/arm64-v8a/libti-monitor.so",
    "lib/arm64-v8a/libsgcore.so",
    "lib/arm64-v8a/libtobEmbedEncrypt.so",
    "lib/arm64-v8a/libpangleflipped.so",
    "lib/arm64-v8a/libmaparmor.so",
}


def run_step5(
    src_apk: Path,
    out_apk: Path,
    unity_so: Path,
    il2cpp_so: Path,
    assets_data_dir: Path,
    patched_dex_dir: Path,
    godmode_so: Path | None = None,
    godmode_dex: Path | None = None,
    zipalign_exe: str | None = None,
    apksigner_exe: str | None = None,
    keystore: Path | None = None,
    ks_pass: str | None = None,
    ks_alias: str | None = None,
    key_pass: str | None = None,
    install: bool = False,
    launch: bool = False,
    adb_exe: str | None = None,
    device: str | None = None,
) -> Path:
    for req_label, req_path in [
        ("original APK", src_apk),
        ("rebuilt libunity.so", unity_so),
        ("purged libil2cpp.so", il2cpp_so),
        ("decrypted assets/bin/Data", assets_data_dir),
        ("patched DEX dir", patched_dex_dir),
    ]:
        if not req_path.exists():
            raise FileNotFoundError(f"Missing {req_label}: {req_path}")

    overrides: dict[str, Path] = {}
    for p in patched_dex_dir.iterdir():
        if p.is_file() and (p.name == "AndroidManifest.xml" or (p.name.startswith("classes") and p.name.endswith(".dex"))):
            overrides[p.name] = p
    res_ov_root = patched_dex_dir / "res_overrides"
    if res_ov_root.is_dir():
        for p in res_ov_root.rglob("*"):
            if p.is_file():
                rel = p.relative_to(res_ov_root).as_posix()
                overrides[rel] = p

    tmp_dir = ensure_tmp_dir()
    unaligned = tmp_dir / (out_apk.stem + ".unaligned.apk")
    out_apk.parent.mkdir(parents=True, exist_ok=True)

    print(f"[step5:repack] {src_apk.name} -> {out_apk}")
    written_overrides: set[str] = set()
    with zipfile.ZipFile(src_apk, "r") as zin, zipfile.ZipFile(unaligned, "w") as zout:
        for info in zin.infolist():
            name = info.filename
            if name in SKIP_EXACT or any(name.startswith(p) for p in SKIP_PREFIXES):
                continue
            if name == "lib/arm64-v8a/libunity.so":
                zout.write(unity_so, name, compress_type=zipfile.ZIP_STORED)
            elif name == "lib/arm64-v8a/libil2cpp.so":
                zout.write(il2cpp_so, name, compress_type=zipfile.ZIP_STORED)
            elif name in overrides:
                zout.write(overrides[name], name, compress_type=info.compress_type)
                written_overrides.add(name)
            elif name.startswith("classes") and name.endswith(".dex"):
                # Drop any original classesN.dex that disappeared after SDK purge
                continue
            else:
                ctype = zipfile.ZIP_STORED if (name == "resources.arsc" or name.endswith(".so")) else info.compress_type
                zi = zipfile.ZipInfo(name)
                zi.compress_type = ctype
                zout.writestr(zi, zin.read(name))

        # Write any new classesN.dex not present in original APK
        for name, fp in sorted(overrides.items()):
            if name not in written_overrides:
                zout.write(fp, name, compress_type=zipfile.ZIP_DEFLATED)

        # Inject built-in native mod + overlay DEX
        if godmode_so and godmode_so.is_file():
            zout.write(godmode_so, "lib/arm64-v8a/libgodmode.so", compress_type=zipfile.ZIP_STORED)
        if godmode_dex and godmode_dex.is_file():
            existing_dex = {n for n in zout.namelist() if n.startswith("classes") and n.endswith(".dex")}
            idx = 2
            while f"classes{idx}.dex" in existing_dex:
                idx += 1
            zout.write(godmode_dex, f"classes{idx}.dex", compress_type=zipfile.ZIP_DEFLATED)
            print(f"[step5:repack] Packed {godmode_dex.name} as classes{idx}.dex")

        # Inject decrypted assets/bin/Data/*
        data_root = assets_data_dir.resolve().parent.parent.parent
        asset_count = 0
        for root_dir, _, files in os.walk(assets_data_dir):
            for fn in files:
                fp = os.path.join(root_dir, fn)
                rel = os.path.relpath(fp, data_root).replace("\\", "/")
                zout.write(fp, rel, compress_type=zipfile.ZIP_DEFLATED)
                asset_count += 1
        print(f"[step5:repack] Packed {asset_count} decrypted asset files")

    zipalign = find_zipalign(zipalign_exe)
    print(f"[step5:align] Running zipalign -p -f 4 -> {out_apk}")
    run_cmd([zipalign, "-p", "-f", "4", str(unaligned), str(out_apk)], tmp_dir=tmp_dir)
    unaligned.unlink(missing_ok=True)

    if keystore and keystore.is_file():
        signer = find_apksigner(apksigner_exe)
        sign_cmd = ["cmd", "/c", signer] if (os.name == "nt" and signer.lower().endswith(".bat")) else [signer]
        sign_cmd.extend(["sign", "--ks", str(keystore)])
        if ks_pass:
            sign_cmd.extend(["--ks-pass", f"pass:{ks_pass}"])
        if ks_alias:
            sign_cmd.extend(["--ks-key-alias", ks_alias])
        if key_pass or ks_pass:
            sign_cmd.extend(["--key-pass", f"pass:{key_pass or ks_pass}"])
        sign_cmd.append(str(out_apk))
        print(f"[step5:sign] Signing {out_apk.name} with {keystore.name} (alias={ks_alias or 'default'})")
        run_cmd(sign_cmd, tmp_dir=tmp_dir, ensure_jdk=True)
        # Clean apksigner .idsig sidecar if created
        idsig = Path(str(out_apk) + ".idsig")
        if idsig.is_file():
            idsig.unlink()

    print(f"[step5:done] {out_apk} ({out_apk.stat().st_size / 1048576:.2f} MB)")

    if install:
        adb = find_adb(adb_exe)
        base_cmd = adb_cmd(adb, device)
        remote = "/data/local/tmp/rs_noshell_install.apk"
        print("[step5:install] Pushing and installing via su pm install -r -d...")
        run_cmd(base_cmd + ["push", str(out_apk), remote])
        run_cmd(base_cmd + ["shell", f"su -c 'pm install -r -d {remote} && rm -f {remote}'"])
        if launch:
            run_cmd(base_cmd + ["shell", f"su -c 'am start -n {DEFAULT_ACTIVITY}'"])
    return out_apk


def main() -> None:
    p = argparse.ArgumentParser(description="Step 5: Repack purified shell-free APK, align, sign, and optionally install")
    p.add_argument("--apk", required=True, help="Original input APK")
    p.add_argument("--out-apk", default="dist/RollingSky-6.0.1-noshell.apk")
    p.add_argument("--unity-so", default="workspace/rebuilt_elf/libunity.so")
    p.add_argument("--il2cpp-so", default="workspace/patched_il2cpp/libil2cpp_purged.so")
    p.add_argument("--assets-dir", default="workspace/dump/decrypted_assets/assets/bin/Data")
    p.add_argument("--patched-dex-dir", default="workspace/patched_dex")
    p.add_argument("--godmode-so", default="workspace/patched_il2cpp/libgodmode.so")
    p.add_argument("--godmode-dex", default="workspace/patched_il2cpp/classes5_godmode.dex")
    p.add_argument("--no-mod", action="store_true")
    p.add_argument("--keystore", help="Path to .jks/.keystore for apksigner")
    p.add_argument("--ks-pass", help="Keystore password")
    p.add_argument("--ks-alias", help="Key alias")
    p.add_argument("--key-pass", help="Key password (defaults to --ks-pass)")
    p.add_argument("--zipalign")
    p.add_argument("--apksigner")
    p.add_argument("--install", action="store_true")
    p.add_argument("--launch", action="store_true")
    p.add_argument("--adb")
    p.add_argument("--device")
    args = p.parse_args()

    run_step5(
        src_apk=resolve_path(args.apk),
        out_apk=resolve_path(args.out_apk),
        unity_so=resolve_path(args.unity_so),
        il2cpp_so=resolve_path(args.il2cpp_so),
        assets_data_dir=resolve_path(args.assets_dir),
        patched_dex_dir=resolve_path(args.patched_dex_dir),
        godmode_so=None if args.no_mod else resolve_path(args.godmode_so),
        godmode_dex=None if args.no_mod else resolve_path(args.godmode_dex),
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


if __name__ == "__main__":
    main()
