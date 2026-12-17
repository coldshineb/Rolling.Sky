#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Shared path resolution and cross-platform Android toolchain discovery."""

import glob
import os
import shutil
import subprocess
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_PACKAGE = "com.turbochilli.rollingsky"
DEFAULT_ACTIVITY = "com.turbochilli.rollingsky/.AppActivity"


def resolve_path(p: str | Path, base: Path | None = None) -> Path:
    path = Path(p)
    if path.is_absolute():
        return path
    return (base or PROJECT_ROOT) / path


def ensure_tmp_dir(tmp_dir: Path | None = None) -> Path:
    d = tmp_dir or (PROJECT_ROOT / "workspace" / ".tmp")
    d.mkdir(parents=True, exist_ok=True)
    return d


def get_ascii_safe_tmp_dir(preferred: Path | None = None) -> tuple[Path, bool]:
    """Return an ASCII-only temp directory for native tools (e.g., Windows aapt2) that fail on Unicode paths.

    Returns (path, should_cleanup_root_dir).
    """
    d = ensure_tmp_dir(preferred)
    s = str(d)
    if s.isascii():
        return d, False
    if os.name == "nt":
        try:
            import ctypes
            buf = ctypes.create_unicode_buffer(1024)
            n = ctypes.windll.kernel32.GetShortPathNameW(s, buf, len(buf))
            if 0 < n < len(buf) and buf.value.isascii():
                return Path(buf.value), False
        except Exception:
            pass
        # Fallback to an ASCII temp dir on the same drive (avoids C: disk-full issues)
        drive_root = Path(d.anchor)
        ascii_tmp = drive_root / ".rs_noshell_tmp"
        ascii_tmp.mkdir(parents=True, exist_ok=True)
        return ascii_tmp, True
    return d, False


def find_android_sdk() -> Path | None:
    candidates = []
    for env in ("ANDROID_HOME", "ANDROID_SDK_ROOT"):
        val = os.environ.get(env)
        if val:
            candidates.append(Path(val))
    local_app = os.environ.get("LOCALAPPDATA")
    if local_app:
        candidates.append(Path(local_app) / "Android" / "Sdk")
    home = Path.home()
    candidates.extend([
        home / "Android" / "Sdk",
        home / "Library" / "Android" / "sdk",
    ])
    for c in candidates:
        if c.is_dir():
            return c
    return None


def find_adb(explicit: str | None = None) -> str:
    if explicit and Path(explicit).is_file():
        return str(explicit)
    exe = shutil.which("adb")
    if exe:
        return exe
    sdk = find_android_sdk()
    if sdk:
        for name in ("adb.exe", "adb"):
            p = sdk / "platform-tools" / name
            if p.is_file():
                return str(p)
    raise FileNotFoundError("adb not found; install Android SDK platform-tools or set ANDROID_HOME / PATH")


def _find_build_tool(names: tuple[str, ...], explicit: str | None = None) -> str:
    if explicit and Path(explicit).is_file():
        return str(explicit)
    for name in names:
        exe = shutil.which(name)
        if exe:
            return exe
    sdk = find_android_sdk()
    if sdk:
        bt_root = sdk / "build-tools"
        if bt_root.is_dir():
            for ver_dir in sorted(bt_root.iterdir(), reverse=True):
                if not ver_dir.is_dir():
                    continue
                for name in names:
                    p = ver_dir / name
                    if p.is_file():
                        return str(p)
    raise FileNotFoundError(f"{names[0]} not found; install Android SDK build-tools or set ANDROID_HOME")


def find_zipalign(explicit: str | None = None) -> str:
    return _find_build_tool(("zipalign.exe", "zipalign"), explicit)


def find_apksigner(explicit: str | None = None) -> str:
    return _find_build_tool(("apksigner.bat", "apksigner"), explicit)


def find_d8(explicit: str | None = None) -> str:
    return _find_build_tool(("d8.bat", "d8"), explicit)


def find_android_jar(explicit: str | None = None) -> str:
    if explicit and Path(explicit).is_file():
        return str(explicit)
    sdk = find_android_sdk()
    if sdk:
        plats = sdk / "platforms"
        if plats.is_dir():
            jars = sorted(plats.glob("android-*/android.jar"))
            if jars:
                return str(jars[-1])
    raise FileNotFoundError("android.jar not found under <ANDROID_HOME>/platforms/android-*/")


def find_ndk_clang(api_level: int = 24, explicit: str | None = None) -> list[str]:
    """Return command prefix to compile ARM64 Android binaries/shared libs."""
    if explicit and Path(explicit).is_file():
        p = Path(explicit)
        if "aarch64" in p.name:
            return [str(p)]
        return [str(p), f"--target=aarch64-linux-android{api_level}"]

    ndk_roots: list[Path] = []
    for env in ("ANDROID_NDK_HOME", "ANDROID_NDK_ROOT", "NDK_HOME"):
        val = os.environ.get(env)
        if val and Path(val).is_dir():
            ndk_roots.append(Path(val))
    sdk = find_android_sdk()
    if sdk and (sdk / "ndk").is_dir():
        ndk_roots.extend(sorted((sdk / "ndk").iterdir(), reverse=True))

    for root in ndk_roots:
        prebuilt = root / "toolchains" / "llvm" / "prebuilt"
        if not prebuilt.is_dir():
            continue
        for host_dir in prebuilt.iterdir():
            bin_dir = host_dir / "bin"
            for name in (f"aarch64-linux-android{api_level}-clang.cmd", f"aarch64-linux-android{api_level}-clang"):
                p = bin_dir / name
                if p.is_file():
                    return [str(p)]
            for name in ("clang.exe", "clang"):
                p = bin_dir / name
                if p.is_file():
                    return [str(p), f"--target=aarch64-linux-android{api_level}"]
    raise FileNotFoundError("Android NDK clang not found; install NDK or set ANDROID_NDK_HOME")


def _find_jdk_tool(tool_base: str, explicit: str | None = None) -> str:
    if explicit and Path(explicit).is_file():
        return str(explicit)
    names = (f"{tool_base}.exe", tool_base) if os.name == "nt" else (tool_base,)
    java_home = os.environ.get("JAVA_HOME")
    if java_home:
        for nm in names:
            p = Path(java_home) / "bin" / nm
            if p.is_file():
                return str(p)
    if os.name == "nt":
        # Prefer full JDK installations (with javac) over JRE shims
        for base in (Path("C:/Program Files/Microsoft"), Path("C:/Program Files/Java"), Path("C:/Program Files/Eclipse Adoptium")):
            if base.is_dir():
                matches = sorted(base.glob(f"*/bin/{tool_base}.exe"), reverse=True)
                if matches:
                    return str(matches[0])
    for nm in names:
        exe = shutil.which(nm)
        if exe:
            return exe
    raise FileNotFoundError(f"{tool_base} not found; install JDK 11+ and set JAVA_HOME or PATH")


def find_java(explicit: str | None = None) -> str:
    return _find_jdk_tool("java", explicit)


def find_javac(explicit: str | None = None) -> str:
    return _find_jdk_tool("javac", explicit)


def find_apktool_jar(explicit: str | None = None) -> str:
    if explicit and Path(explicit).is_file():
        return str(explicit)
    env_jar = os.environ.get("APKTOOL_JAR")
    if env_jar and Path(env_jar).is_file():
        return env_jar
    for cand in (
        PROJECT_ROOT / "tools" / "apktool.jar",
        PROJECT_ROOT.parent / "apktool.jar",
        Path.cwd() / "apktool.jar",
    ):
        if cand.is_file():
            return str(cand)
    raise FileNotFoundError(
        "apktool.jar not found; place it in ./tools/apktool.jar, set APKTOOL_JAR, or pass --apktool-jar"
    )


def run_cmd(cmd: list[str], tmp_dir: Path | None = None, cwd: Path | None = None, ensure_jdk: bool = False) -> None:
    env = os.environ.copy()
    if tmp_dir is not None:
        tmp_dir.mkdir(parents=True, exist_ok=True)
        env["TEMP"] = str(tmp_dir)
        env["TMP"] = str(tmp_dir)
    if ensure_jdk:
        try:
            java_bin = Path(find_java()).parent
            env["JAVA_HOME"] = str(java_bin.parent)
            env["PATH"] = str(java_bin) + os.pathsep + env.get("PATH", "")
        except Exception:
            pass
    subprocess.check_call(cmd, env=env, cwd=str(cwd) if cwd else None)


def adb_cmd(adb: str, device: str | None = None) -> list[str]:
    return [adb, "-s", device] if device else [adb]
