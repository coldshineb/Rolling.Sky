#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Step 4 [Universal]: Cross-version IL2CPP metadata resolver, binary silencer, and native mod builder.

Operates directly on the rebuilt plaintext libil2cpp.so (base_va=0) + decrypted global-metadata.dat
(or a runtime dump directory with dump_info.txt) with ZERO hardcoded version-specific RVAs:
  1. Dynamically resolves and silences 32 C# telemetry/analytics/ad-bridge methods -> libil2cpp_purged.so.
  2. Dynamically removes startup copyright/ISBN/ICP notice bar (StudioBootPage.BuildNotice,
     StudioBootPage.RefreshPublicationNotice, GzAndroid.isNewCNWarning, LoadingViewModule.Click16Tips).
  3. Dynamically resolves all 45 godmode/float/reward/prop-lock patches, game-speed hook, and all 16
     Native Settings / One-Click Perfect-All RVAs + original prologue words.
  4. Renders native/mod/godmode_jni_template.c and compiles libgodmode.so (ARM64) with Android NDK.
  5. Compiles native/mod/GodmodeOverlay.java into classes5_godmode.dex with javac + d8.
"""

import argparse
import os
import re
import shutil
import struct
from pathlib import Path

from .common import (
    PROJECT_ROOT,
    ensure_tmp_dir,
    find_android_jar,
    find_d8,
    find_javac,
    find_ndk_clang,
    resolve_path,
    run_cmd,
)

DEFAULT_PROP_MAX = 0x7FFF0000  # 2,147,418,112 (Int32-safe max with 65535 headroom)

NOP_BYTES = struct.pack("<I", 0xD503201F)
RET_BYTES = struct.pack("<I", 0xD65F03C0)
MOV_W0_0 = struct.pack("<I", 0x52800000)
MOV_W0_1 = struct.pack("<I", 0x52800020)
MOV_W1_100 = struct.pack("<I", 0x52800C81)
MOV_W2_3 = struct.pack("<I", 0x52800062)

# (class_name, method_name, return_zero)
# Note: Never silence pure singleton-assignment Awake/OnEnable hooks (e.g. UmengUtils.OnEnable,
# GDTAdsManager.Awake, GzAdManager.Awake/init) because callers like GameManager.Initialize
# null-check their static Instance before invoking no-op reporting methods.
TELEMETRY_AD_SILENCERS = [
    ("TelemetryAgent", "Initialize", False),
    ("TelemetryAgent", "Awake", False),
    ("TelemetryPipeline", "Enqueue", True),
    ("TelemetryPipeline", "Pump", True),
    ("InfocUtils", "ReportInfoc", False),
    ("InfocUtils", "ReportEvent", False),
    ("UserBehaviorReporter", "Initialize", False),
    ("UmengManager", "OnApplicationPause", False),
    ("UmengManager", "OnApplicationQuit", False),
    ("Gz_ThinkingData", "Start", False),
    ("Gz_ThinkingData", "getTrueSend", True),
    ("ThinkingAnalyticsWrapper", "init", False),
    ("Crasheye", "Start", False),
    ("Crasheye", "StartInitCrasheye", False),
    ("CrasheyeForAndroid", "Init", False),
    ("GDTAdsManager", "InitGDTSDK", False),
    ("GDTAdsManager", "RequestInterstitialAd", False),
    ("GDTAdsManager", "RequestRewardedVideoAd", False),
    ("GDTAdsManager", "ShowInterstitialAd", False),
    ("GDTAdsManager", "ShowRewardedVideoAd", False),
    ("GzAdManager", "loadInsert", False),
    ("GzAdManager", "loadRewardVideo", False),
    ("GzAdManager", "playInsertLogic", False),
    ("GzAdManager", "showBanner", False),
    ("GzAdManager", "showRewardVideo", False),
    ("NativeAdManager", "LoadAd", False),
    ("NativeAdManager", "ShowAd", False),
    ("NativeAdManager", "getNativeAdSupport", True),
]

# Startup boot-screen copyright / ISBN / ICP / 16+ notice silencers
# Note: StudioBootPage.BuildNotice must NOT be stubbed to RET because it also initializes
# noticeCanvasGroup (+0x20) accessed in StudioBootPage.Update; instead we keep its alpha pinned to 0.0f.
BOOT_NOTICE_SILENCERS = [
    ("StudioBootPage", "RefreshPublicationNotice", False),
    ("GzAndroid", "isNewCNWarning", True),
    ("LoadingViewModule", "Click16Tips", False),
]


# ---------------------------------------------------------------------------
# ARM64 encoding / decoding helpers
# ---------------------------------------------------------------------------
def encode_mov_w_imm(rd: int, value: int) -> bytes:
    if not (0 <= value <= 0x7FFFFFFF):
        raise ValueError(f"prop_max must be in 0..2147483647, got {value}")
    if value <= 0xFFFF:
        return struct.pack("<I", 0x52800000 | (value << 5) | (rd & 0x1F))
    if (value & 0xFFFF) == 0:
        return struct.pack("<I", 0x52A00000 | (((value >> 16) & 0xFFFF) << 5) | (rd & 0x1F))
    if value > 0 and (value & (value + 1)) == 0:
        ones = value.bit_length()
        if 1 <= ones <= 31:
            return struct.pack("<I", 0x320003E0 | ((ones - 1) << 10) | (rd & 0x1F))
    raise ValueError(f"Cannot encode {value} (0x{value:08x}) as single 4-byte ARM64 instruction")


def encode_mov_w_reg(rd: int, rm: int) -> bytes:
    return struct.pack("<I", 0x2A0003E0 | ((rm & 0x1F) << 16) | (rd & 0x1F))


def encode_str_w_sp(rt: int, sp_off: int) -> bytes:
    assert sp_off % 4 == 0 and 0 <= sp_off < 0x4000
    return struct.pack("<I", 0xB90003E0 | (((sp_off // 4) & 0xFFF) << 10) | (rt & 0x1F))


def decode_b_bl_target(pc: int, insn: int) -> tuple[str | None, int | None]:
    op = insn & 0xFC000000
    if op in (0x14000000, 0x94000000):
        imm26 = insn & 0x03FFFFFF
        if imm26 & 0x02000000:
            imm26 -= 0x04000000
        return ("bl" if op == 0x94000000 else "b", pc + imm26 * 4)
    return None, None


def decode_adrp_page(pc: int, insn: int) -> tuple[int, int] | None:
    if (insn & 0x9F000000) != 0x90000000:
        return None
    rd = insn & 0x1F
    immlo = (insn >> 29) & 0x3
    immhi = (insn >> 5) & 0x7FFFF
    imm21 = (immhi << 2) | immlo
    if imm21 & 0x100000:
        imm21 -= 0x200000
    return rd, (pc & ~0xFFF) + (imm21 << 12)


# ---------------------------------------------------------------------------
# Cross-version IL2CPP Metadata + ELF Analyzer
# ---------------------------------------------------------------------------
class Il2CppAnalyzer:
    def __init__(self, so_path: Path, meta_path: Path, base_va: int = 0):
        self.so_path = so_path
        self.meta_path = meta_path
        self.base_va = base_va
        self.so = so_path.read_bytes()
        self.meta = meta_path.read_bytes()

        self.magic, self.version = struct.unpack_from("<II", self.meta, 0)
        print(f"[step4:meta] magic=0x{self.magic:08x} ver={self.version} size={len(self.meta)/1048576:.2f} MB")
        print(f"[step4:elf ] so={so_path.name} base_va=0x{self.base_va:x} size={len(self.so)/1048576:.2f} MB")

        self._parse_metadata_tables()
        self.modules: dict[str, tuple[int, int]] = {}
        for dll in ("Assembly-CSharp.dll", "mscorlib.dll", "UnityEngine.CoreModule.dll", "UnityEngine.UIModule.dll"):
            res = self._find_codegen_module((dll + "\x00").encode("ascii"))
            if res:
                self.modules[dll] = res
                print(f"[step4:cgm ] {dll:28s} methodPointers @ 0x{res[0]:x} ({res[1]} methods)")
        if "Assembly-CSharp.dll" not in self.modules or "mscorlib.dll" not in self.modules:
            raise RuntimeError("Failed to locate Assembly-CSharp.dll or mscorlib.dll CodeGenModule")
        self._index_assemblies()

    def _get_str(self, idx: int) -> str:
        p = self.str_off + idx
        end = self.meta.index(b"\x00", p)
        return self.meta[p:end].decode("utf-8", errors="replace")

    def _parse_metadata_tables(self) -> None:
        hdr = struct.unpack_from("<" + "ii" * 32, self.meta, 8)
        def sec(i: int) -> tuple[int, int]:
            return hdr[i * 2], hdr[i * 2 + 1]

        self.str_off, self.str_sz = sec(2)
        self.m_off, self.m_sz = sec(5)
        self.td_off, self.td_sz = sec(19)
        self.img_off, self.img_sz = sec(20)

        self.img_stride = next(
            (s for s in (40, 36, 44, 48) if self.img_sz % s == 0 and self._safe_str_at(self.img_off).endswith(".dll")),
            None,
        )
        self.td_stride = next(
            (s for s in (88, 92, 96, 100, 104, 108) if self.td_sz % s == 0 and self._safe_str_at(self.td_off) == "<Module>"),
            None,
        )
        self.m_stride = None
        for s in (36, 32, 40):
            if self.m_sz % s == 0:
                n0, n1 = self._safe_str_at(self.m_off), self._safe_str_at(self.m_off + s)
                if n0 and n1 and all(32 <= ord(c) < 127 for c in n0 + n1):
                    self.m_stride = s
                    break
        if None in (self.img_stride, self.td_stride, self.m_stride):
            raise RuntimeError(f"Failed to auto-detect metadata strides: img={self.img_stride} td={self.td_stride} m={self.m_stride}")

    def _safe_str_at(self, table_off: int) -> str:
        try:
            idx = struct.unpack_from("<i", self.meta, table_off)[0]
            return self._get_str(idx)
        except Exception:
            return ""

    def _find_codegen_module(self, dll_name_bytes: bytes) -> tuple[int, int] | None:
        pos = 0
        while True:
            idx = self.so.find(dll_name_bytes, pos)
            if idx == -1:
                return None
            pos = idx + 1
            ptr = struct.pack("<Q", self.base_va + idx)
            p2 = 0
            while True:
                hit = self.so.find(ptr, p2)
                if hit == -1:
                    break
                p2 = hit + 8
                if hit % 8 == 0 and hit + 24 <= len(self.so):
                    cnt = struct.unpack_from("<I", self.so, hit + 8)[0]
                    mp_va = struct.unpack_from("<Q", self.so, hit + 16)[0]
                    mp_off = mp_va - self.base_va
                    if 10 < cnt < 500000 and 0 < mp_off < len(self.so) - cnt * 8:
                        return mp_off, cnt

    def _parse_td(self, idx: int) -> dict:
        vals = struct.unpack_from("<22i", self.meta, self.td_off + idx * self.td_stride)
        return {
            "name": self._get_str(vals[0]),
            "method_start": vals[9],
            "method_count": vals[16] & 0xFFFF,
        }

    def _parse_method(self, mi: int) -> dict:
        base = self.m_off + mi * self.m_stride
        if self.m_stride == 36:
            nameIdx, _, _, _, _, _, token, _, _, _, paramCnt = struct.unpack_from("<iiiiiiIHHHH", self.meta, base)
        elif self.m_stride == 32:
            nameIdx, _, _, _, _, token, _, _, _, paramCnt = struct.unpack_from("<iiiiiIHHHH", self.meta, base)
        else:
            raise RuntimeError(f"Unsupported methodDef stride: {self.m_stride}")
        return {"name": self._get_str(nameIdx), "token": token, "param_cnt": paramCnt}

    def _index_assemblies(self) -> None:
        self.methods_by_dll: dict[str, dict[tuple[str, str], list[tuple[int, int, int]]]] = {
            dll: {} for dll in self.modules
        }
        all_rvas: list[int] = []
        img_cnt = self.img_sz // self.img_stride
        for i in range(img_cnt):
            vals = struct.unpack_from("<6i", self.meta, self.img_off + i * self.img_stride)
            img_name = self._get_str(vals[0])
            if img_name not in self.modules:
                continue
            mp_off, mp_cnt = self.modules[img_name]
            target = self.methods_by_dll[img_name]
            for ti in range(vals[2], vals[2] + vals[3]):
                td = self._parse_td(ti)
                ms, mc = td["method_start"], td["method_count"]
                if ms < 0 or mc <= 0:
                    continue
                for mi in range(ms, ms + mc):
                    m = self._parse_method(mi)
                    rid = (m["token"] & 0x00FFFFFF) - 1
                    if 0 <= rid < mp_cnt:
                        va = struct.unpack_from("<Q", self.so, mp_off + rid * 8)[0]
                        if self.base_va < va < self.base_va + len(self.so):
                            rva = va - self.base_va
                            target.setdefault((td["name"], m["name"]), []).append((rva, m["param_cnt"], m["token"]))
                            all_rvas.append(rva)
        self.all_rvas = sorted(set(all_rvas))
        self._rva_to_idx = {r: i for i, r in enumerate(self.all_rvas)}

    def find_method_rvas(self, cls: str, method: str, param_cnt: int | None = None, dll: str = "Assembly-CSharp.dll") -> list[int]:
        cands = self.methods_by_dll.get(dll, {}).get((cls, method), [])
        if param_cnt is not None:
            cands = [c for c in cands if c[1] == param_cnt]
        return [c[0] for c in cands]

    def get_method_rva(self, cls: str, method: str, param_cnt: int | None = None, dll: str = "Assembly-CSharp.dll") -> int:
        rvas = self.find_method_rvas(cls, method, param_cnt=param_cnt, dll=dll)
        if not rvas:
            raise KeyError(f"Method not found: [{dll}] {cls}.{method} (param_cnt={param_cnt})")
        return rvas[0]

    def get_method_range(self, rva: int, max_len: int = 0x10000) -> tuple[int, int]:
        idx = self._rva_to_idx.get(rva)
        if idx is not None and idx + 1 < len(self.all_rvas):
            return rva, min(self.all_rvas[idx + 1], rva + max_len)
        return rva, rva + max_len

    def insn(self, rva: int) -> int:
        return struct.unpack_from("<I", self.so, rva)[0]

    def raw(self, rva: int, length: int) -> bytes:
        return self.so[rva : rva + length]


# ---------------------------------------------------------------------------
# 1. Static binary silencers (Telemetry / Ads / Boot Copyright Notice)
# ---------------------------------------------------------------------------
def apply_static_silencers(az: Il2CppAnalyzer, out_so: Path, remove_boot_notice: bool = True) -> int:
    buf = bytearray(az.so)
    targets = list(TELEMETRY_AD_SILENCERS)
    if remove_boot_notice:
        targets.extend(BOOT_NOTICE_SILENCERS)

    patched = 0
    skipped = []
    for cls, method, ret_zero in targets:
        rvas = az.find_method_rvas(cls, method)
        if not rvas:
            skipped.append(f"{cls}.{method}")
            continue
        for rva in rvas:
            if ret_zero:
                struct.pack_into("<2I", buf, rva, 0x52800000, 0xD65F03C0)  # mov w0, #0; ret
            else:
                struct.pack_into("<I", buf, rva, 0xD65F03C0)               # ret
            patched += 1

    # Pin StudioBootPage notice CanvasGroup alpha to 0.0f in StudioBootPage.Update (no NRE!)
    if remove_boot_notice:
        upd_rvas = az.find_method_rvas("StudioBootPage", "Update")
        set_alpha_rvas = set(az.find_method_rvas("CanvasGroup", "set_alpha", dll="UnityEngine.UIModule.dll"))
        if upd_rvas and set_alpha_rvas:
            s, e = az.get_method_range(upd_rvas[0], 0x800)
            alpha_patched = False
            for pc in range(s + 8, e, 4):
                kind, tgt = decode_b_bl_target(pc, az.insn(pc))
                if kind == "bl" and tgt in set_alpha_rvas:
                    # Replace the float instruction right before `mov x1, xzr; bl CanvasGroup.set_alpha`
                    # (typically `fadd s0, s1, s0` at pc-8) with `fmov s0, wzr` (0x1E2703E0 -> 0.0f)
                    patch_pc = pc - 8 if az.insn(pc - 4) == 0xAA1F03E1 else pc - 4
                    struct.pack_into("<I", buf, patch_pc, 0x1E2703E0)
                    patched += 1
                    alpha_patched = True
                    print(f"[step4:silence] Pinned StudioBootPage.Update notice alpha to 0.0f @ 0x{patch_pc:x}")
                    break
            if not alpha_patched:
                print("[step4:silence] WARN: CanvasGroup.set_alpha call not found in StudioBootPage.Update")

    out_so.parent.mkdir(parents=True, exist_ok=True)
    out_so.write_bytes(buf)
    print(f"[step4:silence] Patched {patched} C# methods (telemetry/ads/boot-notice) -> {out_so}")
    if skipped:
        print(f"[step4:silence] Skipped absent methods in this version ({len(skipped)}): {', '.join(skipped)}")
    return patched


# ---------------------------------------------------------------------------
# 2. Dynamic Godmode (45 patches) + Speed/TimeScale + Native Settings RVAs
# ---------------------------------------------------------------------------
def build_godmode_patches(az: Il2CppAnalyzer, prop_max: int) -> list[tuple[str, int, bytes, bytes, str]]:
    patches: list[tuple[str, int, bytes, bytes, str]] = []

    def add(name: str, rva: int, patch_bytes: bytes, comment: str = "") -> None:
        patches.append((name, rva, az.raw(rva, len(patch_bytes)), patch_bytes, comment))

    # --- Group 1: Godmode + Float (1-11) ---
    add("Ball.get_IsImmortal", az.get_method_rva("Ball", "get_IsImmortal"), MOV_W0_1, "-> mov w0, #1")
    add("Ball.get_IsNotImmortal", az.get_method_rva("Ball", "get_IsNotImmortal"), MOV_W0_0 + RET_BYTES, "-> mov w0, #0; ret")

    cf_start, cf_end = az.get_method_range(az.get_method_rva("Ball", "CanFall"), 0x10000)
    canfall_site = next((pc for pc in range(cf_end - 4, cf_start - 4, -4) if (az.insn(pc) & 0xFFFFFC1F) == 0x12000000), None)
    if canfall_site is None:
        raise RuntimeError("Ball.CanFall epilogue `and w0, wN, #1` not found")
    add("Ball.CanFall(epilogue)", canfall_site, MOV_W0_0, "and w0, wN, #1 -> mov w0, #0")

    add("Ball.checkOutLine", az.get_method_rva("Ball", "checkOutLine"), MOV_W0_0 + RET_BYTES, "-> mov w0, #0; ret")
    add("Ball.Fall", az.get_method_rva("Ball", "Fall"), RET_BYTES, "-> ret")
    add("Ball.Destroy", az.get_method_rva("Ball", "Destroy"), RET_BYTES, "-> ret")
    add("Ball.OnDeath", az.get_method_rva("Ball", "OnDeath"), RET_BYTES, "-> ret")
    add("GameManager.FallToDeath", az.get_method_rva("GameManager", "FallToDeath"), RET_BYTES, "-> ret")
    add("GameManager.KillBall", az.get_method_rva("GameManager", "KillBall"), RET_BYTES, "-> ret")
    add("GameManager.OnDeath", az.get_method_rva("GameManager", "OnDeath"), RET_BYTES, "-> ret")
    add("GameManager.CthulhuDeath", az.get_method_rva("GameManager", "CthulhuDeath"), RET_BYTES, "-> ret")

    # --- Group 2: Full Diamond & Crown Settlement (12-20) ---
    progress_set_rva = az.get_method_rva("Progress", "Set", param_cnt=2)
    for label, mname, require_progress_set in [
        ("Progress.SetProgressFor", "SetProgressFor", True),
        ("Progress.SetSmallProg", "SetSamllProgressFor", True),
        ("Progress.SetWeekProg", "SetWeekProgressFor", False),
    ]:
        found = None
        for rva_cand in az.find_method_rvas("ProgressManager", mname):
            s, e = az.get_method_range(rva_cand, 0x10000)
            for pc in range(s, e, 4):
                kind, tgt = decode_b_bl_target(pc, az.insn(pc))
                is_match = (kind in ("b", "bl") and tgt == progress_set_rva) if require_progress_set else (kind == "b" and (tgt < s or tgt >= e))
                if is_match:
                    for back in range(pc - 8, max(s, pc - 0x60), -4):
                        i1, i2 = az.insn(back), az.insn(back + 4)
                        if (i1 & 0xFFE0FFFF) == 0x2A0003E1 and (i2 & 0xFFE0FFFF) == 0x2A0003E2:
                            found = back
                            break
                    if found:
                        break
            if found:
                break
        if found is None:
            raise RuntimeError(f"ProgressManager.{mname} pattern not found")
        add(label, found, MOV_W1_100 + MOV_W2_3, "-> mov w1, #100; mov w2, #3")

    for label, cls, mname, expected_rd in [
        ("ResultNormal.Crowns", "ResultNormalViewModule", "OnOpen", 1),
        ("ResultNormal.Diamonds", "ResultNormalViewModule", "SetProgress", None),
        ("ResultDouble.Crowns", "ResultDoubleRewardViewModule", "OnOpen", 1),
        ("ResultDouble.Diamonds", "ResultDoubleRewardViewModule", "SetProgress", None),
    ]:
        s, e = az.get_method_range(az.get_method_rva(cls, mname), 0x10000)
        found = None
        for pc in range(s, e, 4):
            w = az.insn(pc)
            if (w & 0xFFE0FC00) == 0x1A80B000:
                rd, rm = w & 0x1F, (w >> 16) & 0x1F
                if expected_rd is None or rd == expected_rd:
                    found = (pc, rd, rm)
                    break
        if found is None:
            raise RuntimeError(f"{cls}.{mname} csel lt pattern not found")
        pc, rd, rm = found
        add(label, pc, encode_mov_w_reg(rd, rm), f"csel -> mov w{rd}, w{rm}")

    reach_rva = az.get_method_rva("Attempt", "ReachFinish")
    s, e = az.get_method_range(az.get_method_rva("LevelProgressRecord", "CompleteCurrentLevel"), 0x10000)
    bl_pc = next((pc for pc in range(s, e, 4) if decode_b_bl_target(pc, az.insn(pc)) == ("bl", reach_rva)), None)
    if bl_pc is None:
        raise RuntimeError("LevelProgressRecord.CompleteCurrentLevel -> Attempt.ReachFinish call not found")
    reg_gems = reg_crowns = w1_pc = w2_pc = None
    for pc in range(bl_pc - 4, max(s, bl_pc - 0x40), -4):
        w = az.insn(pc)
        if reg_gems is None and (w & 0xFFE0FFFF) == 0x2A0003E3:
            reg_gems = (w >> 16) & 0x1F
        if reg_crowns is None and (w & 0xFFE0FFFF) == 0x2A0003E4:
            reg_crowns = (w >> 16) & 0x1F
        if w1_pc is None and (((w & 0xFFE0FFFF) == 0x2A0003E1) or ((w & 0xFFC0001F) == 0xB9400001)):
            w1_pc = pc
        if w2_pc is None and (((w & 0xFFE0FFFF) == 0x2A0003E2) or ((w & 0xFFC0001F) == 0xB9400002)):
            w2_pc = pc
    if None in (reg_gems, reg_crowns, w1_pc, w2_pc):
        raise RuntimeError("Failed to decode LevelProgressRecord.CompleteCurrentLevel args")
    add("LevelRecord.TotalGems", w1_pc, encode_mov_w_reg(1, reg_gems), f"-> mov w1, w{reg_gems}")
    add("LevelRecord.TotalCrowns", w2_pc, encode_mov_w_reg(2, reg_crowns), f"-> mov w2, w{reg_crowns}")

    # --- Group 3: Lock Props at Max (21-45) ---
    int32_parse_rvas = set(az.find_method_rvas("Int32", "Parse", dll="mscorlib.dll"))
    if not int32_parse_rvas:
        raise RuntimeError("mscorlib.dll Int32.Parse not found")

    mov_w0_max = encode_mov_w_imm(0, prop_max)
    for label, mname in [
        ("PropUtil.Get_Ball", "get_Get_Ball"),
        ("PropUtil.Get_Shield", "get_Get_Shield"),
        ("PropUtil.Get_Levitate", "get_Get_Levitate"),
        ("PropUtil.Get_YaoShi", "get_Get_YaoShi"),
        ("PropUtil.Get_Fuhuo", "get_Get_Fuhuo"),
        ("PropUtil.Get_Diamond", "get_Get_Diamond"),
        ("PropUtil.Get_SuperHeart", "get_Super_Heart"),
        ("PropUtil.Get_Fragment", "get_Get_Fragment"),
        ("PropUtil.Get_RoleFrag", "get_Role_Fragment"),
        ("PropUtil.Get_LevelFrag", "get_Level_Fragment"),
    ]:
        s, e = az.get_method_range(az.get_method_rva("PropUtil", mname), 0x800)
        hit = next((pc for pc in range(s, e, 4) if decode_b_bl_target(pc, az.insn(pc))[0] == "bl" and decode_b_bl_target(pc, az.insn(pc))[1] in int32_parse_rvas), None)
        if hit is None:
            raise RuntimeError(f"PropUtil.{mname} Int32.Parse call not found")
        add(label, hit, mov_w0_max, f"bl Int32.Parse -> mov w0, #{prop_max}")

    for label, mname in [
        ("PropUtil.Set_Ball", "Set_Ball"),
        ("PropUtil.Set_Shield", "Set_Shield"),
        ("PropUtil.Set_Levitate", "Set_Levitate"),
        ("PropUtil.Set_YaoShi", "Set_YaoShi"),
        ("PropUtil.Set_Fuhuo", "Set_Fuhuo"),
        ("PropUtil.Set_Diamond", "Set_Diamond"),
        ("PropUtil.Set_Fragment", "Set_Fragment"),
    ]:
        s, e = az.get_method_range(az.get_method_rva("PropUtil", mname), 0x800)
        sp_off = next((((az.insn(pc) >> 10) & 0xFFF) * 4 for pc in range(s, min(e, s + 0x40), 4) if (az.insn(pc) & 0xFFC003FF) == 0xB90003E0), None)
        if sp_off is None:
            raise RuntimeError(f"PropUtil.{mname} str w0, [sp, #off] not found")
        slot1 = slot2 = reg_r = None
        for pc in range(s + 0x40, e - 8, 4):
            w = az.insn(pc)
            if (w & 0xFFFFFFE0) == 0xB940E000:
                rt = w & 0x1F
                if az.insn(pc + 4) == (0x35000040 | rt):
                    slot1, slot2, reg_r = pc, pc + 4, rt
                    break
                if az.insn(pc + 8) == (0x35000040 | rt):
                    slot1, slot2, reg_r = pc, pc + 8, rt
                    break
        if slot1 is None:
            raise RuntimeError(f"PropUtil.{mname} init-check slot not found")
        mov_r_max, str_r_sp = encode_mov_w_imm(reg_r, prop_max), encode_str_w_sp(reg_r, sp_off)
        if slot2 == slot1 + 4:
            add(label, slot1, mov_r_max + str_r_sp, f"-> mov w{reg_r}, #{prop_max}; str w{reg_r}, [sp, #0x{sp_off:x}]")
        else:
            add(f"{label}(1)", slot1, mov_r_max, f"-> mov w{reg_r}, #{prop_max}")
            add(f"{label}(2)", slot2, str_r_sp, f"-> str w{reg_r}, [sp, #0x{sp_off:x}]")

    for label, mname in [
        ("PropUtil.Set_SuperHeart", "set_Super_Heart"),
        ("PropUtil.Set_RoleFrag", "set_Role_Fragment"),
        ("PropUtil.Set_LevelFrag", "set_Level_Fragment"),
    ]:
        s, e = az.get_method_range(az.get_method_rva("PropUtil", mname), 0x400)
        hit = next(((pc, az.insn(pc) & 0x1F) for pc in range(s, min(e, s + 0x40), 4) if (az.insn(pc) & 0xFFFFFFE0) == 0x2A0003E0 and (az.insn(pc) & 0x1F) != 0), None)
        if hit is None:
            raise RuntimeError(f"PropUtil.{mname} mov wR, w0 not found")
        add(label, hit[0], encode_mov_w_imm(hit[1], prop_max), f"mov w{hit[1]}, w0 -> mov w{hit[1]}, #{prop_max}")

    s, e = az.get_method_range(az.get_method_rva("PropUtil", "addProp"), 0x1000)
    parse_pc = next((pc for pc in range(s, e, 4) if decode_b_bl_target(pc, az.insn(pc))[0] == "bl" and decode_b_bl_target(pc, az.insn(pc))[1] in int32_parse_rvas), None)
    if parse_pc is None:
        raise RuntimeError("PropUtil.addProp Int32.Parse not found")
    add_hit = next(((pc, az.insn(pc) & 0x1F) for pc in range(parse_pc + 4, min(e, parse_pc + 0x40), 4) if (az.insn(pc) & 0xFFE0FFE0) == 0x0B000000), None)
    if add_hit is None:
        raise RuntimeError("PropUtil.addProp add wD, w0, wM not found")
    add("PropUtil.addProp", add_hit[0], encode_mov_w_imm(add_hit[1], prop_max), f"add -> mov w{add_hit[1]}, #{prop_max}")

    s, e = az.get_method_range(az.get_method_rva("PropElementMgr", "AddProp"), 0x800)
    tbz_pc = add_pc = add_rd = None
    for pc in range(s, e - 12, 4):
        if (az.insn(pc) & 0xFFF8001F) == 0x36000000:
            for j in range(pc + 4, min(e, pc + 0x18), 4):
                wj = az.insn(j)
                if (wj & 0xFFE0FC00) == 0x0B000000:
                    tbz_pc, add_pc, add_rd = pc, j, wj & 0x1F
                    break
            if tbz_pc:
                break
    if tbz_pc is None:
        raise RuntimeError("PropElementMgr.AddProp tbz + add not found")
    add("PropElemMgr.AddProp(1)", tbz_pc, NOP_BYTES, "tbz -> nop")
    add("PropElemMgr.AddProp(2)", add_pc, encode_mov_w_imm(add_rd, prop_max), f"add -> mov w{add_rd}, #{prop_max}")

    s, e = az.get_method_range(az.get_method_rva("PropElementMgr", "ReduceProp"), 0x800)
    red_hit = None
    for pc in range(s, e - 12, 4):
        w1, w2 = az.insn(pc), az.insn(pc + 4)
        if (w1 & 0xFFE0FC00) == 0x4B000000 and (w2 & 0xFF000000) == 0x37000000:
            rd = w1 & 0x1F
            sp_off = 0xC
            for k in range(max(s, pc - 0x20), min(e, pc + 0x20), 4):
                wk = az.insn(k)
                if (wk & 0xFFC003E0) in (0xB94003E0, 0xB90003E0):
                    cand = ((wk >> 10) & 0xFFF) * 4
                    if cand < 0x40:
                        sp_off = cand
                        break
            red_hit = (pc, rd, sp_off)
            break
    if red_hit is None:
        raise RuntimeError("PropElementMgr.ReduceProp sub + tbnz not found")
    pc, rd, sp_off = red_hit
    add("PropElemMgr.ReduceProp", pc, encode_mov_w_imm(rd, prop_max) + encode_str_w_sp(rd, sp_off), f"-> mov w{rd}, #{prop_max}; str w{rd}, [sp, #0x{sp_off:x}]")
    return patches


def resolve_timescale_hook(az: Il2CppAnalyzer) -> tuple[int, int, bytes, int, bytes]:
    hold_rva = az.get_method_rva("GameInput", "HoldOnScreen")
    speed_rva = az.get_method_rva("SpeedModeDataModule", "GetSpeedNum")
    ts_rva = None
    for off in range(hold_rva, hold_rva + 0x400, 4):
        kind, tgt = decode_b_bl_target(off, az.insn(off))
        if kind == "bl" and tgt == speed_rva:
            for off2 in range(off + 4, off + 20, 4):
                k2, t2 = decode_b_bl_target(off2, az.insn(off2))
                if k2 == "bl":
                    ts_rva = t2
                    break
            break
    if ts_rva is None:
        raise RuntimeError("Failed to locate Time.set_timeScale from GameInput.HoldOnScreen")
    res = decode_adrp_page(ts_rva + 8, az.insn(ts_rva + 8))
    if not res:
        raise RuntimeError("Unexpected Time.set_timeScale prologue")
    _, page = res
    imm12 = ((az.insn(ts_rva + 12) >> 10) & 0xFFF) * 8
    cache_rva = page + imm12
    return ts_rva, cache_rva, az.raw(ts_rva, 40), speed_rva, az.raw(speed_rva, 16)


def resolve_native_settings_rvas(az: Il2CppAnalyzer) -> dict[str, str] | None:
    """Dynamically resolve all 16 RVAs + 4 prologue words for Native Settings & One-Click Perfect-All."""
    try:
        lang_rva = az.get_method_rva("SettingViewModule", "OnLanguageChange", param_cnt=0)
        upd_rva = az.get_method_rva("SettingViewModule", "OnCheckTapTapUpdate", param_cnt=1)
        fb_rva = az.get_method_rva("SettingViewModule", "ClickFeedback", param_cnt=1)
        late_rva = az.get_method_rva("StudioSettingsPage", "LateUpdate", param_cnt=0)
        refresh_rva = az.get_method_rva("StudioSettingsPage", "RefreshValues", param_cnt=0)
        uilabel_rva = az.get_method_rva("UILabel", "set_text", param_cnt=1)
        diam_rva = az.get_method_rva("DiamondCrownUtil", "GetDiamondsByWorld", param_cnt=1)
        get_tbl_rva = az.get_method_rva("LocalModelManager", "GetLevels_levelTableModelInstance", param_cnt=0)
        get_elem_rva = az.get_method_rva("Levels_levelTableModel", "GetElementById", param_cnt=1)
        restore_rva = az.get_method_rva("ProgressManager", "RestoreAccountProgress", param_cnt=4)
        rec_save_rva = az.get_method_rva("LevelProgressRecord", "Save", param_cnt=2)
        rec_owner_rva = az.get_method_rva("LevelProgressRecord", "ProfileOwner", param_cnt=0)
        perf_rec_rva = az.get_method_rva("ProfilePerfectSave", "RecordLocal", param_cnt=2)
        prefs_save_rva = az.get_method_rva("PlayerPrefs", "Save", param_cnt=0, dll="UnityEngine.CoreModule.dll")
    except KeyError as e:
        print(f"[step4:settings] WARN: Native settings hook disabled ({e})")
        return None

    # Auto-decode Singleton<LocalModelManager>.get_Instance and its metadata slot from GetDiamondsByWorld
    s, e = az.get_method_range(diam_rva, 0x180)
    singleton_get_rva = None
    singleton_slot_rva = None
    adrp_pages: dict[int, int] = {}
    reg_slots: dict[int, int] = {}
    prev_bl = None
    prev_ldr_reg = None

    for pc in range(s, e, 4):
        w = az.insn(pc)
        ad = decode_adrp_page(pc, w)
        if ad is not None:
            adrp_pages[ad[0]] = ad[1]
            continue
        # LDR Xt, [Xn, #imm12*8] (64-bit unsigned offset: 0xF9400000)
        if (w & 0xFFC00000) == 0xF9400000:
            rt = w & 0x1F
            rn = (w >> 5) & 0x1F
            imm = ((w >> 10) & 0xFFF) * 8
            if rn in adrp_pages and imm != 0:
                reg_slots[rt] = adrp_pages[rn] + imm
            elif rt == 0 and imm == 0 and rn in reg_slots:
                prev_ldr_reg = rn
            continue
        kind, tgt = decode_b_bl_target(pc, w)
        if kind == "bl":
            if tgt == get_tbl_rva and prev_bl is not None and prev_ldr_reg in reg_slots:
                singleton_get_rva = prev_bl
                singleton_slot_rva = reg_slots[prev_ldr_reg]
                break
            prev_bl = tgt

    if singleton_get_rva is None or singleton_slot_rva is None:
        print("[step4:settings] WARN: Failed to decode Singleton<LocalModelManager> slot; disabling native settings hooks")
        return None

    def fmt_words(rva: int) -> str:
        ws = struct.unpack_from("<4I", az.so, rva)
        return "{" + ", ".join(f"0x{x:08x}U" for x in ws) + "}"

    print(
        f"[step4:settings] Resolved all 16 Native Settings/Perfect-All RVAs "
        f"(slot=0x{singleton_slot_rva:x}, singleton=0x{singleton_get_rva:x})"
    )
    return {
        "__ENABLE_NATIVE_SETTINGS__": "1",
        "__SETTING_ON_LANG_CHANGE_RVA__": f"0x{lang_rva:x}ULL",
        "__SETTING_ON_CHECK_UPDATE_RVA__": f"0x{upd_rva:x}ULL",
        "__SETTING_CLICK_FEEDBACK_RVA__": f"0x{fb_rva:x}ULL",
        "__STUDIO_LATE_UPDATE_RVA__": f"0x{late_rva:x}ULL",
        "__UILABEL_SET_TEXT_RVA__": f"0x{uilabel_rva:x}ULL",
        "__STUDIO_REFRESH_VALUES_RVA__": f"0x{refresh_rva:x}ULL",
        "__DIAMOND_GET_BY_WORLD_RVA__": f"0x{diam_rva:x}ULL",
        "__SINGLETON_LOCAL_MODEL_SLOT__": f"0x{singleton_slot_rva:x}ULL",
        "__SINGLETON_GET_INSTANCE_RVA__": f"0x{singleton_get_rva:x}ULL",
        "__GET_LEVEL_TABLE_MODEL_RVA__": f"0x{get_tbl_rva:x}ULL",
        "__LEVEL_TABLE_GET_BY_ID_RVA__": f"0x{get_elem_rva:x}ULL",
        "__PROGRESS_RESTORE_ACCOUNT_RVA__": f"0x{restore_rva:x}ULL",
        "__RECORD_SAVE_RVA__": f"0x{rec_save_rva:x}ULL",
        "__RECORD_PROFILE_OWNER_RVA__": f"0x{rec_owner_rva:x}ULL",
        "__PROFILE_PERFECT_RECORD_RVA__": f"0x{perf_rec_rva:x}ULL",
        "__PLAYERPREFS_SAVE_RVA__": f"0x{prefs_save_rva:x}ULL",
        "__MAX_LEVEL_ID__": "320",
        "__SETTING_ON_LANG_ORIG__": fmt_words(lang_rva),
        "__SETTING_ON_UPDATE_ORIG__": fmt_words(upd_rva),
        "__SETTING_CLICK_FB_ORIG__": fmt_words(fb_rva),
        "__STUDIO_LATE_UPDATE_ORIG__": fmt_words(late_rva),
    }


def _infer_group(name: str) -> str:
    if name in ("Ball.CanFall(epilogue)", "Ball.checkOutLine"):
        return "float"
    if name.startswith(("Ball.", "GameManager.")):
        return "god"
    if name.startswith(("Progress.", "Result", "LevelRecord.")):
        return "reward"
    for kw, grp in [
        ("Ball", "ball"), ("Shield", "shield"), ("Levitate", "levitate"),
        ("YaoShi", "yaoshi"), ("Fuhuo", "fuhuo"), ("Diamond", "diamond"),
        ("SuperHeart", "superheart"), ("Frag", "frag"),
    ]:
        if kw in name:
            return grp
    return "generic"


def _fmt_bytes(b: bytes) -> str:
    return "{" + ",".join(f"0x{x:02x}" for x in b) + "}"


def render_and_compile_mod(
    az: Il2CppAnalyzer,
    out_dir: Path,
    prop_max: int = DEFAULT_PROP_MAX,
    ndk_clang: str | None = None,
    javac_exe: str | None = None,
    d8_exe: str | None = None,
    android_jar: str | None = None,
) -> tuple[Path, Path]:
    encode_mov_w_imm(0, prop_max)
    patches = build_godmode_patches(az, prop_max)
    ts_rva, ts_cache_rva, ts_orig, speed_rva, speed_orig = resolve_timescale_hook(az)
    settings_map = resolve_native_settings_rvas(az)

    print(f"[step4:mod] Resolved {len(patches)} godmode patches + speed/timeScale (0x{ts_rva:x} / 0x{speed_rva:x})")

    lines = []
    for idx, (name, rva, orig, patch, comment) in enumerate(patches, 1):
        grp = _infer_group(name)
        lines.append(f'    /* {idx}. [{grp}] {name}: {comment} */')
        lines.append(f'    {{ "{name}", "{grp}", 0x{rva:08x}, {len(patch)}, {_fmt_bytes(orig)}, {_fmt_bytes(patch)} }},')

    tpl_path = PROJECT_ROOT / "native" / "mod" / "godmode_jni_template.c"
    c_src = tpl_path.read_text(encoding="utf-8")

    repl = {
        "__PROP_MAX_DEC__": str(prop_max),
        "__PROP_MAX_HEX__": f"0x{prop_max:08x}",
        "__TIMESCALE_RVA__": f"0x{ts_rva:08x}",
        "__TIMESCALE_CACHE_RVA__": f"0x{ts_cache_rva:08x}",
        "__TIMESCALE_ORIG__": _fmt_bytes(ts_orig),
        "__SPEED_RVA__": f"0x{speed_rva:08x}",
        "__SPEED_ORIG__": _fmt_bytes(speed_orig),
        "__PATCH_ENTRIES__": "\n".join(lines),
    }
    if settings_map:
        repl.update(settings_map)
    else:
        for k in (
            "__ENABLE_NATIVE_SETTINGS__", "__SETTING_ON_LANG_CHANGE_RVA__", "__SETTING_ON_CHECK_UPDATE_RVA__",
            "__SETTING_CLICK_FEEDBACK_RVA__", "__STUDIO_LATE_UPDATE_RVA__", "__UILABEL_SET_TEXT_RVA__",
            "__STUDIO_REFRESH_VALUES_RVA__", "__DIAMOND_GET_BY_WORLD_RVA__", "__SINGLETON_LOCAL_MODEL_SLOT__",
            "__SINGLETON_GET_INSTANCE_RVA__", "__GET_LEVEL_TABLE_MODEL_RVA__", "__LEVEL_TABLE_GET_BY_ID_RVA__",
            "__PROGRESS_RESTORE_ACCOUNT_RVA__", "__RECORD_SAVE_RVA__", "__RECORD_PROFILE_OWNER_RVA__",
            "__PROFILE_PERFECT_RECORD_RVA__", "__PLAYERPREFS_SAVE_RVA__", "__MAX_LEVEL_ID__",
        ):
            repl[k] = "0"
        for k in ("__SETTING_ON_LANG_ORIG__", "__SETTING_ON_UPDATE_ORIG__", "__SETTING_CLICK_FB_ORIG__", "__STUDIO_LATE_UPDATE_ORIG__"):
            repl[k] = "{0,0,0,0}"

    for k, v in repl.items():
        c_src = c_src.replace(k, v)

    out_dir.mkdir(parents=True, exist_ok=True)
    gen_c = out_dir / "godmode_jni.c"
    gen_c.write_text(c_src, encoding="utf-8", newline="\n")

    tmp_dir = ensure_tmp_dir()
    out_so = out_dir / "libgodmode.so"
    clang = find_ndk_clang(api_level=24, explicit=ndk_clang)
    print(f"[step4:mod] Compiling {gen_c.name} -> {out_so}")
    run_cmd(clang + ["-O2", "-shared", "-fPIC", str(gen_c), "-llog", "-ldl", "-o", str(out_so)], tmp_dir=tmp_dir)

    # Compile GodmodeOverlay.java -> classes5_godmode.dex
    java_src = PROJECT_ROOT / "native" / "mod" / "GodmodeOverlay.java"
    cls_dir = tmp_dir / "step4_mod_classes"
    dex_dir = tmp_dir / "step4_mod_dex"
    for d in (cls_dir, dex_dir):
        if d.exists():
            shutil.rmtree(d)
        d.mkdir(parents=True, exist_ok=True)

    javac = find_javac(javac_exe)
    d8 = find_d8(d8_exe)
    ajar = find_android_jar(android_jar)
    print(f"[step4:mod] Compiling {java_src.name} -> classes5_godmode.dex")
    run_cmd([javac, "-encoding", "UTF-8", "-source", "8", "-target", "8", "-cp", ajar, "-d", str(cls_dir), str(java_src)], tmp_dir=tmp_dir)

    class_files = [str(p) for p in cls_dir.rglob("*.class")]
    d8_cmd = ["cmd", "/c", d8] if (os.name == "nt" and d8.lower().endswith(".bat")) else [d8]
    run_cmd(d8_cmd + ["--min-api", "24", "--lib", ajar, "--output", str(dex_dir)] + class_files, tmp_dir=tmp_dir, ensure_jdk=True)

    out_dex = out_dir / "classes5_godmode.dex"
    shutil.copy2(dex_dir / "classes.dex", out_dex)
    shutil.rmtree(cls_dir, ignore_errors=True)
    shutil.rmtree(dex_dir, ignore_errors=True)
    print(f"[step4:mod] Built {out_so.name} ({out_so.stat().st_size} B) + {out_dex.name} ({out_dex.stat().st_size} B)")
    return out_so, out_dex


def run_step4(
    il2cpp_so: Path,
    metadata_path: Path,
    out_dir: Path,
    base_va: int = 0,
    prop_max: int = DEFAULT_PROP_MAX,
    remove_boot_notice: bool = True,
    build_mod: bool = True,
    ndk_clang: str | None = None,
    javac_exe: str | None = None,
    d8_exe: str | None = None,
    android_jar: str | None = None,
) -> Path:
    az = Il2CppAnalyzer(il2cpp_so, metadata_path, base_va=base_va)
    apply_static_silencers(az, out_dir / "libil2cpp_purged.so", remove_boot_notice=remove_boot_notice)
    if build_mod:
        render_and_compile_mod(
            az, out_dir, prop_max=prop_max,
            ndk_clang=ndk_clang, javac_exe=javac_exe, d8_exe=d8_exe, android_jar=android_jar,
        )
    return out_dir


def main() -> None:
    p = argparse.ArgumentParser(description="Step 4: Cross-version IL2CPP silencer & native mod compiler")
    p.add_argument("--il2cpp-so", default="workspace/rebuilt_elf/libil2cpp.so")
    p.add_argument("--metadata", default="workspace/dump/decrypted_assets/assets/bin/Data/Managed/Metadata/global-metadata.dat")
    p.add_argument("--out-dir", default="workspace/patched_il2cpp")
    p.add_argument("--base-va", default="0x0", help="0x0 for rebuilt ELF; runtime base for raw memory dump")
    p.add_argument("--prop-max", type=int, default=DEFAULT_PROP_MAX)
    p.add_argument("--keep-boot-notice", action="store_true")
    p.add_argument("--no-mod", action="store_true")
    p.add_argument("--ndk-clang")
    p.add_argument("--javac")
    p.add_argument("--d8")
    p.add_argument("--android-jar")
    args = p.parse_args()

    meta_p = resolve_path(args.metadata)
    if not meta_p.is_file():
        fallback = resolve_path("workspace/dump/global-metadata.dat")
        if fallback.is_file():
            meta_p = fallback

    run_step4(
        il2cpp_so=resolve_path(args.il2cpp_so),
        metadata_path=meta_p,
        out_dir=resolve_path(args.out_dir),
        base_va=int(args.base_va, 16),
        prop_max=args.prop_max,
        remove_boot_notice=not args.keep_boot_notice,
        build_mod=not args.no_mod,
        ndk_clang=args.ndk_clang,
        javac_exe=args.javac,
        d8_exe=args.d8,
        android_jar=args.android_jar,
    )


if __name__ == "__main__":
    main()
