#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Step 3 [Universal]: End-to-end DEX & AndroidManifest.xml patching and physical SDK purge from ORIGINAL APK.

Starting directly from an untouched original APK, this step:
  1. Decompiles DEX + Manifest with apktool.jar (isolated temp dir).
  2. Physically removes TapSDK compliance/login/update gates & unlocks shop IAP immediately.
  3. Disables the white static splash screen (16+ CADPA age rating, vendor logo, health advice).
  4. Hooks AppActivity.onCreate() to attach com.rs.godmode.GodmodeOverlay (offline-ready sync + mod UI).
  5. Cleanly stubs all telemetry/ad/internalpush bridge classes and deletes 47 junk SDK packages.
  6. Audits all surviving smali files to enforce ZERO dangling class references.
  7. Purifies AndroidManifest.xml (strips invasive permissions, <queries>, junk components, meta-data,
     unity.splash-enable/mode, and any dangling <activity-alias>).
  8. Rebuilds via apktool and extracts purified classes*.dex + binary AndroidManifest.xml.
"""

import argparse
import hashlib
import io
import os
import re
import shutil
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path

from .common import (
    find_apktool_jar,
    find_java,
    get_ascii_safe_tmp_dir,
    resolve_path,
    run_cmd,
)

# =========================================================================
# Physically purged third-party ad, telemetry, anti-addiction, OAID, pay SDKs
# =========================================================================
DELETE_SDK_DIRS = [
    # ByteDance / Pangle / Volcengine
    "com/bytedance", "com/bykv", "com/byted", "com/ss", "ms/bz", "com/volcengine",
    # Kuaishou / Kwad / Kwai
    "com/kwad", "com/kuaishou", "com/kwai", "com/yxcorp",
    # Tencent GDT / QQ
    "com/qq", "com/tencent",
    # Sigmob / Windmill / Tramini / AnyThink
    "com/sigmob", "com/windmill", "com/czhj", "com/tramini", "com/anythink",
    # Foreign mediation
    "com/mopub", "com/ironsource", "com/moat", "com/google/android/gms/ads", "com/google/ads",
    # TapTap / TapDB / TDS
    "com/taptap", "com/tapdb", "com/tds",
    # Analytics & crash reporters
    "com/umeng", "umeng", "cn/thinkingdata", "com/xsj", "com/crasheye",
    # Payment & anti-addiction
    "com/alipay", "com/antiaddiction", "com/m3839", "do2",
    # OEM OAID fingerprinters
    "com/bun", "com/huawei", "com/heytap", "com/asus", "com/samsung",
    "com/meizu", "com/vivo", "com/zui", "com/netease",
    # Cheetah telemetry & internal cross-promo
    "com/cmplay/kinfoc", "com/cmplay/internalpush", "com/cleanmaster", "com/cmcm",
]

BAD_MANIFEST_PERMS = {
    "android.permission.QUERY_ALL_PACKAGES",
    "android.permission.REQUEST_INSTALL_PACKAGES",
    "android.permission.READ_MEDIA_IMAGES",
    "android.permission.READ_MEDIA_VIDEO",
    "android.permission.READ_MEDIA_AUDIO",
    "android.permission.CHANGE_WIFI_STATE",
    "android.permission.ACCESS_FINE_LOCATION",
    "android.permission.ACCESS_COARSE_LOCATION",
    "android.permission.READ_PHONE_STATE",
    "android.permission.GET_TASKS",
    "android.permission.READ_EXTERNAL_STORAGE",
    "android.permission.WRITE_EXTERNAL_STORAGE",
    "com.google.android.gms.permission.AD_ID",
    "com.asus.msa.SupplementaryDID.ACCESS",
    "freemme.permission.msa",
}

BAD_COMPONENT_PREFIXES = (
    "com.bytedance.", "com.byted.", "com.bykv.", "com.ss.", "ms.bz.", "com.volcengine.",
    "com.kwad.", "com.kuaishou.", "com.kwai.", "com.yxcorp.",
    "com.qq.", "com.tencent.",
    "com.sigmob.", "com.windmill.", "com.czhj.", "com.tramini.", "com.anythink.",
    "com.mopub.", "com.ironsource.", "com.moat.",
    "com.taptap.", "com.tapdb.", "com.tds.",
    "com.umeng.", "umeng.", "cn.thinkingdata.", "com.xsj.", "com.crasheye.",
    "com.alipay.", "com.antiaddiction.", "com.m3839.", "do2.",
    "com.huawei.", "com.bun.", "com.heytap.", "com.asus.", "com.samsung.",
    "com.meizu.", "com.vivo.", "com.zui.", "com.netease.",
    "com.cmplay.kinfoc.", "com.cmplay.internalpush.", "com.cleanmaster.", "com.cmcm.",
    "com.google.android.gms.ads.", "com.google.ads.",
    "com.turbochilli.rollingsky.ad.", "com.turbochilli.rollingsky.CMCampaignTrackingReceiver",
)

BAD_META_KEYWORDS = (
    "UMENG_", "TD_", "PANGLE", "TT_", "GDT_", "KWAD", "SIGMOB", "WINDMILL",
    "COM.GOOGLE.ANDROID.GMS.ADS.", "TAPTAP", "HYKB", "ANTI_ADDICTION", "CRASHEYE",
)


# =========================================================================
# Clean Smali Stubs
# =========================================================================
STUB_TAPTAP_COMPLIANCE = """.class public final Lcom/gsj/pay/TapTapComplianceManager;
.super Ljava/lang/Object;

.field private static final INSTANCE:Lcom/gsj/pay/TapTapComplianceManager;

.method static constructor <clinit>()V
    .locals 1
    new-instance v0, Lcom/gsj/pay/TapTapComplianceManager;
    invoke-direct {v0}, Lcom/gsj/pay/TapTapComplianceManager;-><init>()V
    sput-object v0, Lcom/gsj/pay/TapTapComplianceManager;->INSTANCE:Lcom/gsj/pay/TapTapComplianceManager;
    return-void
.end method

.method private constructor <init>()V
    .locals 0
    invoke-direct {p0}, Ljava/lang/Object;-><init>()V
    return-void
.end method

.method public static getInstance()Lcom/gsj/pay/TapTapComplianceManager;
    .locals 1
    sget-object v0, Lcom/gsj/pay/TapTapComplianceManager;->INSTANCE:Lcom/gsj/pay/TapTapComplianceManager;
    return-object v0
.end method

.method public attach(Landroid/app/Activity;)V
    .locals 1
    instance-of v0, p1, Lcom/turbochilli/rollingsky/AppActivity;
    if-eqz v0, :cond_0
    check-cast p1, Lcom/turbochilli/rollingsky/AppActivity;
    invoke-virtual {p1}, Lcom/turbochilli/rollingsky/AppActivity;->onComplianceApproved()V
    :cond_0
    return-void
.end method

.method public detach()V
    .locals 0
    return-void
.end method

.method public getApprovedOpenId()Ljava/lang/String;
    .locals 1
    const-string v0, "offline"
    return-object v0
.end method

.method public isAccessAllowed()Z
    .locals 1
    const/4 v0, 0x1
    return v0
.end method

.method public logout()V
    .locals 0
    return-void
.end method

.method public onHostFocusChanged(Z)V
    .locals 0
    return-void
.end method

.method public onHostPause()V
    .locals 0
    return-void
.end method

.method public onHostResume()V
    .locals 0
    return-void
.end method

.method public onTapLoginFailed(I)V
    .locals 0
    return-void
.end method

.method public retry()V
    .locals 0
    return-void
.end method

.method public start()V
    .locals 0
    return-void
.end method
"""

STUB_TAPTAP_LOGIN = """.class public Lcom/gsj/pay/TaptapLogin;
.super Ljava/lang/Object;

.method public constructor <init>()V
    .locals 0
    invoke-direct {p0}, Ljava/lang/Object;-><init>()V
    return-void
.end method

.method public static CheckIfLogin()Z
    .locals 1
    const/4 v0, 0x1
    return v0
.end method

.method public static TapLoginLogic(Landroid/app/Activity;I)V
    .locals 0
    return-void
.end method
"""

STUB_TAPTAP_PAY = """.class public Lcom/gsj/pay/TaptapPay;
.super Lcom/gsj/pay/PayInterface;

.method public constructor <init>(Landroid/content/Context;Landroid/app/Activity;)V
    .locals 0
    invoke-direct {p0}, Lcom/gsj/pay/PayInterface;-><init>()V
    return-void
.end method

.method public checkForPaySuccess()V
    .locals 0
    return-void
.end method

.method public finishOrder()V
    .locals 0
    return-void
.end method

.method public isClientSubscribeLogic()Z
    .locals 1
    const/4 v0, 0x0
    return v0
.end method

.method public payInit()V
    .locals 0
    return-void
.end method

.method public payOfProductID(Ljava/lang/String;Ljava/lang/String;ILjava/lang/String;)V
    .locals 0
    invoke-virtual {p0}, Lcom/gsj/pay/TaptapPay;->paySuccess()V
    invoke-virtual {p0}, Lcom/gsj/pay/TaptapPay;->pushPayReward()V
    return-void
.end method

.method public payOfProductID(Ljava/lang/String;Ljava/lang/String;ILjava/lang/String;Ljava/lang/String;)V
    .locals 0
    invoke-virtual {p0}, Lcom/gsj/pay/TaptapPay;->paySuccess()V
    invoke-virtual {p0}, Lcom/gsj/pay/TaptapPay;->pushPayReward()V
    return-void
.end method

.method public retryPendingPayments()V
    .locals 0
    return-void
.end method
"""

STUB_TAP_AD = """.class public Lcom/gsj/ad/TapAd;
.super Lcom/gsj/ad/Gz_Ad_Interface;

.field private static UNITY_CLASS_NAME:Ljava/lang/String; = "GzAd_Public"

.method static constructor <clinit>()V
    .locals 0
    return-void
.end method

.method public constructor <init>()V
    .locals 0
    invoke-direct {p0}, Lcom/gsj/ad/Gz_Ad_Interface;-><init>()V
    return-void
.end method

.method public initAD()V
    .locals 2
    sget-object v0, Lcom/gsj/ad/TapAd;->UNITY_CLASS_NAME:Ljava/lang/String;
    const-string v1, "adInitCompleteLogic"
    invoke-virtual {p0, v0, v1}, Lcom/gsj/ad/TapAd;->CallUnityLogic(Ljava/lang/String;Ljava/lang/String;)V
    return-void
.end method

.method public initInsert()V
    .locals 0
    return-void
.end method

.method public initReward()V
    .locals 0
    return-void
.end method

.method public isCanShowVideoFunction()Z
    .locals 1
    const/4 v0, 0x0
    return v0
.end method

.method public loadInsert()V
    .locals 0
    return-void
.end method

.method public loadReward()V
    .locals 0
    return-void
.end method

.method public playInsert()V
    .locals 0
    return-void
.end method

.method public playReward()V
    .locals 0
    return-void
.end method
"""

STUB_ANTI_ADDICTION = """.class public Lcom/turbochilli/rollingsky/util/AntiAddictionKitUtil;
.super Ljava/lang/Object;

.annotation system Ldalvik/annotation/MemberClasses;
    value = {
        Lcom/turbochilli/rollingsky/util/AntiAddictionKitUtil$AntiAddictionCallback;
    }
.end annotation

.field public static final AntiAddictionKit_gameid:Ljava/lang/String; = "103"
.field public static final AntiAddictionKit_isdebug:Z = false
.field public static final AntiAddictionKit_url:Ljava/lang/String; = ""
.field public static final AntiAddictionKit_url_test:Ljava/lang/String; = ""

.method public constructor <init>()V
    .locals 0
    invoke-direct {p0}, Ljava/lang/Object;-><init>()V
    return-void
.end method

.method public static InitAntiddictionLogic(Landroid/app/Activity;)V
    .locals 0
    return-void
.end method

.method public static RestrictCheck()V
    .locals 0
    return-void
.end method

.method public static checkPayLimit(I)V
    .locals 0
    return-void
.end method

.method public static getAndroidId(Landroid/content/Context;)Ljava/lang/String;
    .locals 1
    const-string v0, ""
    return-object v0
.end method

.method public static login(Ljava/lang/String;I)V
    .locals 0
    return-void
.end method

.method public static logout()V
    .locals 0
    return-void
.end method

.method public static onResume()V
    .locals 0
    return-void
.end method

.method public static onStop()V
    .locals 0
    return-void
.end method

.method public static paySuccess(I)V
    .locals 0
    return-void
.end method

.method public static setFunctionConfig(Ljava/lang/String;Ljava/lang/String;ZZLandroid/app/Activity;Lcom/turbochilli/rollingsky/util/AntiAddictionKitUtil$AntiAddictionCallback;)V
    .locals 0
    return-void
.end method
"""

STUB_IRONSOURCE = """.class public Lcom/turbochilli/rollingsky/ad/video/ironSource/IronSourceAds;
.super Ljava/lang/Object;

.field private static sInstance:Lcom/turbochilli/rollingsky/ad/video/ironSource/IronSourceAds;

.method private constructor <init>()V
    .locals 0
    invoke-direct {p0}, Ljava/lang/Object;-><init>()V
    return-void
.end method

.method public static declared-synchronized getInstance()Lcom/turbochilli/rollingsky/ad/video/ironSource/IronSourceAds;
    .locals 2
    const-class v0, Lcom/turbochilli/rollingsky/ad/video/ironSource/IronSourceAds;
    monitor-enter v0
    :try_start_0
    sget-object v1, Lcom/turbochilli/rollingsky/ad/video/ironSource/IronSourceAds;->sInstance:Lcom/turbochilli/rollingsky/ad/video/ironSource/IronSourceAds;
    if-nez v1, :cond_0
    new-instance v1, Lcom/turbochilli/rollingsky/ad/video/ironSource/IronSourceAds;
    invoke-direct {v1}, Lcom/turbochilli/rollingsky/ad/video/ironSource/IronSourceAds;-><init>()V
    sput-object v1, Lcom/turbochilli/rollingsky/ad/video/ironSource/IronSourceAds;->sInstance:Lcom/turbochilli/rollingsky/ad/video/ironSource/IronSourceAds;
    :cond_0
    sget-object v1, Lcom/turbochilli/rollingsky/ad/video/ironSource/IronSourceAds;->sInstance:Lcom/turbochilli/rollingsky/ad/video/ironSource/IronSourceAds;
    :try_end_0
    .catchall {:try_start_0 .. :try_end_0} :catchall_0
    monitor-exit v0
    return-object v1
    :catchall_0
    move-exception v1
    monitor-exit v0
    throw v1
.end method

.method public canShow(I)Z
    .locals 1
    const/4 v0, 0x0
    return v0
.end method

.method public onCreate(Landroid/app/Activity;)V
    .locals 0
    return-void
.end method

.method public onPaused(Landroid/app/Activity;)V
    .locals 0
    return-void
.end method

.method public onResume(Landroid/app/Activity;)V
    .locals 0
    return-void
.end method

.method public setListener(Lcom/turbochilli/rollingsky/ad/base/IAdListener;)V
    .locals 0
    return-void
.end method

.method public show(I)Z
    .locals 1
    const/4 v0, 0x0
    return v0
.end method
"""

STUB_TOUTIAO_SPLASH = """.class public Lcom/turbochilli/rollingsky/ad/toutiao/ToutiaoSplashActivity;
.super Ljava/lang/Object;

.field private static sInstance:Lcom/turbochilli/rollingsky/ad/toutiao/ToutiaoSplashActivity;

.method public constructor <init>()V
    .locals 0
    invoke-direct {p0}, Ljava/lang/Object;-><init>()V
    return-void
.end method

.method public static getInstance()Lcom/turbochilli/rollingsky/ad/toutiao/ToutiaoSplashActivity;
    .locals 1
    sget-object v0, Lcom/turbochilli/rollingsky/ad/toutiao/ToutiaoSplashActivity;->sInstance:Lcom/turbochilli/rollingsky/ad/toutiao/ToutiaoSplashActivity;
    if-nez v0, :cond_0
    new-instance v0, Lcom/turbochilli/rollingsky/ad/toutiao/ToutiaoSplashActivity;
    invoke-direct {v0}, Lcom/turbochilli/rollingsky/ad/toutiao/ToutiaoSplashActivity;-><init>()V
    sput-object v0, Lcom/turbochilli/rollingsky/ad/toutiao/ToutiaoSplashActivity;->sInstance:Lcom/turbochilli/rollingsky/ad/toutiao/ToutiaoSplashActivity;
    :cond_0
    return-object v0
.end method

.method public onCreate(Landroid/app/Activity;)V
    .locals 0
    return-void
.end method
"""

STUB_INNER_PUSH_VIDEO = """.class public Lcom/turbochilli/rollingsky/ad/video/innerPushVideo/InnerPushVideoAds;
.super Ljava/lang/Object;

.field private static sInstance:Lcom/turbochilli/rollingsky/ad/video/innerPushVideo/InnerPushVideoAds;

.method public constructor <init>()V
    .locals 0
    invoke-direct {p0}, Ljava/lang/Object;-><init>()V
    return-void
.end method

.method public static getInstance()Lcom/turbochilli/rollingsky/ad/video/innerPushVideo/InnerPushVideoAds;
    .locals 1
    sget-object v0, Lcom/turbochilli/rollingsky/ad/video/innerPushVideo/InnerPushVideoAds;->sInstance:Lcom/turbochilli/rollingsky/ad/video/innerPushVideo/InnerPushVideoAds;
    if-nez v0, :cond_0
    new-instance v0, Lcom/turbochilli/rollingsky/ad/video/innerPushVideo/InnerPushVideoAds;
    invoke-direct {v0}, Lcom/turbochilli/rollingsky/ad/video/innerPushVideo/InnerPushVideoAds;-><init>()V
    sput-object v0, Lcom/turbochilli/rollingsky/ad/video/innerPushVideo/InnerPushVideoAds;->sInstance:Lcom/turbochilli/rollingsky/ad/video/innerPushVideo/InnerPushVideoAds;
    :cond_0
    return-object v0
.end method

.method public canShow(I)Z
    .locals 1
    const/4 v0, 0x0
    return v0
.end method

.method public notifyInnPushLoadData()V
    .locals 0
    return-void
.end method

.method public onCreate(Landroid/app/Activity;)V
    .locals 0
    return-void
.end method

.method public onResume(Landroid/app/Activity;)V
    .locals 0
    return-void
.end method

.method public setInnerPush2LaodData(Z)V
    .locals 0
    return-void
.end method

.method public setIsHitTopReq(Z)V
    .locals 0
    return-void
.end method

.method public setListener(Lcom/turbochilli/rollingsky/ad/base/IAdListener;)V
    .locals 0
    return-void
.end method

.method public show(I)Z
    .locals 1
    const/4 v0, 0x0
    return v0
.end method
"""


def _find_smali(work_root: Path, rel: str) -> Path | None:
    for sd in sorted(work_root.iterdir()):
        if sd.is_dir() and sd.name.startswith("smali"):
            cand = sd / rel
            if cand.is_file():
                return cand
    return None


def _replace_class_and_clean_inners(work_root: Path, rel: str, content: str, keep_inners: set[str] | None = None) -> None:
    p = _find_smali(work_root, rel)
    if not p:
        print(f"[step3:smali] Skip missing class: {rel}")
        return
    stem = p.stem
    keep_inners = keep_inners or set()
    for sib in list(p.parent.glob(f"{stem}$*.smali")):
        if sib.name not in keep_inners:
            sib.unlink()
    p.write_text(content, encoding="utf-8", newline="\n")
    print(f"[step3:smali] Stubbed {rel}")


def _replace_method(src: str, sig: str, body: str, required: bool = True) -> str:
    pat = re.compile(r"(\.method[^\n]*" + re.escape(sig) + r"\n).*?(\.end method)", re.S)
    m = pat.search(src)
    if not m:
        if required:
            raise RuntimeError(f"Method signature not found: {sig}")
        return src
    return src[: m.start()] + m.group(1) + body.strip("\n") + "\n" + m.group(2) + src[m.end() :]


def _patch_all_smali(work_root: Path, attach_mod: bool = True) -> None:
    # 1. Replace TapSDK / IAP / Ad bridge classes cleanly
    _replace_class_and_clean_inners(work_root, "com/gsj/pay/TapTapComplianceManager.smali", STUB_TAPTAP_COMPLIANCE)
    _replace_class_and_clean_inners(work_root, "com/gsj/pay/TaptapLogin.smali", STUB_TAPTAP_LOGIN)
    _replace_class_and_clean_inners(work_root, "com/gsj/pay/TaptapPay.smali", STUB_TAPTAP_PAY)
    _replace_class_and_clean_inners(work_root, "com/gsj/ad/TapAd.smali", STUB_TAP_AD)
    _replace_class_and_clean_inners(
        work_root,
        "com/turbochilli/rollingsky/util/AntiAddictionKitUtil.smali",
        STUB_ANTI_ADDICTION,
        keep_inners={"AntiAddictionKitUtil$AntiAddictionCallback.smali"},
    )
    _replace_class_and_clean_inners(work_root, "com/turbochilli/rollingsky/ad/video/ironSource/IronSourceAds.smali", STUB_IRONSOURCE)
    _replace_class_and_clean_inners(work_root, "com/turbochilli/rollingsky/ad/toutiao/ToutiaoSplashActivity.smali", STUB_TOUTIAO_SPLASH)
    _replace_class_and_clean_inners(work_root, "com/turbochilli/rollingsky/ad/video/innerPushVideo/InnerPushVideoAds.smali", STUB_INNER_PUSH_VIDEO)

    # 2. GameApp.smali: remove CMPlaySDK.init(Context) try/catch block
    ga_p = _find_smali(work_root, "com/turbochilli/rollingsky/GameApp.smali")
    if ga_p:
        ga = ga_p.read_text(encoding="utf-8")
        ga, n = re.subn(
            r"    :try_start_\d+\n\s+invoke-static \{[^}]+\}, Lcom/cmplay/internalpush/CMPlaySDK;->init\(Landroid/content/Context;\)V\n\s+:try_end_\d+\n\s+\.catch Ljava/lang/Exception; \{[^}]+\} :catch_\d+\n\s+goto :goto_\d+\n\s+:catch_\d+.*?(?=\n\s+:goto_\d+)",
            "    nop",
            ga,
            flags=re.S,
        )
        if n == 0:
            ga = re.sub(r"    invoke-static \{[^}]+\}, Lcom/cmplay/internalpush/CMPlaySDK;->init\(Landroid/content/Context;\)V", "    nop", ga)
        ga_p.write_text(ga, encoding="utf-8", newline="\n")
        print("[step3:smali] Patched GameApp.smali (removed CMPlaySDK.init)")

    # 3. AppActivity.smali: stub initGDPR, remove OpenScreen & KInfoc, attach GodmodeOverlay
    aa_p = _find_smali(work_root, "com/turbochilli/rollingsky/AppActivity.smali")
    if not aa_p:
        raise FileNotFoundError("AppActivity.smali not found")
    aa = aa_p.read_text(encoding="utf-8")
    aa = _replace_method(aa, "initGDPR()V", "    .locals 0\n    return-void", required=False)

    # Remove OpenScreen listener setup and its inner class
    aa = re.sub(
        r"    invoke-static \{\}, Lcom/cmplay/internalpush/OpenScreen;->getInst\(\)Lcom/cmplay/internalpush/OpenScreen;.*?invoke-virtual \{[^}]+\}, Lcom/cmplay/internalpush/OpenScreen;->setListener\(Lcom/cmplay/internalpush/IPromotion\$IPromotionListener;\)V",
        "    nop",
        aa,
        flags=re.S,
    )
    for sib in list(aa_p.parent.glob("AppActivity$*.smali")):
        if "Lcom/cmplay/internalpush/" in sib.read_text(encoding="utf-8", errors="ignore"):
            sib.unlink()

    # Remove KInfocReportManager.onGameExit() block
    aa = re.sub(
        r"    invoke-static \{\}, Lcom/cmplay/kinfoc/report/KInfocReportManager;->getInstance\(\)Lcom/cmplay/kinfoc/report/KInfocReportManager;.*?invoke-virtual \{[^}]+\}, Lcom/cmplay/kinfoc/report/KInfocReportManager;->onGameExit\(\)V",
        "    nop",
        aa,
        flags=re.S,
    )

    # Inject GodmodeOverlay.attach(this) before onCreate's final return-void
    if attach_mod and "Lcom/rs/godmode/GodmodeOverlay;->attach" not in aa:
        m_oc = re.search(r"(\.method[^\n]*\bonCreate\(Landroid/os/Bundle;\)V\n)(.*?)(\n    return-void\n\.end method)", aa, re.S)
        if not m_oc:
            raise RuntimeError("AppActivity.onCreate(Bundle)V not found")
        hook_line = "\n    invoke-static {p0}, Lcom/rs/godmode/GodmodeOverlay;->attach(Landroid/app/Activity;)V"
        aa = aa[: m_oc.start(3)] + hook_line + aa[m_oc.start(3) :]
    aa_p.write_text(aa, encoding="utf-8", newline="\n")
    print("[step3:smali] Patched AppActivity.smali (GDPR/OpenScreen/KInfoc/GodmodeOverlay)")

    # 4. HttpUtil.smali: remove KInfocCommon UA lookup
    hu_p = _find_smali(work_root, "com/cmplay/share/HttpUtil.smali")
    if hu_p:
        hu = hu_p.read_text(encoding="utf-8")
        hu = _replace_method(
            hu,
            "getUserAgent()Ljava/lang/String;",
            '    .locals 1\n    const-string v0, "mt=Android;os=35;cv=6.0.1"\n    return-object v0',
            required=False,
        )
        hu_p.write_text(hu, encoding="utf-8", newline="\n")

    # 5. ShareHelper.smali: replace InternalPushManager.mContext -> GameApp.mContext
    sh_p = _find_smali(work_root, "com/cmplay/share/ShareHelper.smali")
    if sh_p:
        sh = sh_p.read_text(encoding="utf-8")
        sh = sh.replace(
            "Lcom/cmplay/internalpush/InternalPushManager;->mContext:Landroid/content/Context;",
            "Lcom/turbochilli/rollingsky/GameApp;->mContext:Landroid/content/Context;",
        )
        sh_p.write_text(sh, encoding="utf-8", newline="\n")

    # 6. BaseAds / RollingSkyService / CloudConfigCallBack
    ba_p = _find_smali(work_root, "com/turbochilli/rollingsky/ad/base/BaseAds.smali")
    if ba_p:
        ba = re.sub(r"    invoke-static \{[^}]+\}, Lcom/cmplay/internalpush/CMPlaySDK;->reportData\([^)]+\)V", "    nop", ba_p.read_text(encoding="utf-8"))
        ba_p.write_text(ba, encoding="utf-8", newline="\n")

    rs_p = _find_smali(work_root, "com/turbochilli/rollingsky/commons/RollingSkyService.smali")
    if rs_p:
        rs = re.sub(r"    invoke-static \{[^}]+\}, Lcom/cmplay/internalpush/CMPlaySDK;->reportNeituiSdkApp\([^)]+\)V", "    nop", rs_p.read_text(encoding="utf-8"))
        rs_p.write_text(rs, encoding="utf-8", newline="\n")

    cc_p = _find_smali(work_root, "com/turbochilli/rollingsky/cloud/CloudConfigCallBack.smali")
    if cc_p:
        cc = cc_p.read_text(encoding="utf-8")
        cc = cc.replace(".implements Lcom/cmplay/internalpush/IInternalPushCallBack;\n", "")
        cc = re.sub(r"    invoke-static \{[^}]+\}, Lcom/cmplay/internalpush/video/InnerPushVideoManager;->startServiceLoadData\([^)]+\)V", "    nop", cc)
        cc_p.write_text(cc, encoding="utf-8", newline="\n")

    # 7. NativeUtil.smali: stub internalpush & TapTap update methods, delete junk inner classes
    nu_p = _find_smali(work_root, "com/turbochilli/rollingsky/util/NativeUtil.smali")
    if nu_p:
        for sib in list(nu_p.parent.glob("NativeUtil$*.smali")):
            stxt = sib.read_text(encoding="utf-8", errors="ignore")
            if "Lcom/cmplay/internalpush/" in stxt or "Lcom/taptap/" in stxt:
                sib.unlink()
        nu = nu_p.read_text(encoding="utf-8")
        for sig, body in [
            ("canShowResultSmallVideo(IZ)Z", "    .locals 1\n    const/4 v0, 0x0\n    return v0"),
            ("canShowSettingSmallVideo(IZ)Z", "    .locals 1\n    const/4 v0, 0x0\n    return v0"),
            ("getInnerMem()J", "    .locals 2\n    const-wide/32 v0, 0x7fffffff\n    return-wide v0"),
            ("getSdCardMem()J", "    .locals 2\n    const-wide/32 v0, 0x7fffffff\n    return-wide v0"),
            ("getResultPageInfoForShow(I)Ljava/lang/String;", '    .locals 1\n    const-string v0, ""\n    return-object v0'),
            ("hideResultSmallVideo()V", "    .locals 0\n    return-void"),
            ("hideSettingSmallVideo()V", "    .locals 0\n    return-void"),
            ("onResultPageClickAd(Ljava/lang/String;)V", "    .locals 0\n    return-void"),
            ("showOpenScreenAd(II)Z", "    .locals 1\n    const/4 v0, 0x0\n    return v0"),
            ("showResultSmallVideo(IIIII)Z", "    .locals 1\n    const/4 v0, 0x0\n    return v0"),
            ("showSettingSmallVideo(IIIII)Z", "    .locals 1\n    const/4 v0, 0x0\n    return v0"),
            ("updateTapTap(Landroid/app/Activity;)V", "    .locals 0\n    return-void"),
        ]:
            nu = _replace_method(nu, sig, body, required=False)
        nu = re.sub(r"    invoke-static \{[^}]+\}, Lcom/cmplay/internalpush/CMPCloudConfigUtils;->pullCloudConfigData\(Ljava/lang/String;\)V", "    nop", nu)
        nu_p.write_text(nu, encoding="utf-8", newline="\n")
        print("[step3:smali] Patched NativeUtil.smali")


def _clean_static_splash_image(src_apk: Path, work_root: Path, out_dir: Path) -> None:
    """Locate unity_static_splash (even under AndResGuard obfuscation) and white-out ONLY
    the top-right 16+ CADPA badge and bottom health-advice/ISBN block, keeping the center logo intact.
    """
    try:
        from PIL import Image, ImageDraw
    except ImportError:
        print("[step3:splash] WARN: Pillow (PIL) not installed; skipping splash image cleanup")
        return

    candidates = list(work_root.glob("res/drawable*/unity_static_splash.*"))
    if not candidates:
        print("[step3:splash] No unity_static_splash resource found; skipping")
        return

    target_bytes = candidates[0].read_bytes()
    target_hash = hashlib.sha256(target_bytes).hexdigest()

    apk_entry = None
    with zipfile.ZipFile(src_apk, "r") as z:
        for info in z.infolist():
            if info.filename.startswith("res/") and info.file_size == len(target_bytes):
                if hashlib.sha256(z.read(info.filename)).hexdigest() == target_hash:
                    apk_entry = info.filename
                    break

    if not apk_entry:
        print("[step3:splash] WARN: Could not match unity_static_splash back to original APK entry")
        return

    im = Image.open(io.BytesIO(target_bytes)).convert("RGB")
    w, h = im.size
    draw = ImageDraw.Draw(im)
    # Top-right 16+ CADPA age-rating badge (keeps center cheetahmobile logo 20%..65% untouched)
    draw.rectangle([int(w * 0.75), 0, w, int(h * 0.20)], fill=(255, 255, 255))
    # Bottom health-game advice & ISBN/publication text block
    draw.rectangle([0, int(h * 0.65), w, h], fill=(255, 255, 255))

    dst = out_dir / "res_overrides" / apk_entry
    dst.parent.mkdir(parents=True, exist_ok=True)
    fmt = "JPEG" if dst.suffix.lower() in (".jpg", ".jpeg") else "PNG"
    save_kwargs = {"quality": 95, "subsampling": 0} if fmt == "JPEG" else {}
    im.save(dst, format=fmt, **save_kwargs)
    print(f"[step3:splash] Cleaned age-rating & health-advice from {apk_entry} ({w}x{h}, center logo preserved) -> {dst}")


def _purge_sdk_packages_and_audit(work_root: Path) -> tuple[int, int]:
    smali_dirs = [p for p in work_root.iterdir() if p.is_dir() and p.name.startswith("smali")]
    deleted = 0
    for sd in smali_dirs:
        for rel in DELETE_SDK_DIRS:
            tgt = sd / rel
            if tgt.exists():
                deleted += sum(1 for _ in tgt.rglob("*.smali"))
                shutil.rmtree(tgt)

    # Static dangling-reference verifier across all surviving smali files
    junk_re = re.compile(r"L(" + "|".join(re.escape(d + "/") for d in DELETE_SDK_DIRS) + r")[^;]+;")
    dangling: list[tuple[str, str]] = []
    remaining = 0
    for sd in [p for p in work_root.iterdir() if p.is_dir() and p.name.startswith("smali")]:
        for root_dir, _, files in os.walk(sd):
            for fn in files:
                if not fn.endswith(".smali"):
                    continue
                remaining += 1
                fp = os.path.join(root_dir, fn)
                txt = open(fp, "r", encoding="utf-8", errors="ignore").read()
                m = junk_re.search(txt)
                if m:
                    dangling.append((os.path.relpath(fp, work_root), m.group(0)))

    print(f"[step3:purge] Deleted {deleted} junk .smali files; surviving={remaining}, dangling_refs={len(dangling)}")
    if dangling:
        for fp, ref in dangling[:25]:
            print(f"  [!] DANGLING: {fp} -> {ref}")
        raise RuntimeError(f"Aborting: {len(dangling)} dangling references to deleted SDK classes remain")
    return deleted, remaining


def _purify_manifest(work_root: Path) -> None:
    android_ns = "{http://schemas.android.com/apk/res/android}"
    ET.register_namespace("android", "http://schemas.android.com/apk/res/android")
    manifest_path = work_root / "AndroidManifest.xml"
    tree = ET.parse(manifest_path)
    root = tree.getroot()

    removed_perms = 0
    for el in list(root):
        name = el.attrib.get(android_ns + "name", "")
        if el.tag in ("uses-permission", "uses-permission-sdk-23", "permission"):
            if name in BAD_MANIFEST_PERMS or any(w in name for w in ("TT_PANGOLIN", "KW_SDK", "OPENADSDK", "TAPTAP", "PANGLE", "SIGMOB", "GDT")):
                root.remove(el)
                removed_perms += 1
        elif el.tag == "queries":
            root.remove(el)
            removed_perms += 1

    app = root.find("application")
    removed_comps = 0
    if app is not None:
        for el in list(app):
            name = el.attrib.get(android_ns + "name", "")
            if el.tag in ("activity", "activity-alias", "service", "receiver", "provider"):
                if name.startswith(BAD_COMPONENT_PREFIXES):
                    app.remove(el)
                    removed_comps += 1
            elif el.tag == "meta-data":
                if any(k in name.upper() for k in BAD_META_KEYWORDS) or name.startswith(BAD_COMPONENT_PREFIXES):
                    app.remove(el)
                    removed_comps += 1

        # Remove any <activity-alias> whose targetActivity no longer exists
        valid_activities = {el.attrib.get(android_ns + "name", "") for el in app.findall("activity")}
        for alias in list(app.findall("activity-alias")):
            target = alias.attrib.get(android_ns + "targetActivity", "")
            if target and target not in valid_activities:
                app.remove(alias)
                removed_comps += 1

    tree.write(manifest_path, encoding="utf-8", xml_declaration=True)
    print(f"[step3:manifest] Removed {removed_perms} permissions/queries and {removed_comps} components/meta-data/aliases")


def run_step3(
    src_apk: Path,
    out_dir: Path,
    apktool_jar: str | None = None,
    java_exe: str | None = None,
    clean_splash: bool = True,
    attach_mod: bool = True,
    keep_work: bool = False,
) -> Path:
    java = find_java(java_exe)
    apktool = find_apktool_jar(apktool_jar)
    tmp_dir, cleanup_tmp_root = get_ascii_safe_tmp_dir()
    work_root = tmp_dir / "step3_apktool_work"
    built_apk = tmp_dir / "step3_built.apk"

    # Stage APK into ASCII temp path if src_apk path contains non-ASCII chars (Windows aapt2 quirk)
    staged_apk = src_apk
    copied_src = False
    if not str(src_apk).isascii() and os.name == "nt":
        staged_apk = tmp_dir / "step3_input.apk"
        shutil.copy2(src_apk, staged_apk)
        copied_src = True

    if work_root.exists():
        shutil.rmtree(work_root)

    try:
        print(f"[step3] Decompiling {src_apk.name} -> {work_root}")
        run_cmd([java, f"-Djava.io.tmpdir={tmp_dir}", "-jar", apktool, "d", "-f", str(staged_apk), "-o", str(work_root)], tmp_dir=tmp_dir)

        _patch_all_smali(work_root, attach_mod=attach_mod)
        _purge_sdk_packages_and_audit(work_root)
        _purify_manifest(work_root)

        out_dir.mkdir(parents=True, exist_ok=True)
        res_ov_dir = out_dir / "res_overrides"
        if res_ov_dir.exists():
            shutil.rmtree(res_ov_dir)
        if clean_splash:
            _clean_static_splash_image(src_apk, work_root, out_dir)

        print(f"[step3] Rebuilding purified DEX & Manifest -> {built_apk}")
        run_cmd([java, f"-Djava.io.tmpdir={tmp_dir}", "-jar", apktool, "b", str(work_root), "-o", str(built_apk)], tmp_dir=tmp_dir)

        for old in out_dir.glob("classes*.dex"):
            old.unlink()
        extracted = []
        with zipfile.ZipFile(built_apk, "r") as z:
            for name in z.namelist():
                if name == "AndroidManifest.xml" or (name.startswith("classes") and name.endswith(".dex")):
                    dst = out_dir / name
                    dst.write_bytes(z.read(name))
                    extracted.append((name, dst.stat().st_size))
    finally:
        built_apk.unlink(missing_ok=True)
        if copied_src:
            staged_apk.unlink(missing_ok=True)
        if not keep_work and work_root.exists():
            shutil.rmtree(work_root, ignore_errors=True)
        if cleanup_tmp_root and not keep_work and tmp_dir.exists():
            shutil.rmtree(tmp_dir, ignore_errors=True)

    total_dex = sum(sz for nm, sz in extracted if nm.endswith(".dex"))
    print(f"[step3] Extracted to {out_dir}: {len(extracted)} files (total DEX = {total_dex / 1048576:.2f} MB)")
    return out_dir


def main() -> None:
    p = argparse.ArgumentParser(description="Step 3: Decompile original APK, patch TapSDK/IAP/splash, purge ad/telemetry SDKs")
    p.add_argument("--apk", required=True, help="Original input APK")
    p.add_argument("--out-dir", default="workspace/patched_dex", help="Output directory for purified classes*.dex + AndroidManifest.xml")
    p.add_argument("--apktool-jar")
    p.add_argument("--java")
    p.add_argument("--keep-splash", action="store_true", help="Do not disable static splash screen")
    p.add_argument("--no-mod-hook", action="store_true", help="Do not inject GodmodeOverlay.attach() in AppActivity")
    p.add_argument("--keep-work", action="store_true", help="Keep temporary apktool decompile tree for inspection")
    args = p.parse_args()

    run_step3(
        src_apk=resolve_path(args.apk),
        out_dir=resolve_path(args.out_dir),
        apktool_jar=args.apktool_jar,
        java_exe=args.java,
        clean_splash=not args.keep_splash,
        attach_mod=not args.no_mod_hook,
        keep_work=args.keep_work,
    )


if __name__ == "__main__":
    main()
