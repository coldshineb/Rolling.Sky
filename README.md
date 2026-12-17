# Rolling Sky (Unity IL2CPP + FairGuard) 无壳净化工具链

从原版带壳 `arm64-v8a` APK 出发，完成脱壳导出、ELF 重构、SDK 物理净化、IL2CPP 动态静默与内置功能注入，输出可直接安装运行的无壳版 APK。

---

## 一、处理流程

```mermaid
flowchart TD
    A["原版带壳 APK"] --> S1["Step 1 [需实机 Root]<br/>gen-asset-list / dump-runtime / dump-assets / pre-init SO 导出"]
    S1 --> S2["Step 2 [半自动]<br/>scan-elf 扫描参数 -> rebuild-elf 重建 libunity.so & libil2cpp.so"]
    A --> S3["Step 3 [全自动]<br/>去 TapSDK / 内购直通 / 洁净启动图 / 删 47 套广告遥测 SDK / 净化 Manifest"]
    S2 --> S4["Step 4 [全自动]<br/>IL2CPP 元数据动态查址 -> 静默遥测与紫底版号条 + 编译 libgodmode.so 与悬浮窗 DEX"]
    S1 --> S4
    S2 --> S5["Step 5 [全自动]<br/>剔壳与 15 个垃圾 SO -> 合入产物 -> zipalign -> apksigner 签名"]
    S3 --> S5
    S4 --> S5
    S1 --> S5
    S5 --> OUT["dist/RollingSky-noshell.apk"]
    OUT -.-> S6["Step 6 [可选]<br/>离线关卡并发下载并单副本推送至外部存储"]
```

### 通杀与实机边界

| 步骤 | 性质 | 说明 |
| :--- | :--- | :--- |
| **Step 1 实机导出** | 必须 Root 实机 | FairGuard 磁盘加密 `libunity.so`、`libil2cpp.so` 与 `assets/bin/Data/*`，密钥在 `libFairGuard.so` 运行时解包。 |
| **Step 2 ELF 重构** | 跨版本半自动 | 重建逻辑通用；换新版本后需跑 `scan-elf` 核对 `.init_array`、被壳 Hook 的 GOT（如 `mmap`/`strstr`）和 `.bss` 清零区间填入 `configs/profile.<ver>.json`。 |
| **Step 3 Smali / Manifest 净化** | 全自动通杀 | 按方法签名、包名前缀与资源哈希匹配执行，含静态零悬空引用审计。 |
| **Step 4 IL2CPP 静默与修改器** | 全自动通杀 | 无硬编码偏移，基于 `global-metadata.dat` + ARM64 指令特征动态定位所有静默点与 Hook 地址。 |
| **Step 5 重打包与签名** | 全自动通杀 | 剔壳、移除垃圾 `.so`/资产、合并产物、`zipalign`、`apksigner` 签名。 |
| **Step 6 离线关卡** | 可选 | 单副本解压到设备 `Android/data/<pkg>/files/Repositorys`，不占 APK 体积。 |

---

## 二、目录结构

```text
.
├── pipeline.py                        # 统一主入口 CLI
├── configs/
│   └── profile.6.0.1.json             # 版本 ELF 重建配置
├── scripts/
│   ├── common.py                      # SDK/NDK/JDK/apktool 探测与路径/JDK 兼容
│   ├── step1_device_dump.py           # Step 1: 清单提取、编译导出器、实机导出
│   ├── step2_rebuild_elf.py           # Step 2: pre_*.so 扫描与标准 ELF 重建
│   ├── step3_patch_smali.py           # Step 3: Smali 修补、SDK 物理删除、Manifest/启动图净化
│   ├── step4_patch_il2cpp.py          # Step 4: IL2CPP 动态查址、C# 静默与修改器编译
│   ├── step5_repack_apk.py            # Step 5: 剔壳重打包、对齐、签名、Root 安装
│   └── step6_offline_levels.py        # Step 6: 离线关卡下载与单副本推送
├── native/
│   ├── dumper/
│   │   ├── ptrace_inject.c            # ARM64 ptrace 注入器
│   │   ├── preinit_dumper.c           # pre-init 阶段监控与 init_array 扫描
│   │   ├── unity_asset_dumper.c       # 借壳 FileAccessor::Read 按精确大小导资源
│   │   └── runtime_mem_dumper.c       # 导出运行时 libil2cpp.so 与 global-metadata.dat
│   └── mod/
│       ├── GodmodeOverlay.java        # 悬浮窗、离线就绪同步、确认弹窗
│       └── godmode_jni_template.c     # 内存热补丁与原生设置 Hook 模板
├── tools/                             # 放置 apktool.jar、签名文件 (.jks)
├── input/                             # 放置原版 APK
├── workspace/                         # 分步中间产物
└── dist/                              # 最终输出 APK
```

---

## 三、环境依赖

- **Python 3.10+** + `Pillow`（`pip install pillow`，用于启动图去标语）
- **JDK 11+**（`java`, `javac`）
- **Android SDK**（`adb`, `zipalign`, `d8`, `apksigner`, `android.jar`，设置 `ANDROID_HOME`）
- **Android NDK**（`clang` / `aarch64-linux-android24-clang`，置于 `<ANDROID_HOME>/ndk/` 或设置 `ANDROID_NDK_HOME`）
- **`apktool.jar`**（置于 `./tools/apktool.jar` 或设置 `APKTOOL_JAR`）
- **Root ARM64 手机**（Step 1 实机导出）

---

## 四、使用步骤

### Step 1：实机导出（每个新版仅需一次）

在 Root 手机安装并运行原版带壳 APK（若设备有残留旧数据，先执行 `adb shell su -c "pm clear com.turbochilli.rollingsky"`）：

```bash
# 1. 生成精确资源大小清单
python pipeline.py gen-asset-list --apk input/RollingSky-orig.apk --out workspace/dump/asset_list.txt

# 2. 编译 ARM64 导出工具
python pipeline.py compile-dumpers --out-dir workspace/dump/bin

# 3. 导出运行时参考 SO、global-metadata.dat、maps.txt、syslib/（游戏保持在主界面）
python pipeline.py dump-runtime --dump-dir workspace/dump

# 4. 注入导全量解密资源 assets/bin/Data/*
python pipeline.py dump-assets --apk input/RollingSky-orig.apk --dump-dir workspace/dump
```

同时在 `pre-init` 阶段（代码段刚解密、主逻辑未污染全局变量前）导出 `pre_libunity_clean.so` / `pre_libunity.so` / `pre_libil2cpp.so` 放入 `workspace/dump/`。  
若新版本 Unity 引擎升级，需在导出的 `libunity.so` 中更新 `native/dumper/unity_asset_dumper.c` 里的 `FileEntry::ctor/dtor` 与 `FileAccessor::Open/Read` 偏移后重编。

### Step 2：扫描并重建 ELF

```bash
python pipeline.py scan-elf \
  --so workspace/dump/pre_libil2cpp.so \
  --own-base 0x70a42ed000 \
  --maps workspace/dump/maps.txt \
  --syslib-dir workspace/dump/syslib
```

核对输出的 `.init_array`、被 Hook GOT 槽位及 `.bss` 残留堆指针范围写入 `configs/profile.<ver>.json`，执行重建：

```bash
python pipeline.py rebuild-elf --profile configs/profile.6.0.1.json
```

### Step 3 ~ Step 5：一键全流程构建与签名

```bash
python pipeline.py build \
  --apk input/RollingSky-orig.apk \
  --out-apk dist/RollingSky-noshell.apk \
  --profile configs/profile.6.0.1.json \
  --keystore tools/release.jks \
  --ks-alias <ALIAS> \
  --ks-pass <PASSWORD> \
  --install --launch
```

单步调试命令：

```bash
python pipeline.py patch-smali --apk input/RollingSky-orig.apk --out-dir workspace/patched_dex
python pipeline.py patch-il2cpp --il2cpp-so workspace/rebuilt_elf/libil2cpp.so --out-dir workspace/patched_il2cpp
python pipeline.py repack --apk input/RollingSky-orig.apk --out-apk dist/RollingSky-noshell.apk
```

可选参数：`--keep-splash`、`--keep-boot-notice`、`--no-mod`、`--skip-elf`、`--skip-smali`、`--skip-il2cpp`。

### Step 6（可选）：离线关卡单副本推送

```bash
python pipeline.py offline-levels \
  --manifest workspace/offline_levels/manifest.tsv \
  --out-dir workspace/offline_levels \
  --push
```

---

## 五、包含改动

1. **去壳**：移除 `libFairGuard.so`、`assets/na.czl`、`assets/zlsioh.dat`、`lib/armeabi-v7a/`。
2. **去 TapSDK / 免登录 / 内购直通**：物理删 `com/taptap/*`、`libtapsdkcore.so`，`TaptapPay` 直接回调发奖。
3. **启动画面清理**：保留白屏居中 `cheetahmobile` Logo，涂白 `16+ CADPA` 与底部健康游戏忠告；紫底加载页将底栏 `CanvasGroup` 透明度固定为 `0.0f` 隐藏版号/ICP 备案条。
4. **SDK 与遥测物理清理**：删 47 套广告/统计/崩溃/防沉迷/OAID/互推 SDK（约 2.3 万个 `.smali` 类，0 悬空引用），精简 `AndroidManifest.xml` 权限与组件，移除 15 个垃圾 `.so`，静默 32 处 C# 上报与广告方法。
5. **原生设置与内置修改器**：
   - `设置 → 通用` 新增「**一键全关卡完美**」（带二次确认弹窗，按关卡表写入全关卡 100%/满钻/满皇冠/已无伤完美）与「**修改器悬浮窗：关 / 开**」（默认隐藏）。
   - 悬浮窗含无敌、浮空、结算满钻满皇冠、道具锁满与 `0.5x ~ 80x` 变速；启动时自动为本地已存在的离线关卡写入就绪标志。

---

## 六、避坑记录

1. **导资源必须传入原版 APK 精确字节大小**：固定传 `1MB` 等大长度会导致壳把部分资产头尾解乱，引发 Unity `[Position out of bounds!]` 崩溃。
2. **`.init_array` 不能包含 `.fini_array`**：否则 `dlopen` 结束即触发析构销毁 `pthread_key_t`。
3. **不可直接把 `StudioBootPage.BuildNotice` 改为 `RET`**：该函数同时初始化 `StudioBootPage.Update` 每帧访问的 `CanvasGroup`（`+0x20`），直接 `RET` 会引发每帧 `NullReferenceException` 卡死在紫底页；应保持初始化并将 `Update` 传入 `set_alpha` 的参数指令改为 `fmov s0, wzr`。
4. **不可静默纯单例挂载型 `OnEnable` / `Awake`（如 `UmengUtils.OnEnable`）**：`GameManager.Initialize` 进关时会检查 `UmengUtils.Instance` 非空后再调用原版已是空实现的 `SendMessageByID`；静默 `OnEnable` 会抛 `NullReferenceException` 中断后续场景与赛道加载，导致进关白屏或仅剩背景。
5. **清理 Manifest 时同步移除悬空 `<activity-alias>`**：否则安装报 `INSTALL_PARSE_FAILED_MANIFEST_MALFORMED`。
6. **Windows 中文路径与多 JDK 冲突**：`aapt2` 不支持中文路径，旧版 JRE 8 在 `PATH` 前面会导致 `d8`/`apksigner` 报错；`scripts/common.py` 已自动使用纯 ASCII 临时目录并优先注入高版本 JDK。
