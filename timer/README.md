# Timer（CVE-2026-98260 工作台）

`timer` APK 的 Material Design 3 重构版。界面使用 Jetpack Compose Material 3，
保留偏移提取、Shizuku 运行链、zclean 残留清理和驻留语义。

当前版本已移除卡密/服务器授权和资产加密：APK 内的 `timer`、`zclean.ko`、
`patch.ko` 与 profile 都是普通 `assets/` 文件，直接读取，不再有 P0 密文、
签名校验、设备码或激活流程。

## 功能

- **主页**：偏移配置小卡片、设备状态卡（手机型号 / 内核版本 / 处理器 / Shizuku 状态）、
  运行按钮。运行按钮进入独立的 Material 3 全屏日志页面。
- **偏移配置页**：
  - **本地提取**：选择本地 `boot.img` / arm64 `Image`，App 内调用
    `libstellar_extract.so` 解析 kallsyms、恢复 `_text` 符号，并推导
    `do_timer_create` / `dup_task_struct` 的 `kmem_cache_alloc` 返回站点。
  - 镜像没有 BTF 时，提取器会用 AArch64 指令 pattern 推导 task/cred/k_itimer
    布局（`schema 2` profile）。
  - **内置配置**：读取 `assets/profiles/*.conf`，并展示本地提取/导入后保存的配置。
- **运行链**：读取 `assets/timer` 引擎 → 写入 `/data/local/tmp/profile.conf` →
  native 预检 `--release` → `setsid` 以 shell 身份启动 `timer root` →
  跟随 `/data/local/tmp/98260.log`。
- **zclean 内置模块**：APK 内置 5.15.197 的 `assets/zclean.ko`（已移除原
  APK 签名看门狗和分区擦除逻辑，只保留 task_struct stale node 清零）。
  - Timer 进入 park 后，主页显示“zclean 残留待清理”卡片，点击时才通过
    `/system/bin/su` 请求 KernelSU 授权。
  - 授权后用所选管理器 `nativeLibraryDir` 下的原始 ksud 执行
    `rmmod zclean; insmod <module> pids=... nodes=... scan_len=5248`，清理
    `/data/local/tmp/98260_held` 中状态为 `Z` 的僵尸任务。
  - 非 5.15.197 内核会跳过并写日志。
- **运行残留清理**：Timer 进入“已驻留”或“已退出”后，自动删除本次运行的
  临时引擎、`profile.conf`、`zclean.ko`、`98260_held`、旧 `98260.pid`、
  `/data/local/tmp/ksud`；`98260.log` 保留用于日志历史。
- **日志历史**：App 重启后通过 Shizuku `tail` 读取 `/data/local/tmp/98260.log`
  的最后 1200 行，重新进入日志页面即可看到上次运行记录。
- **Timer 状态**：未运行 / 准备中 / 运行中 / 已驻留 / 已退出 / 失败。
- **软件更新**：启动时调用公开接口检查新版本；设置页展示当前/最新版本、
  更新说明和“前往更新”，`force_update=true` 时弹强制更新对话框。
- **管理器**：自动发现 KernelSU / ReSukiSU / SukiSU 的 `nativeLibraryDir`，
  找包含 `late-load` 的 ELF（SukiSU 会改名为随机 `lib*.so`），复制为 App 私有 `ksud`。

## 目录

```
timer/
├── app/                                  Android 应用（Kotlin + Compose M3）
│   └── src/main/kotlin/com/stellar/app/
│       ├── MainActivity.kt
│       ├── data/                         AssetReader / ProfileStore / Extractor /
│       │                                 ManagerScanner / ShizukuShell / ExploitRepository
│       ├── domain/Models.kt              Profile、运行状态、UI 状态
│       └── ui/                           Home / Offsets / LogScreen /
│                                         SettingsSheet / StellarApp / ViewModel
├── app/src/main/assets/profiles/         内置 5.15.197 profile（明文）
├── app/src/main/assets/timer             timer 引擎（明文）
├── app/src/main/assets/zclean.ko         zclean 模块（明文，无看门狗）
├── app/src/main/assets/kernel_patch/     patch.ko（明文）
├── app/src/main/jniLibs/arm64-v8a/       libstellar_extract.so（arm64 提取器）
├── app/src/main/jniLibs/x86_64/          模拟器测试用 x86_64 提取器
├── native/                               timer/zclean 源码
│   ├── timer.c
│   ├── pd2254_offsets.h
│   ├── build-timer.sh
│   └── zclean/{zclean.c,Makefile,build.sh}
└── extractor/                            Rust 离线提取器
    ├── src/{boot,btf,kallsyms,kallsyms_finder,layout}.rs
    └── build-android.sh
```

## 本地提取实现

提取器复用 GhostLock `ghostlock-extract` 的 boot/BTF/kallsyms 解析（Apache-2.0），
新增 timer profile 输出：

1. `BootImage::load`：Android boot v3/v4、raw arm64 Image、gzip、MTK LZ4。
2. `embedded_btf_at` + `Btf::new`：有 BTF 时读取 `task_struct.cred/real_cred/
   seccomp/comm`、`cred` 各字段、`k_itimer` size 与 `it.cpu` 偏移。
3. 无 BTF 时由 `layout.rs` 用 AArch64 指令 pattern 推导同样的值。
4. `kallsyms_finder::recover`：从 Image 内恢复 kallsyms（支持 pre-6.4 / 6.4+ 布局）。
5. `_text` 作为 `kimage_text_base`；`selinux_state`、`init_user_ns`、
   `init_ucounts`、`init_groups` 转成相对偏移（没有 ucounts 的内核可省略）。
6. 在 `do_timer_create` / `dup_task_struct` 的函数范围内扫描
   `BL kmem_cache_alloc`，取返回地址作为 `timer_alloc_site` / `task_alloc_site`，
   并计算 low21。

已验证目标：PD2254 `5.15.178-gb2ffc28f3e92-dirty` 与
`5.10.246-gki-g02b2e21da816`。

## 构建

### 环境

- JDK 21+（AGP 9.1）
- Android SDK 37 / build-tools 35+
- Rust + NDK 28（仅重新编译提取器时需要）

### APK

```bash
cd timer
./gradlew :app:assembleDebug
./gradlew :app:assembleRelease
```

产物：

- `app/build/outputs/apk/debug/app-debug.apk`
- `app/build/outputs/apk/release/app-release.apk`（R8 + 资源压缩，约 3 MB）

release 使用旧版 `release.keystore` 签名，以便同一包名原地升级；签名凭据从
`local.properties` 的 `RELEASE_*` 字段读取。

### 提取器

```bash
# 在 WSL / Linux 下执行；默认使用 Windows NDK sysroot
extractor/build-android.sh aarch64-linux-android
cp extractor/target/aarch64-linux-android/release/stellar-extract \
   app/src/main/jniLibs/arm64-v8a/libstellar_extract.so

# 模拟器
extractor/build-android.sh x86_64-linux-android
cp extractor/target/x86_64-linux-android/release/stellar-extract \
   app/src/main/jniLibs/x86_64/libstellar_extract.so
```

## 驻留检测

native 在保留僵尸进程时会输出带 `held=` 的日志（例如
`zombie kept, retrying held=N`）。`parking without reap (zombie held)` 是无条件打印的，
不能作为判定依据。

App 侧每 2 秒 `tail` `/data/local/tmp/98260.log`：

- 新增日志中出现 `held=` → 状态置为 **已驻留**；
- 新增日志中出现 `[+] done` → 状态置为 **已退出**；
- 下次启动或再次运行前，如果 `parked_at` 仍有效（未重启），弹窗要求重启；
  重启后 `elapsedRealtime` 归零，自动清除该标记。

## 已知限制

- 运行依赖 Shizuku（shell uid 2000）和已安装的 Root 管理器；App 自身 seccomp
  禁止 `io_uring_setup`。
- 本地提取针对 ARM64 GKI 5.15 / 6.x 的布局；kallsyms 恢复失败时会在提取日志里给出原因。
- 运行失败可能触发内核 panic；成功时进程会驻留，重启是唯一安全清理方式。
- 仅限在自有或已获书面授权的设备上使用。
- 仅限 vivo 5.15.197 内核使用。
