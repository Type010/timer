# native sources

这里保存 App 内置二进制的源码，便于审计和重新构建。

```
native/
├── timer.c                 timer 引擎源码（5.15.197 PD2254 默认布局）
├── pd2254_offsets.h        timer.c 的编译期布局/符号默认值
├── build-timer.sh          用 NDK clang 构建 aarch64 timer
└── zclean/
    ├── zclean.c            清理 stale timerqueue 指针的内核模块
    ├── Makefile
    └── build.sh            针对 5.15 内核树构建 zclean.ko
```

## timer

```bash
# 默认使用 D:/toolchain/android-sdk 下的 NDK 28
./build-timer.sh
# 产物: native/timer
```

`timer.c` 支持 `--profile`：

- `schema 1`：5.15 GKI 布局，profile 只覆盖符号和两个 kmem 站点；
- `schema 2`：profile 携带 task/cred/k_itimer 布局，供无 BTF / 5.10 内核对；
- 没有 `--profile` 且 `uname -r` 与编译目标不一致时拒绝运行。

App 实际打包的是 `app/src/main/assets/timer`，重新构建后可覆盖该文件。

## zclean

`zclean.c` 只保留按 PID/node 清零 task_struct 中 stale timerqueue 指针的功能。
原版 APK 签名看门狗、白名单以及 `modemst/keystore/xbl/abl/uefi` 擦除逻辑已全部删除。

```bash
KSRC=/path/to/5.15-kernel-tree ./zclean/build.sh
# 产物: zclean/zclean.ko
```

模块通过 `ksud insmod` 加载；它会解析未定义符号并容忍 vermagic 差异。
App 实际打包的是 `app/src/main/assets/zclean.ko`。
