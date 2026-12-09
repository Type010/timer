package com.stellar.app.data

import android.content.Context
import android.system.Os
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.File

/**
 * Loads patch.ko through KSU.
 *
 * The running kernel image is dumped from the current boot slot and parsed by
 * the bundled stellar-extract (`--patch`). The resulting check_modinfo offset
 * and expected instruction are written to /data/local/tmp/.patch_cfg; patch.ko
 * reads them at init. The module has no built-in kernel offset.
 */
object KernelPatchManager {
    private const val BOOT_TMP = "/data/local/tmp/.kpatch_boot.img"
    private const val EXTRACTOR_TMP = "/data/local/tmp/.kpatch_extract"
    private const val CFG_PATH = "/data/local/tmp/.patch_cfg"

    data class Result(val ok: Boolean, val message: String)

    suspend fun apply(
        context: Context,
        onLog: (String) -> Unit = {},
    ): Result = withContext(Dispatchers.IO) {
        val id = RootShell.run("id")
        if (!id.isRoot) return@withContext Result(false, "需要 root 权限")

        val release = runCatching { Os.uname().release }.getOrElse { "" }
        onLog("当前内核 $release")

        val partition = findBootPartition()
            ?: return@withContext Result(false, "未找到 boot 分区")
        val extractor = File(context.applicationInfo.nativeLibraryDir, "libstellar_extract.so")
        if (!extractor.isFile) return@withContext Result(false, "解析器缺失")

        try {
            val copy = RootShell.run(
                "cp '${extractor.absolutePath}' $EXTRACTOR_TMP && chmod 755 $EXTRACTOR_TMP",
                timeoutMs = 30_000L,
            )
            if (copy.code != 0) {
                return@withContext Result(false, "准备解析器失败：${copy.output.takeLast(160)}")
            }

            onLog("读取 $partition")
            val dump = RootShell.run(
                "dd if=$partition of=$BOOT_TMP bs=1M 2>&1 && chmod 644 $BOOT_TMP",
                timeoutMs = 120_000L,
            )
            if (dump.code != 0) {
                return@withContext Result(false, "读取 boot 失败：${dump.output.takeLast(200)}")
            }

            onLog("解析内核偏移")
            val parsed = RootShell.run(
                "$EXTRACTOR_TMP $BOOT_TMP --patch",
                timeoutMs = 180_000L,
            )
            if (parsed.code != 0) {
                return@withContext Result(false, "解析失败：${parsed.output.takeLast(300)}")
            }
            val values = parse(parsed.output)
            if (values["patch_supported"] != "1") {
                return@withContext Result(false, "未找到 vermagic 检查点，暂不支持该内核")
            }
            val vermagic = values["patch_vermagic"].orEmpty()
            if (vermagic.isNotBlank()) {
                // patch.ko itself is loaded through ksud, which ignores its
                // own vermagic.  The extracted value is informational only.
                onLog("当前内核 vermagic：$vermagic（不阻断）")
            }
            val offset = (values["patch_check_modinfo_off"] ?: "0x0")
                .removePrefix("0x").toIntOrNull(16) ?: 0
            val insn = (values["patch_check_modinfo_insn"] ?: "0x0")
                .removePrefix("0x").toLongOrNull(16) ?: 0L
            if (offset == 0 || insn == 0L) {
                return@withContext Result(false, "check_modinfo 解析结果无效，已拒绝打补丁")
            }
            onLog("check_modinfo +0x${offset.toString(16)}，指令 0x${insn.toString(16)}")

            if (RootShell.run("lsmod").output.lineSequence().any { it.startsWith("patch ") }) {
                onLog("patch 已加载")
                appendKernelLogs(onLog)
                return@withContext Result(true, "patch.ko 已在运行")
            }

            val cfg = RootShell.run(
                "printf 'cm_off=0x%x\\ncm_insn=0x%x\\n' $offset $insn > $CFG_PATH && chmod 644 $CFG_PATH",
                timeoutMs = 20_000L,
            )
            if (cfg.code != 0) {
                return@withContext Result(false, "写入补丁参数失败：${cfg.output.takeLast(160)}")
            }

            val patch = File(context.cacheDir, ".kpatch_patch.ko")
            patch.writeBytes(AssetReader.read(context, "kernel_patch/patch.ko"))
            patch.setReadable(true, false)
            try {
                onLog("通过 KSU 加载 patch.ko")
                val load = RootShell.run(
                    "if [ -x /data/adb/ksud ]; then /data/adb/ksud insmod '${patch.absolutePath}' 2>&1; " +
                        "else ksud insmod '${patch.absolutePath}' 2>&1; fi",
                    timeoutMs = 60_000L,
                )
                if (load.code != 0) {
                    return@withContext Result(false, "KSU 加载 patch.ko 失败：${load.output.takeLast(240)}")
                }
            } finally {
                patch.delete()
            }

            val lsmod = RootShell.run("lsmod").output
            if (lsmod.lineSequence().none { it.startsWith("patch ") }) {
                return@withContext Result(false, "patch.ko 未出现在 lsmod")
            }
            appendKernelLogs(onLog)
            Result(true, "patch.ko 已加载，后续 ko 可用普通 insmod")
        } catch (t: Throwable) {
            Result(false, t.message ?: "内核补丁失败")
        } finally {
            RootShell.run("rm -f $BOOT_TMP $EXTRACTOR_TMP $CFG_PATH", timeoutMs = 20_000L)
        }
    }

    private suspend fun appendKernelLogs(onLog: (String) -> Unit) {
        onLog("patch.ko 内核日志：")
        val result = RootShell.run(
            "dmesg | grep -E 'patch: (cm_off|load_module|check_modinfo|zeroed|already|unloaded|missing)' | tail -n 20",
            timeoutMs = 20_000L,
        )
        val lines = result.output.lineSequence().filter { it.isNotBlank() }.toList()
        if (lines.isEmpty()) {
            onLog("（未读到 patch: 日志）")
        } else {
            lines.forEach(onLog)
        }
    }

    private fun parse(text: String): Map<String, String> = text.lineSequence()
        .map { it.substringBefore('#').trim() }
        .filter { it.contains('=') }
        .associate { line ->
            val key = line.substringBefore('=').trim()
            val value = line.substringAfter('=').trim().trim('"')
            key to value
        }

    private suspend fun findBootPartition(): String? {
        val slot = RootShell.run("getprop ro.boot.slot_suffix").output.trim()
        val names = buildList {
            if (slot.isNotEmpty()) add("boot$slot")
            add("boot")
            add("boot_a")
            add("boot_b")
        }.distinct()
        for (name in names) {
            val path = "/dev/block/by-name/$name"
            if (RootShell.run("test -b $path && echo yes").output.trim() == "yes") {
                return path
            }
        }
        return null
    }
}
