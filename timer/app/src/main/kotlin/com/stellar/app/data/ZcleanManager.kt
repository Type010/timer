package com.stellar.app.data

import android.content.Context
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/**
 * App-side zclean runner. Unlike the removed timer auto-load, this goes
 * through RootShell (KernelSU su), so the first attempt may require the user
 * to approve Timer in the root manager.
 */
object ZcleanManager {
    private const val HELD_PATH = "/data/local/tmp/98260_held"
    private const val SCAN_LEN = 5248

    /** True only when the held file has records whose PIDs are still zombies. */
    suspend fun hasHeld(): Boolean = withContext(Dispatchers.IO) {
        val raw = runCatching {
            ShizukuShell.exec("cat $HELD_PATH 2>/dev/null", timeoutMs = 10_000)
        }.getOrNull() ?: return@withContext false
        if (raw.code != 0) return@withContext false
        val pairs = raw.stdout.lineSequence().mapNotNull { line ->
            val parts = line.trim().split(Regex("\\s+"))
            if (parts.size < 2) return@mapNotNull null
            val pid = parts[0].toIntOrNull() ?: return@mapNotNull null
            val node = parts[1]
            if (pid <= 0 || !node.matches(Regex("0x[0-9a-fA-F]+"))) return@mapNotNull null
            pid
        }.toList()
        if (pairs.isEmpty()) return@withContext false
        pairs.any { pid ->
            val stat = runCatching {
                ShizukuShell.exec("cat /proc/$pid/stat 2>/dev/null", timeoutMs = 5_000)
            }.getOrNull() ?: return@any false
            stat.code == 0 && stat.stdout.substringAfter(") ", "").startsWith("Z")
        }
    }

    /** Number of pairs the timer's root worker cleaned before parking. */
    suspend fun timerCleanupCount(): Int = withContext(Dispatchers.IO) {
        val result = runCatching {
            ShizukuShell.exec(
                "cat /data/local/tmp/98260_zclean_ok 2>/dev/null",
                timeoutMs = 10_000,
            )
        }.getOrNull() ?: return@withContext 0
        result.stdout.trim().toIntOrNull() ?: 0
    }

    suspend fun clearTimerCleanupMarker() {
        withContext(Dispatchers.IO) {
            runCatching {
                ShizukuShell.exec(
                    "rm -f /data/local/tmp/98260_zclean_ok",
                    timeoutMs = 10_000,
                )
            }
        }
    }

    suspend fun cleanup(
        context: Context,
        release: String,
        ksudPath: String?,
        onLog: (String) -> Unit,
    ): Boolean = withContext(Dispatchers.IO) {
        if (ksudPath.isNullOrBlank()) {
            onLog("[clean] 未选择可用的管理器 ksud")
            return@withContext false
        }
        val modulePath = ZcleanModule.install(context, release, onLog)
            ?: return@withContext false

        val id = rootExec("id")
        onLog("[clean] su id: ${id.output.ifBlank { "exit=${id.code}" }}")
        if (id.code != 0 || !id.output.contains("uid=0")) {
            onLog("[clean] 需要在内核管理器里授权 Timer 使用 root")
            return@withContext false
        }

        val held = rootExec("cat $HELD_PATH 2>/dev/null")
        val pairs = held.output.lineSequence().mapNotNull { line ->
            val parts = line.trim().split(Regex("\\s+"))
            if (parts.size < 2) return@mapNotNull null
            val pid = parts[0].toIntOrNull() ?: return@mapNotNull null
            val node = parts[1]
            if (pid <= 0 || !node.matches(Regex("0x[0-9a-fA-F]+"))) return@mapNotNull null
            pid to node
        }.toList()
        if (pairs.isEmpty()) {
            onLog("[clean] 没有需要清理的 held 记录")
            rootExec("rm -f $HELD_PATH")
            ZcleanModule.cleanup(context)
            return@withContext true
        }

        var ok = 0
        var failed = 0
        var submitted = 0
        pairs.chunked(24).forEach { batch ->
            val zombies = batch.filter { (pid, _) ->
                rootExec("cat /proc/$pid/stat 2>/dev/null")
                    .output.substringAfter(") ", "").startsWith("Z")
            }
            if (zombies.isEmpty()) return@forEach
            val pids = zombies.joinToString(",") { it.first.toString() }
            val nodes = zombies.joinToString(",") { it.second }
            val command = "rmmod zclean 2>/dev/null; " +
                "${shellQuote(ksudPath)} insmod ${shellQuote(modulePath)} " +
                "pids=$pids nodes=$nodes scan_len=$SCAN_LEN"
            val result = rootExec(command, timeoutMs = 30_000)
            submitted += zombies.size
            if (result.code == 0) {
                ok++
                onLog("[clean] app su insmod ${zombies.size} pair(s) rc=0")
            } else {
                failed++
                onLog(
                    "[clean] app su insmod 失败: " +
                        result.output.ifBlank { "exit=${result.code}" },
                )
            }
        }
        onLog("[clean] app su done: pairs=$submitted ok=$ok failed=$failed")
        if (ok > 0 && failed == 0) {
            rootExec("rm -f $HELD_PATH")
            ZcleanModule.cleanup(context)
        }
        ok > 0
    }

    /**
     * Run through Shizuku's shell, then su.  This avoids the app's own su
     * prompt, which cannot be answered while the manager is being restarted.
     */
    private suspend fun rootExec(
        command: String,
        timeoutMs: Long = 60_000,
    ): ShizukuShell.Result =
        ShizukuShell.exec(
            "su -c ${shellQuote(command)}",
            timeoutMs = timeoutMs,
        )

    private fun shellQuote(value: String): String =
        "'" + value.replace("'", "'\\''") + "'"
}
