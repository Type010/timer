package com.stellar.app.data

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.withContext
import java.util.concurrent.TimeUnit

/**
 * Runs a command through the device's su. The first call may make KernelSU
 * show a root-request prompt for this app; the user has to approve it in the
 * manager before the command can return uid 0.
 */
object RootShell {
    data class Result(val code: Int, val output: String) {
        val isRoot: Boolean
            get() = code == 0 && Regex("(^|\\s)uid=0(\\s|\\()").containsMatchIn(output)
    }

    suspend fun run(command: String, timeoutMs: Long = 60_000L): Result =
        withContext(Dispatchers.IO) {
            val candidates = listOf("/system/bin/su", "su")
            var last = "su unavailable"
            for (su in candidates) {
                val process = runCatching {
                    ProcessBuilder(su, "-c", command)
                        .redirectErrorStream(true)
                        .start()
                }.getOrNull() ?: continue
                try {
                    val reader = async(Dispatchers.IO) {
                        process.inputStream.use { it.readBytes() }
                    }
                    val finished = process.waitFor(timeoutMs, TimeUnit.MILLISECONDS)
                    if (!finished) {
                        process.destroyForcibly()
                        return@withContext Result(-1, "su timeout")
                    }
                    val output = reader.await().toString(Charsets.UTF_8).trim()
                    return@withContext Result(process.exitValue(), output)
                } catch (t: Throwable) {
                    last = t.message ?: t.javaClass.simpleName
                } finally {
                    runCatching { process.destroy() }
                }
            }
            Result(-1, last)
        }
}
