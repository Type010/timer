package com.stellar.app.data

import android.content.pm.PackageManager
import com.stellar.app.domain.ShizukuState
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import rikka.shizuku.Shizuku
import java.io.ByteArrayOutputStream
import java.io.IOException

/**
 * Runs commands as shell through Shizuku. The app process cannot use
 * io_uring_setup under its own seccomp profile, so the exploit itself must be
 * started by uid 2000.
 */
object ShizukuShell {
    data class Result(val code: Int, val stdout: String, val stderr: String) {
        val output: String
            get() = listOf(stdout, stderr).filter { it.isNotBlank() }.joinToString("\n").trim()
    }

    fun state(): ShizukuState = runCatching {
        val binder = Shizuku.pingBinder()
        val granted = binder &&
            Shizuku.checkSelfPermission() == PackageManager.PERMISSION_GRANTED
        ShizukuState(
            binder = binder,
            granted = granted,
            uid = if (granted) Shizuku.getUid() else -1,
        )
    }.getOrElse { ShizukuState() }

    fun requestPermission(requestCode: Int): Boolean = runCatching {
        Shizuku.requestPermission(requestCode)
        true
    }.getOrDefault(false)

    suspend fun exec(
        command: String,
        stdin: ByteArray? = null,
        timeoutMs: Long = 120_000L,
    ): Result = withContext(Dispatchers.IO) {
        val process = newProcess(command)
        try {
            if (stdin != null) {
                process.outputStream.use { it.write(stdin) }
            } else {
                process.outputStream.close()
            }
            coroutineScope {
                val out = async(Dispatchers.IO) {
                    process.inputStream.use { readAll(it) }
                }
                val err = async(Dispatchers.IO) {
                    process.errorStream.use { readAll(it) }
                }

                /*
                 * ShizukuRemoteProcess does not implement the timed
                 * Process.waitFor(timeout, unit); its default implementation
                 * calls exitValue() while the process is still running and
                 * throws IllegalArgumentException("process hasn't exited").
                 * Poll exitValue() instead and treat that exact exception as
                 * "still running".
                 */
                val deadline = System.nanoTime() + timeoutMs * 1_000_000L
                var exitCode: Int? = null
                while (System.nanoTime() < deadline) {
                    exitCode = try {
                        process.exitValue()
                    } catch (_: IllegalArgumentException) {
                        null
                    } catch (_: IllegalThreadStateException) {
                        null
                    }
                    if (exitCode != null) break
                    delay(50)
                }
                if (exitCode == null) {
                    process.destroyForcibly()
                    out.cancel()
                    err.cancel()
                    throw IOException("shell command timed out")
                }
                val stdout = withTimeoutOrNull(10_000L) { out.await() } ?: ByteArray(0)
                val stderr = withTimeoutOrNull(10_000L) { err.await() } ?: ByteArray(0)
                Result(
                    code = exitCode,
                    stdout = stdout.toString(Charsets.UTF_8).trim(),
                    stderr = stderr.toString(Charsets.UTF_8).trim(),
                )
            }
        } finally {
            runCatching { process.destroy() }
        }
    }

    private fun newProcess(command: String): Process {
        val method = Shizuku::class.java.getDeclaredMethod(
            "newProcess",
            Array<String>::class.java,
            Array<String>::class.java,
            String::class.java,
        )
        method.isAccessible = true
        return method.invoke(
            null,
            arrayOf("sh", "-c", command),
            null,
            "/data/local/tmp",
        ) as Process
    }

    private fun readAll(input: java.io.InputStream): ByteArray {
        val output = ByteArrayOutputStream()
        val buffer = ByteArray(16 * 1024)
        while (true) {
            val read = input.read(buffer)
            if (read <= 0) break
            output.write(buffer, 0, read)
        }
        return output.toByteArray()
    }
}
