package com.stellar.app.data

import android.content.Context
import android.net.Uri
import com.stellar.app.domain.Profile
import com.stellar.app.domain.ProfileSource
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.util.concurrent.TimeUnit

/**
 * Runs the bundled `libstellar_extract.so` against a local boot.img / Image.
 * The extractor recovers kallsyms and the two kmem call sites offline.  When
 * the image has no BTF it derives the task/cred/k_itimer layout from AArch64
 * instruction patterns, so kernels built without CONFIG_DEBUG_INFO_BTF are
 * supported too.
 */
class Extractor(private val context: Context) {
    suspend fun extract(uri: Uri, onLog: (String) -> Unit): Profile =
        withContext(Dispatchers.IO) {
            val image = File(context.cacheDir, "stellar-image-${System.nanoTime()}.img")
            try {
                onLog("读取镜像…")
                copyToCache(uri, image, onLog)
                onLog("镜像 ${formatSize(image.length())}")

                val binary = File(
                    context.applicationInfo.nativeLibraryDir,
                    "libstellar_extract.so",
                )
                if (!binary.isFile) {
                    throw IOException("提取器缺失: ${binary.absolutePath}")
                }
                binary.setExecutable(true, false)

                onLog("解析 kallsyms / 结构布局 / 分配站点…")
                val process = ProcessBuilder(binary.absolutePath, image.absolutePath)
                    .redirectErrorStream(false)
                    .start()
                val stdout = ByteArrayOutputStream()
                val stderr = StringBuilder()
                val exitCode = coroutineScope {
                    val errJob = launch(Dispatchers.IO) {
                        process.errorStream.bufferedReader().useLines { lines ->
                            lines.forEach { line ->
                                synchronized(stderr) { stderr.appendLine(line) }
                                onLog(line)
                            }
                        }
                    }
                    val outJob = launch(Dispatchers.IO) {
                        process.inputStream.copyTo(stdout)
                    }
                    val finished = process.waitFor(180, TimeUnit.SECONDS)
                    if (!finished) {
                        process.destroyForcibly()
                        errJob.cancel()
                        outJob.cancel()
                        throw IOException("提取超时（180 秒）")
                    }
                    errJob.join()
                    outJob.join()
                    process.exitValue()
                }
                val output = stdout.toString(Charsets.UTF_8.name())
                if (exitCode != 0) {
                    val reason = stderr.lineSequence()
                        .lastOrNull { it.startsWith("error:") }
                        ?: stderr.lineSequence().lastOrNull { it.isNotBlank() }
                        ?: "exit=$exitCode"
                    throw IOException(reason)
                }
                val profile = Profile.parse(
                    fileName = "extracted.conf",
                    source = ProfileSource.EXTRACTED,
                    text = output,
                )
                if (profile.release == "unknown") {
                    throw IOException("提取器没有返回 release")
                }
                val missing = profile.missingFields()
                if (missing.isNotEmpty()) {
                    throw IOException("提取结果缺少字段: ${missing.joinToString()}")
                }
                onLog("提取完成: ${profile.release}")
                profile
            } finally {
                image.delete()
            }
        }

    private fun copyToCache(uri: Uri, target: File, onLog: (String) -> Unit) {
        val input = context.contentResolver.openInputStream(uri)
            ?: throw IOException("无法打开所选文件")
        input.use { source ->
            FileOutputStream(target).use { output ->
                val buffer = ByteArray(1 shl 20)
                var total = 0L
                var nextReport = 16L * 1024 * 1024
                while (true) {
                    val read = source.read(buffer)
                    if (read <= 0) break
                    output.write(buffer, 0, read)
                    total += read
                    if (total >= nextReport) {
                        onLog("已读取 ${formatSize(total)}")
                        nextReport += 16L * 1024 * 1024
                    }
                }
            }
        }
    }

    private fun formatSize(bytes: Long): String = when {
        bytes >= 1 shl 20 -> "%.1f MB".format(bytes / (1 shl 20).toDouble())
        bytes >= 1 shl 10 -> "%.1f KB".format(bytes / (1 shl 10).toDouble())
        else -> "$bytes B"
    }
}
