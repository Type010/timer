package com.stellar.app.data

import android.content.Context
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.File

/**
 * zclean.ko clears the stale timerqueue pointers of failed-plant zombies.
 *
 * The module is copied into the app's private files directory (not
 * /data/local/tmp). timer.c reads it through the ZCLEAN environment variable
 * and loads it with SYSCALL_finit_module after the caps handoff.
 */
object ZcleanModule {
    private const val ASSET = "zclean/zclean.ko"
    private const val FILE_NAME = "zclean.ko"
    private const val SUPPORTED_PREFIX = "5.15.197"

    suspend fun install(
        context: Context,
        release: String,
        onLog: (String) -> Unit,
    ): String? = withContext(Dispatchers.IO) {
        if (!release.startsWith(SUPPORTED_PREFIX)) {
            onLog("[clean] 当前内核 $release 未内置模块，跳过")
            return@withContext null
        }
        val module = runCatching {
            AssetReader.read(context, ASSET)
        }.getOrElse { error ->
            onLog("[clean] 读取内置模块失败: ${error.message}")
            return@withContext null
        }
        val target = File(context.filesDir, FILE_NAME)
        runCatching {
            target.writeBytes(module)
            target.setReadable(true, false)
        }.getOrElse { error ->
            onLog("[clean] 写入应用目录失败: ${error.message}")
            return@withContext null
        }
        onLog("[clean] 已写入应用私有目录 (${module.size} bytes)")
        target.absolutePath
    }

    fun cleanup(context: Context) {
        runCatching { File(context.filesDir, FILE_NAME).delete() }
    }
}
