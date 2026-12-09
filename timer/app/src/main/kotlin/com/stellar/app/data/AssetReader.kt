package com.stellar.app.data

import android.content.Context
import java.io.IOException

/**
 * Reads the app's plain runtime assets.
 *
 * The previous build encrypted timer / zclean.ko / patch.ko / profiles and
 * verified a detached signature before decryption.  The assets are now stored
 * as plain files under assets/ and are read directly; there is no content key,
 * no signature check and no native decryption path.
 */
object AssetReader {
    fun read(context: Context, logicalName: String): ByteArray {
        val path = pathFor(logicalName)
        return try {
            context.assets.open(path).use { it.readBytes() }
        } catch (t: IOException) {
            throw IOException("读取内置文件失败: $path", t)
        }
    }

    fun pathFor(logicalName: String): String = when {
        logicalName == "timer" -> "timer"
        logicalName == "zclean/zclean.ko" -> "zclean.ko"
        logicalName.startsWith("kernel_patch/") ->
            "kernel_patch/" + logicalName.removePrefix("kernel_patch/")
        logicalName.startsWith("kernel_profiles/") ->
            "profiles/" + logicalName.removePrefix("kernel_profiles/")
        else -> logicalName
    }
}
