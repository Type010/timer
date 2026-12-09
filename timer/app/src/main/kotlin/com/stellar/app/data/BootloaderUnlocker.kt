package com.stellar.app.data

import android.content.Context
import android.util.Base64
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.File
import java.security.MessageDigest
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/**
 * Patches the two unlock flags of the GPT `devinfo` partition through root.
 *
 * Layout comes from the stock 4096-byte image: `ANDROID-BOOT!` magic at 0,
 * 0x0D is is_unlocked and 0x0E is is_unlock_critical. The stock image is
 * backed up before anything is written, and the write is verified by reading
 * the partition back.
 */
object BootloaderUnlocker {
    private const val IMAGE_SIZE = 4096
    private const val MAGIC = "ANDROID-BOOT!"
    private const val OFF_UNLOCKED = 0x0D
    private const val OFF_CRITICAL = 0x0E
    private val PARTITIONS = listOf(
        "/dev/block/by-name/devinfo",
        "/dev/block/bootdevice/by-name/devinfo",
    )

    data class Result(val ok: Boolean, val message: String)

    suspend fun unlock(context: Context): Result = withContext(Dispatchers.IO) {
        val id = RootShell.run("id")
        if (!id.isRoot) {
            return@withContext Result(false, "需要 root 权限")
        }

        val partition = PARTITIONS.firstOrNull { path ->
            RootShell.run("test -b $path && echo yes").output.trim() == "yes"
        } ?: return@withContext Result(false, "未找到 devinfo 分区")

        val stock = readImage(partition)
            ?: return@withContext Result(false, "读取 devinfo 失败")
        if (stock.size != IMAGE_SIZE) {
            return@withContext Result(false, "devinfo 长度异常：${stock.size}")
        }
        if (!stock.copyOfRange(0, MAGIC.length).contentEquals(MAGIC.toByteArray())) {
            return@withContext Result(false, "devinfo 结构不匹配")
        }

        val stamp = SimpleDateFormat("yyyyMMdd_HHmmss", Locale.US).format(Date())
        val backupDir = File(context.filesDir, "devinfo").apply { mkdirs() }
        val backup = File(backupDir, "devinfo_stock_$stamp.img")
        backup.writeBytes(stock)
        val digest = MessageDigest.getInstance("SHA-256")
            .digest(stock)
            .joinToString("") { "%02x".format(it) }
        File(backupDir, "devinfo_stock_$stamp.sha256").writeText("$digest  devinfo\n")

        val tmpBackup = "/data/local/tmp/devinfo_stock_$stamp.img"
        val copied = RootShell.run(
            "cp '${backup.absolutePath}' $tmpBackup && chmod 644 $tmpBackup",
        ).code == 0
        val backupPath = if (copied) tmpBackup else backup.absolutePath

        if (stock[OFF_UNLOCKED].toInt() == 1 && stock[OFF_CRITICAL].toInt() == 1) {
            return@withContext Result(true, "已是解锁状态")
        }

        val patched = stock.copyOf()
        patched[OFF_UNLOCKED] = 1
        patched[OFF_CRITICAL] = 1

        val payload = File(context.cacheDir, "devinfo_unlocked.img")
        payload.writeBytes(patched)
        try {
            val write = RootShell.run(
                "dd if='${payload.absolutePath}' of=$partition bs=$IMAGE_SIZE count=1 conv=fsync " +
                    "2>&1 && sync && echo WRITE_OK",
                timeoutMs = 30_000L,
            )
            if (write.code != 0 || !write.output.contains("WRITE_OK")) {
                return@withContext Result(false, "写入失败，备份：$backupPath")
            }
        } finally {
            runCatching { payload.delete() }
        }

        val readback = readImage(partition)
            ?: return@withContext Result(false, "回读失败，备份：$backupPath")
        if (!readback.contentEquals(patched)) {
            return@withContext Result(false, "写入校验失败，备份：$backupPath")
        }
        Result(true, "已解锁，备份：$backupPath")
    }

    private suspend fun readImage(partition: String): ByteArray? {
        val result = RootShell.run(
            "dd if=$partition bs=$IMAGE_SIZE count=1 2>/dev/null | base64",
            timeoutMs = 30_000L,
        )
        if (result.code != 0 || result.output.isBlank()) return null
        val encoded = result.output.filterNot { it.isWhitespace() }
        return runCatching {
            Base64.decode(encoded, Base64.NO_WRAP)
        }.getOrNull()
    }
}
