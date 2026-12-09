package com.stellar.app.data

import android.content.Context
import com.stellar.app.domain.ManagerInfo
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream

/** Finds the selected root manager's ksud and makes it reachable by shell. */
class ManagerScanner(private val context: Context) {
    private val prefs = context.getSharedPreferences("stellar_manager", Context.MODE_PRIVATE)

    fun installed(): List<ManagerInfo> = MANAGERS.map { spec ->
        val found = spec.packages.firstNotNullOfOrNull { pkg ->
            runCatching {
                context.packageManager.getApplicationInfo(pkg, 0)
            }.getOrNull()?.let { pkg to it }
        }
        val ksud = found?.second?.nativeLibraryDir?.let { dir -> findKsud(File(dir)) }
        ManagerInfo(
            name = spec.name,
            pkg = found?.first ?: spec.packages.first(),
            installed = found != null,
            ksudAvailable = ksud != null,
        )
    }

    fun resolve(manager: ManagerInfo): ManagerInfo {
        val appInfo = runCatching {
            context.packageManager.getApplicationInfo(manager.pkg, 0)
        }.getOrNull() ?: return manager.copy(
            installed = false,
            ksudPath = null,
            nativeKsudPath = null,
            ksudAvailable = false,
        )
        val dir = appInfo.nativeLibraryDir?.let(::File)
        val ksud = dir?.let(::findKsud)
            ?: return manager.copy(
                installed = true,
                ksudPath = null,
                nativeKsudPath = null,
                ksudAvailable = false,
            )
        val installedPath = installKsud(ksud)
        return manager.copy(
            installed = true,
            ksudPath = installedPath,
            nativeKsudPath = ksud.absolutePath,
            ksudAvailable = true,
        )
    }

    fun selectedPackage(): String =
        prefs.getString("pkg", MANAGERS.first().packages.first()).orEmpty()

    fun select(manager: ManagerInfo) {
        prefs.edit().putString("pkg", manager.pkg).apply()
    }

    private fun findKsud(dir: File): File? {
        val files = dir.listFiles() ?: return null
        var best: File? = null
        var bestLength = 0L
        for (file in files) {
            if (!file.isFile || file.length() < 512 * 1024) continue
            if (!isElf(file)) continue
            if (containsAscii(file, "late-load")) return file
            if (file.length() > bestLength) {
                best = file
                bestLength = file.length()
            }
        }
        return best
    }

    private fun isElf(file: File): Boolean = runCatching {
        FileInputStream(file).use { input ->
            val header = ByteArray(4)
            input.read(header) == 4 &&
                header[0] == 0x7f.toByte() &&
                header[1] == 'E'.code.toByte() &&
                header[2] == 'L'.code.toByte() &&
                header[3] == 'F'.code.toByte()
        }
    }.getOrDefault(false)

    private fun containsAscii(file: File, needle: String): Boolean {
        val target = needle.toByteArray()
        if (target.isEmpty()) return false
        return runCatching {
            FileInputStream(file).use { input ->
                val buffer = ByteArray(1 shl 20)
                var carry = 0
                while (true) {
                    val read = input.read(buffer, carry, buffer.size - carry)
                    if (read <= 0) break
                    val total = carry + read
                    var index = 0
                    while (index + target.size <= total) {
                        var match = true
                        for (j in target.indices) {
                            if (buffer[index + j] != target[j]) {
                                match = false
                                break
                            }
                        }
                        if (match) return@use true
                        index++
                    }
                    carry = minOf(target.size - 1, total)
                    System.arraycopy(buffer, total - carry, buffer, 0, carry)
                }
                false
            }
        }.getOrDefault(false)
    }

    private fun installKsud(source: File): String {
        val destination = File(context.filesDir, "ksud")
        FileInputStream(source).use { input ->
            FileOutputStream(destination).use { output ->
                input.copyTo(output, 64 * 1024)
            }
        }
        destination.setExecutable(true, false)
        destination.setReadable(true, false)
        // 0711 on files/: shell must be able to traverse to ksud.
        context.filesDir.setExecutable(true, false)
        return destination.absolutePath
    }

    data class ManagerSpec(val name: String, val packages: List<String>)

    companion object {
        /** Current package first, legacy package kept so old installs still resolve. */
        val MANAGERS = listOf(
            ManagerSpec("KernelSU", listOf("me.weishu.kernelsu")),
            ManagerSpec("ReSukiSU/BakaSu", listOf("com.resukisu.resukisu")),
            ManagerSpec(
                "SukiSU-Nova",
                listOf("com.sukisu.nova", "com.sukisu.ultra"),
            ),
        )
    }
}
