package com.stellar.app.data

import android.content.Context
import android.os.Build
import android.system.Os
import com.stellar.app.domain.DeviceInfo

object DeviceInfoReader {
    fun read(@Suppress("UNUSED_PARAMETER") context: Context): DeviceInfo {
        val kernel = runCatching { Os.uname().release }.getOrElse {
            System.getProperty("os.version").orEmpty()
        }
        val soc = runCatching { Build.SOC_MODEL }
            .getOrNull()
            ?.takeIf { it.isNotBlank() && it != Build.UNKNOWN }
            ?: Build.HARDWARE.orEmpty()
        return DeviceInfo(
            manufacturer = Build.MANUFACTURER.orEmpty().replaceFirstChar { it.uppercase() },
            model = Build.MODEL.orEmpty(),
            kernel = kernel.ifBlank { "?" },
            soc = soc.ifBlank { "?" },
            abi = Build.SUPPORTED_ABIS.firstOrNull().orEmpty().ifBlank { "?" },
        )
    }
}
