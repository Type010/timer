package com.stellar.app.domain


enum class Screen { HOME, TOOLS, SETTINGS, OFFSETS, LOGS }

enum class ProfileSource(val label: String) {
    BUILTIN("内置"),
    EXTRACTED("本地提取"),
    IMPORTED("导入"),
}

data class Profile(
    val fileName: String,
    val source: ProfileSource,
    val values: Map<String, String>,
) {
    val release: String get() = value("release", "unknown")
    val sites: String get() = value("sites", "runtime")
    val schema: Int get() = value("schema", "1").toIntOrNull() ?: 1

    fun value(key: String, default: String = ""): String {
        val raw = values[key]?.trim().orEmpty()
        return if (raw.isEmpty() || raw == "null") default else raw
    }

    /** Fields the native loader refuses to start without. */
    fun missingFields(): List<String> {
        val required = if (schema <= 1) SCHEMA1_FIELDS else schema2Fields()
        return required.filter {
            val raw = values[it]?.trim().orEmpty()
            raw.isEmpty() || raw == "null"
        }
    }

    /**
     * Schema 2 carries the whole task/cred/k_itimer layout.  Kernels without
     * BTF (e.g. 5.10 GKI with CONFIG_USER_NS=n) have no `cred->ucounts`, so
     * that field and the init_ucounts symbol are only required when the
     * extractor reports cred_has_ucounts=1.
     */
    private fun schema2Fields(): List<String> = buildList {
        addAll(
            listOf(
                "release", "kimage_text_base",
                "task_cred", "task_seccomp",
                "cred_size", "cred_uid", "cred_euid",
                "cred_cap_inheritable", "cred_cap_permitted",
                "cred_cap_effective", "cred_cap_bset", "cred_cap_ambient",
                "cred_security", "cred_user", "cred_user_ns",
                "cred_group_info", "cred_has_ucounts",
                "kitimer_size", "kitimer_cpu_node",
                "off_selinux_enforcing", "off_init_user_ns",
                "off_init_groups",
                "timer_alloc_site", "timer_alloc_low21",
                "task_alloc_site", "task_alloc_low21", "task_alloc_bytes",
            ),
        )
        val hasUcounts = value(
            "cred_has_ucounts",
            if (value("cred_ucounts", "0") != "0") "1" else "0",
        ) != "0"
        if (hasUcounts) {
            add("cred_ucounts")
            add("off_init_ucounts")
        }
    }

    val usable: Boolean get() = sites == "profile" && missingFields().isEmpty()

    fun toText(): String = buildString {
        append("# Stellar profile ").append(fileName).append('\n')
        values.forEach { (key, value) -> append(key).append(" = ").append(value).append('\n') }
    }

    companion object {
        private val SCHEMA1_FIELDS = listOf(
            "release", "kimage_text_base", "task_cred", "task_seccomp",
            "cred_size", "cred_security", "cred_user", "cred_user_ns",
            "cred_ucounts", "cred_group_info", "off_selinux_enforcing",
            "off_init_user_ns", "off_init_ucounts", "off_init_groups",
            "kitimer_size", "kitimer_cpu_node",
            "timer_alloc_low21", "task_alloc_low21", "task_alloc_bytes",
        )

        fun parse(fileName: String, source: ProfileSource, text: String): Profile {
            val values = linkedMapOf<String, String>()
            text.lineSequence().forEach { raw ->
                val line = raw.substringBefore('#').trim()
                if (line.isEmpty()) return@forEach
                val eq = line.indexOf('=')
                if (eq <= 0) return@forEach
                val key = line.substring(0, eq).trim()
                var value = line.substring(eq + 1).trim()
                if (value.length >= 2 && value.startsWith('"') && value.endsWith('"')) {
                    value = value.substring(1, value.length - 1)
                }
                if (key.isNotEmpty()) values[key] = value
            }
            return Profile(fileName, source, values)
        }
    }
}

data class DeviceInfo(
    val manufacturer: String = "?",
    val model: String = "?",
    val kernel: String = "?",
    val soc: String = "?",
    val abi: String = "?",
) {
    val displayModel: String
        get() = listOf(manufacturer, model)
            .filter { it.isNotBlank() && it != "?" }
            .distinct()
            .joinToString(" ")
            .ifBlank { "?" }
}

data class ShizukuState(
    val binder: Boolean = false,
    val granted: Boolean = false,
    val uid: Int = -1,
)

data class ManagerInfo(
    val name: String,
    val pkg: String,
    val ksudPath: String? = null,
    val nativeKsudPath: String? = null,
    val installed: Boolean = false,
    val ksudAvailable: Boolean = false,
)

enum class RunPhase(val label: String) {
    IDLE("未运行"),
    PREPARING("准备中"),
    RUNNING("运行中"),
    PARKED("已驻留"),
    EXITED("已退出"),
    FAILED("失败"),
}

data class RunStatus(
    val phase: RunPhase = RunPhase.IDLE,
    val detail: String = "",
)

enum class LogTone { NORMAL, GOOD, WARN, BAD, COMMAND, MUTED }

data class LogEntry(val text: String, val tone: LogTone = LogTone.NORMAL)

data class ExtractUiState(
    val running: Boolean = false,
    val logs: List<String> = emptyList(),
    val result: Profile? = null,
    val error: String? = null,
)

data class UpdateInfo(
    val currentVersion: String,
    val latestVersion: String,
    val hasUpdate: Boolean,
    val forceUpdate: Boolean,
    val downloadUrl: String,
    val notes: String,
    val publishedAt: Long,
)

data class StellarUiState(
    val bootstrapped: Boolean = false,
    val screen: Screen = Screen.HOME,
    val device: DeviceInfo = DeviceInfo(),
    val profiles: List<Profile> = emptyList(),
    val selected: Profile? = null,
    val shizuku: ShizukuState = ShizukuState(),
    val managers: List<ManagerInfo> = emptyList(),
    val manager: ManagerInfo? = null,
    val extract: ExtractUiState = ExtractUiState(),
    val run: RunStatus = RunStatus(),
    val logs: List<LogEntry> = emptyList(),
    val updateChecking: Boolean = false,
    val updateInfo: UpdateInfo? = null,
    val updateError: String? = null,
    val forceUpdatePrompt: Boolean = false,
    val zcleanPending: Boolean = false,
    val zcleanRunning: Boolean = false,
    val diagnosticsEnabled: Boolean = false,
    val unlockRunning: Boolean = false,
    val kernelPatchRunning: Boolean = false,
    val kernelPatchLogs: List<String> = emptyList(),
    val message: String? = null,
)
