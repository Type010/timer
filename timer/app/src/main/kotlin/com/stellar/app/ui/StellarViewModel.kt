package com.stellar.app.ui

import android.app.Application
import android.net.Uri
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.stellar.app.BuildConfig
import com.stellar.app.data.BootloaderUnlocker
import com.stellar.app.data.DeviceInfoReader
import com.stellar.app.data.ExploitRepository
import com.stellar.app.data.Extractor
import com.stellar.app.data.KernelPatchManager
import com.stellar.app.data.ManagerScanner
import com.stellar.app.data.ProfileStore
import com.stellar.app.data.RootShell
import com.stellar.app.data.ShizukuShell
import com.stellar.app.data.UpdateClient
import com.stellar.app.data.ZcleanManager
import com.stellar.app.domain.ExtractUiState
import com.stellar.app.domain.LogEntry
import com.stellar.app.domain.LogTone
import com.stellar.app.domain.ManagerInfo
import com.stellar.app.domain.Profile
import com.stellar.app.domain.ProfileSource
import com.stellar.app.domain.RunPhase
import com.stellar.app.domain.RunStatus
import com.stellar.app.domain.Screen
import com.stellar.app.domain.StellarUiState
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

class StellarViewModel(application: Application) : AndroidViewModel(application) {
    private val profiles = ProfileStore(application)
    private val managers = ManagerScanner(application)
    private val extractor = Extractor(application)
    private val repository = ExploitRepository(application)
    private val updateClient = UpdateClient(application)

    private val _state = MutableStateFlow(StellarUiState())
    val state = _state.asStateFlow()

    private val runPrefs = application.getSharedPreferences("stellar_run", 0)
    private val settingsPrefs = application.getSharedPreferences("stellar_settings", 0)
    private var runJob: Job? = null
    private var historyLoaded = false
    private var historyLoading = false

    init {
        val device = DeviceInfoReader.read(application)
        _state.update {
            it.copy(
                bootstrapped = true,
                screen = Screen.HOME,
                device = device,
                diagnosticsEnabled = settingsPrefs.getBoolean("diagnostics", false),
            )
        }
        refreshProfiles()
        refreshShizuku()
        refreshManagers()
        checkUpdate(manual = false)
        if (runPrefs.getBoolean("zclean_pending", false)) {
            // Never trust a persisted flag from another boot/run; the held
            // file is re-validated against live zombie PIDs in refreshShizuku().
            runPrefs.edit().putBoolean("zclean_pending", false).apply()
            _state.update { it.copy(zcleanPending = false) }
        }
    }

    // ----------------------------------------------------------------- update

    fun checkUpdate(manual: Boolean = false) {
        if (_state.value.updateChecking) return
        _state.update { it.copy(updateChecking = true, updateError = null) }
        viewModelScope.launch {
            try {
                val info = updateClient.check(BuildConfig.VERSION_NAME)
                _state.update {
                    it.copy(
                        updateChecking = false,
                        updateInfo = info,
                        updateError = null,
                        forceUpdatePrompt = info.hasUpdate && info.forceUpdate,
                    )
                }
                if (manual) {
                    _state.update {
                        it.copy(
                            message = if (info.hasUpdate) {
                                "发现新版本 ${info.latestVersion}"
                            } else {
                                "已是最新版本"
                            },
                        )
                    }
                }
            } catch (t: Throwable) {
                _state.update {
                    it.copy(
                        updateChecking = false,
                        updateError = if (manual) {
                            t.message ?: "检查更新失败"
                        } else {
                            null
                        },
                    )
                }
            }
        }
    }

    fun dismissForceUpdatePrompt() {
        _state.update { it.copy(forceUpdatePrompt = false) }
    }

    // --------------------------------------------------------------- profiles

    private fun refreshProfiles() {
        viewModelScope.launch(Dispatchers.IO) {
            val loaded = profiles.load()
            val device = _state.value.device
            val saved = profiles.resolveSelection(loaded)
            val matching = loaded.firstOrNull {
                it.release == device.kernel && it.usable
            }
            val selected = saved ?: matching
            if (selected != null) profiles.select(selected)
            _state.update {
                it.copy(profiles = loaded, selected = selected)
            }
        }
    }

    fun selectProfile(profile: Profile) {
        profiles.select(profile)
        _state.update { it.copy(selected = profile) }
    }

    fun openOffsets() {
        _state.update { it.copy(screen = Screen.OFFSETS) }
    }

    fun backToHome() {
        _state.update { it.copy(screen = Screen.HOME) }
    }

    fun openTools() {
        _state.update { it.copy(screen = Screen.TOOLS) }
    }

    fun openSettings() {
        _state.update { it.copy(screen = Screen.SETTINGS) }
    }

    fun setDiagnostics(enabled: Boolean) {
        settingsPrefs.edit().putBoolean("diagnostics", enabled).apply()
        _state.update { it.copy(diagnosticsEnabled = enabled) }
    }

    fun extractImage(uri: Uri) {
        if (_state.value.extract.running) return
        _state.update {
            it.copy(
                extract = ExtractUiState(running = true),
                message = null,
            )
        }
        viewModelScope.launch {
            try {
                val extracted = extractor.extract(uri) { line -> appendExtractLog(line) }
                val saved = withContext(Dispatchers.IO) {
                    profiles.saveExtracted(extracted.toText())
                }
                val loaded = withContext(Dispatchers.IO) { profiles.load() }
                profiles.select(saved)
                _state.update {
                    it.copy(
                        profiles = loaded,
                        selected = saved,
                        extract = ExtractUiState(result = saved),
                        message = "已生成并选中配置 ${saved.release}",
                    )
                }
            } catch (t: Throwable) {
                appendExtractLog("错误：${t.message}")
                _state.update {
                    it.copy(
                        extract = it.extract.copy(
                            running = false,
                            error = t.message ?: "提取失败",
                        ),
                    )
                }
            }
        }
    }

    private fun appendExtractLog(line: String) {
        _state.update {
            val logs = (it.extract.logs + line).takeLast(400)
            it.copy(extract = it.extract.copy(logs = logs, running = true))
        }
    }

    fun dismissExtractResult() {
        _state.update { it.copy(extract = it.extract.copy(result = null, error = null)) }
    }

    /**
     * Import a profile (.conf) picked from any document provider.  The file is
     * validated against the same fields the native loader requires, saved next
     * to the extracted profiles, and selected immediately so the shop can hand
     * the device over without going through boot-image extraction.
     */
    fun importProfile(uri: Uri) {
        viewModelScope.launch {
            try {
                val text = withContext(Dispatchers.IO) {
                    val resolver = getApplication<Application>().contentResolver
                    resolver.openInputStream(uri)?.use { input ->
                        val limit = 256 * 1024
                        val out = java.io.ByteArrayOutputStream()
                        val chunk = ByteArray(16 * 1024)
                        var total = 0
                        while (true) {
                            val read = input.read(chunk)
                            if (read <= 0) break
                            total += read
                            if (total > limit) {
                                throw IllegalStateException("配置文件过大（上限 256 KB）")
                            }
                            out.write(chunk, 0, read)
                        }
                        out.toByteArray().toString(Charsets.UTF_8)
                    } ?: throw IllegalStateException("无法读取文件")
                }
                val parsed = Profile.parse("import.conf", ProfileSource.IMPORTED, text)
                if (parsed.release.isBlank() || parsed.release == "unknown") {
                    throw IllegalStateException("不是有效的偏移配置：缺少 release")
                }
                if (!parsed.usable) {
                    val missing = parsed.missingFields()
                    throw IllegalStateException(
                        if (missing.isEmpty()) {
                            "配置类型不是 profile"
                        } else {
                            "配置缺少字段：${missing.joinToString()}"
                        },
                    )
                }
                val saved = withContext(Dispatchers.IO) { profiles.saveExtracted(text) }
                val loaded = withContext(Dispatchers.IO) { profiles.load() }
                profiles.select(saved)
                _state.update {
                    it.copy(
                        profiles = loaded,
                        selected = saved,
                        message = "已导入配置 ${saved.release}",
                    )
                }
            } catch (t: Throwable) {
                _state.update { it.copy(message = "导入失败：${t.message ?: "未知错误"}") }
            }
        }
    }

    // ---------------------------------------------------------------- shizuku

    fun refreshShizuku() {
        val shizuku = ShizukuShell.state()
        _state.update { it.copy(shizuku = shizuku) }
        if (shizuku.granted) {
            refreshManagers()
            loadHistoryLogsIfNeeded()
            viewModelScope.launch {
                val pending = runCatching { ZcleanManager.hasHeld() }.getOrDefault(false)
                if (pending != _state.value.zcleanPending) {
                    runPrefs.edit().putBoolean("zclean_pending", pending).apply()
                    _state.update { it.copy(zcleanPending = pending) }
                }
            }
        }
    }

    fun requestShizukuPermission(requestCode: Int) {
        if (!ShizukuShell.requestPermission(requestCode)) {
            _state.update { it.copy(message = "无法请求 Shizuku 授权") }
        }
    }

    fun onResume() {
        refreshShizuku()
    }

    fun rebootDevice(soft: Boolean) {
        viewModelScope.launch {
            _state.update { it.copy(message = if (soft) "正在软重启…" else "正在重启…") }
            val ksud = _state.value.manager?.ksudPath
                ?: _state.value.manager?.nativeKsudPath
            val ok = if (soft) {
                if (ksud.isNullOrBlank()) {
                    _state.update { it.copy(message = "软重启需要可用的管理器 ksud") }
                    return@launch
                }
                val direct = runCatching { RootShell.run("'$ksud' soft-reboot", 30_000) }
                    .getOrNull()
                if (direct?.code == 0) {
                    true
                } else {
                    runCatching { ShizukuShell.exec("reboot userspace", timeoutMs = 20_000) }
                        .getOrNull()?.code == 0
                }
            } else {
                val direct = runCatching { RootShell.run("reboot", 20_000) }.getOrNull()
                if (direct?.code == 0) {
                    true
                } else {
                    runCatching { ShizukuShell.exec("svc power reboot", timeoutMs = 20_000) }
                        .getOrNull()?.code == 0
                }
            }
            if (!ok) {
                _state.update {
                    it.copy(message = if (soft) "软重启失败：需要 root 或可用的 ksud" else "重启失败：需要 root 或 Shizuku")
                }
            }
        }
    }

    private fun refreshManagers() {
        viewModelScope.launch {
            val installed = withContext(Dispatchers.IO) { managers.installed() }
            val selectedPkg = managers.selectedPackage()
            val chosen = installed.firstOrNull { it.pkg == selectedPkg && it.ksudAvailable }
                ?: installed.firstOrNull { it.ksudAvailable }
            val resolved = chosen?.let {
                withContext(Dispatchers.IO) {
                    runCatching { managers.resolve(it) }.getOrElse { chosen }
                }
            }
            _state.update { it.copy(managers = installed, manager = resolved) }
        }
    }

    fun selectManager(manager: ManagerInfo) {
        managers.select(manager)
        viewModelScope.launch {
            val resolved = withContext(Dispatchers.IO) {
                runCatching { managers.resolve(manager) }.getOrElse { manager }
            }
            _state.update { it.copy(manager = resolved) }
        }
    }

    fun refreshManagersNow() {
        refreshManagers()
    }

    fun notify(message: String) {
        _state.update { it.copy(message = message) }
    }

    // ------------------------------------------------------------------- run

    fun requestRun() {
        val current = _state.value
        if (runJob?.isActive == true) {
            _state.update { it.copy(message = "Timer 正在运行") }
            return
        }
        if (current.extract.running) {
            _state.update { it.copy(message = "正在提取偏移，请稍候") }
            return
        }
        if (current.selected == null) {
            _state.update { it.copy(message = "先获取一份偏移配置") }
            return
        }
        if (!current.selected.usable) {
            _state.update { it.copy(message = "配置缺少必需字段") }
            return
        }
        if (!current.shizuku.granted) {
            _state.update { it.copy(message = "需要 Shizuku 授权后才能以 shell 运行") }
            return
        }
        val ksud = current.manager?.ksudPath
        if (ksud.isNullOrBlank()) {
            _state.update { it.copy(message = "没有找到可用的 ksud，请选择已安装的管理器") }
            return
        }
        startRun(current.selected, ksud)
    }

    private fun startRun(profile: Profile, ksudPath: String) {
        runJob?.cancel()
        historyLoaded = true
        _state.update {
            it.copy(
                screen = Screen.LOGS,
                logs = emptyList(),
                run = RunStatus(RunPhase.PREPARING, "正在准备"),
                message = null,
            )
        }
        runJob = viewModelScope.launch {
            try {
                val started = repository.prepareAndStart(
                    profile,
                    ksudPath,
                    _state.value.diagnosticsEnabled,
                ) { line ->
                    appendLog(line)
                }
                _state.update {
                    it.copy(run = RunStatus(RunPhase.RUNNING, "Timer 已启动"))
                }
                when (repository.follow(started) { line -> appendLog(line) }) {
                    ExploitRepository.FollowOutcome.PARKED -> {
                        appendLog("[+] Timer 运行结束，进程驻留以保持内核状态")
                        // Do not invoke su automatically: the first run needs
                        // the user to approve Timer in KernelSU. The manager's
                        // late-load restart may still be in flight here, so an
                        // early su/zclean would race it and always fail. Keep
                        // the held list/module and expose the cleanup action.
                        runCatching { repository.cleanup(started, keepZclean = true) }
                        runPrefs.edit().putBoolean("zclean_pending", true).apply()
                        _state.update {
                            it.copy(
                                zcleanPending = true,
                                message = "zclean 残留待清理，可在工具页清理（需 root）",
                                run = RunStatus(
                                    RunPhase.PARKED,
                                    "运行结束（进程驻留）",
                                ),
                            )
                        }
                    }
                    ExploitRepository.FollowOutcome.EXITED -> {
                        appendLog("[!] Timer 进程已退出（日志出现 [+] done）")
                        cleanupRun(started)
                        _state.update {
                            it.copy(run = RunStatus(RunPhase.EXITED, "进程已退出"))
                        }
                    }
                    ExploitRepository.FollowOutcome.CANCELLED -> Unit
                }
            } catch (t: Throwable) {
                val message = t.message ?: t.javaClass.simpleName
                appendLog("错误：$message")
                _state.update {
                    it.copy(run = RunStatus(RunPhase.FAILED, message))
                }
            }
        }
    }

    private suspend fun cleanupRun(started: ExploitRepository.Started) {
        val cleaned = runCatching { repository.cleanup(started) }.getOrDefault(false)
        appendLog(
            if (cleaned) {
                "[clean] 已清理运行残留文件"
            } else {
                "[clean] 残留清理失败"
            },
        )
    }

    fun unlockBootloader() {
        if (_state.value.unlockRunning) return
        _state.update { it.copy(unlockRunning = true, message = null) }
        viewModelScope.launch {
            val result = runCatching {
                BootloaderUnlocker.unlock(getApplication())
            }.getOrElse {
                BootloaderUnlocker.Result(false, it.message ?: "解锁失败")
            }
            _state.update {
                it.copy(unlockRunning = false, message = result.message)
            }
        }
    }

    fun applyKernelPatch() {
        if (_state.value.kernelPatchRunning) return
        _state.update {
            it.copy(
                kernelPatchRunning = true,
                kernelPatchLogs = emptyList(),
                message = null,
            )
        }
        viewModelScope.launch {
            val result = runCatching {
                KernelPatchManager.apply(getApplication()) { line ->
                    _state.update {
                        it.copy(kernelPatchLogs = (it.kernelPatchLogs + line).takeLast(200))
                    }
                }
            }.getOrElse {
                KernelPatchManager.Result(false, it.message ?: "内核补丁失败")
            }
            _state.update {
                it.copy(
                    kernelPatchRunning = false,
                    kernelPatchLogs = (it.kernelPatchLogs + result.message).takeLast(200),
                    message = result.message,
                )
            }
        }
    }

    fun dismissKernelPatchLogs() {
        if (_state.value.kernelPatchRunning) return
        _state.update { it.copy(kernelPatchLogs = emptyList()) }
    }

    fun retryZclean() {
        val current = _state.value
        if (current.zcleanRunning) return
        val profile = current.selected
        if (profile == null) {
            _state.update { it.copy(message = "没有选中的偏移配置") }
            return
        }
        _state.update { it.copy(zcleanRunning = true, message = null) }
        viewModelScope.launch {
            val cached = _state.value.manager
            var ksud = cached?.nativeKsudPath ?: cached?.ksudPath
            if (ksud.isNullOrBlank()) {
                // Returning from the KernelSU grant screen triggers an async
                // manager refresh; resolve again instead of trusting null.
                val installed = withContext(Dispatchers.IO) { managers.installed() }
                val selectedPkg = managers.selectedPackage()
                val chosen = installed.firstOrNull { it.pkg == selectedPkg && it.ksudAvailable }
                    ?: installed.firstOrNull { it.ksudAvailable }
                val resolved = chosen?.let {
                    withContext(Dispatchers.IO) {
                        runCatching { managers.resolve(it) }.getOrElse { chosen }
                    }
                }
                if (resolved != null) {
                    _state.update { it.copy(manager = resolved) }
                    ksud = resolved.nativeKsudPath ?: resolved.ksudPath
                }
            }
            if (ksud.isNullOrBlank()) {
                _state.update {
                    it.copy(
                        zcleanRunning = false,
                        message = "没有找到可用的 ksud，请重新扫描管理器",
                    )
                }
                return@launch
            }
            val ok = runCatching {
                ZcleanManager.cleanup(
                    context = getApplication(),
                    release = profile.release,
                    ksudPath = ksud,
                ) { line -> appendLog(line) }
            }.getOrDefault(false)
            _state.update {
                it.copy(
                    zcleanRunning = false,
                    zcleanPending = !ok,
                    message = if (ok) {
                        "残留清理完成"
                    } else {
                        "残留清理失败：请确认 KernelSU 已授权 Timer 使用 root"
                    },
                )
            }
            runPrefs.edit().putBoolean("zclean_pending", !ok).apply()
        }
    }

    private fun toLogEntry(line: String): LogEntry {        val tone = when {
            line.startsWith("[+]") -> LogTone.GOOD
            line.startsWith("[-]") -> LogTone.BAD
            line.startsWith("[!]") -> LogTone.WARN
            line.startsWith("$") -> LogTone.COMMAND
            else -> LogTone.NORMAL
        }
        return LogEntry(line, tone)
    }

    private fun appendLog(line: String) {
        if (line.isBlank()) return
        _state.update {
            it.copy(logs = (it.logs + toLogEntry(line)).takeLast(2_000))
        }
    }

    /**
     * The native log survives app restarts in /data/local/tmp/98260.log.
     * Read the tail through Shizuku so reopening the app still shows history.
     */
    private fun loadHistoryLogsIfNeeded() {
        if (historyLoaded || historyLoading || runJob?.isActive == true) return
        if (!_state.value.shizuku.granted) return
        historyLoading = true
        viewModelScope.launch(Dispatchers.IO) {
            val lines = runCatching {
                ShizukuShell.exec(
                    "tail -n 1200 /data/local/tmp/98260.log 2>/dev/null",
                    timeoutMs = 20_000,
                ).stdout.lineSequence()
                    .filter { it.isNotBlank() }
                    .toList()
            }.getOrNull()
            if (lines != null) {
                _state.update { current ->
                    if (current.logs.isEmpty()) {
                        current.copy(logs = lines.takeLast(1_200).map(::toLogEntry))
                    } else {
                        current
                    }
                }
                historyLoaded = true
            }
            historyLoading = false
        }
    }

    // ---------------------------------------------------------------- plumbing

    fun openLogSheet() {
        loadHistoryLogsIfNeeded()
        _state.update { it.copy(screen = Screen.LOGS) }
    }

    fun closeLogSheet() {
        _state.update { it.copy(screen = Screen.HOME) }
    }

    fun clearLogs() {
        historyLoaded = true
        _state.update { it.copy(logs = emptyList()) }
    }

    fun messageShown() {
        _state.update { it.copy(message = null) }
    }
}
