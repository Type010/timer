package com.stellar.app.ui

import android.content.Intent
import android.net.Uri
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material.icons.rounded.Update
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ElevatedCard
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.stellar.app.BuildConfig
import com.stellar.app.domain.ManagerInfo
import com.stellar.app.domain.StellarUiState
import com.stellar.app.ui.theme.StellarGreen

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun SettingsScreen(state: StellarUiState, viewModel: StellarViewModel) {
    Scaffold(
        modifier = Modifier.fillMaxSize(),
        containerColor = MaterialTheme.colorScheme.background,
        topBar = {
            TopAppBar(
                title = {
                    Text(
                        "设置",
                        style = MaterialTheme.typography.titleLarge,
                        fontWeight = FontWeight.SemiBold,
                    )
                },
                colors = TopAppBarDefaults.topAppBarColors(
                    containerColor = MaterialTheme.colorScheme.background,
                ),
            )
        },
    ) { padding ->
        LazyColumn(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding),
            contentPadding = PaddingValues(
                start = 20.dp,
                end = 20.dp,
                top = 8.dp,
                bottom = 24.dp,
            ),
            verticalArrangement = Arrangement.spacedBy(14.dp),
            overscrollEffect = null,
        ) {
                item {
                    Column {
                        SectionLabel("Shizuku")
                        ShizukuCard(state, viewModel)
                    }
                }
                item {
                    Column {
                        SectionLabel("Root 管理器")
                        ManagerCard(
                            managers = state.managers,
                            scanning = state.managers.isEmpty(),
                            selectedPkg = state.manager?.pkg,
                            onSelect = viewModel::selectManager,
                            onRefresh = viewModel::refreshManagersNow,
                        )
                    }
                }
                item {
                    Text(
                        "未安装 Root 管理器时无法加载模块。",
                        style = MaterialTheme.typography.labelMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.padding(start = 4.dp),
                    )
                }
                item {
                    Column {
                        SectionLabel("诊断")
                        DiagnosticsCard(state, viewModel)
                    }
                }
                item {
                    Column {
                        SectionLabel("软件更新")
                        UpdateCard(state, viewModel)
                    }
                }
                item {
                    Text(
                        "Timer · CVE-2026-98260\n仅限在自有或获授权的设备上使用。",
                        style = MaterialTheme.typography.labelMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
        }
}

@Composable
private fun ShizukuCard(state: StellarUiState, viewModel: StellarViewModel) {
    ElevatedCard(shape = MaterialTheme.shapes.large) {
        Row(
            Modifier
                .fillMaxWidth()
                .padding(16.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            BoxDot(active = state.shizuku.granted)
            Spacer(Modifier.width(12.dp))
            Column(Modifier.weight(1f)) {
                Text("Shizuku", style = MaterialTheme.typography.titleSmall)
                Text(
                    when {
                        !state.shizuku.binder -> "未运行 · 需要 Shizuku 或 adb 提供 shell"
                        !state.shizuku.granted -> "已连接 · 等待授权"
                        else -> "就绪 · shell uid=${state.shizuku.uid}"
                    },
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            TextButton(
                onClick = {
                    if (state.shizuku.binder && !state.shizuku.granted) {
                        viewModel.requestShizukuPermission(REQ_SHIZUKU)
                    } else {
                        viewModel.refreshShizuku()
                    }
                },
            ) {
                Text(
                    when {
                        !state.shizuku.binder -> "刷新"
                        !state.shizuku.granted -> "授权"
                        else -> "刷新"
                    },
                )
            }
        }
    }
}

@Composable
private fun ManagerCard(
    managers: List<ManagerInfo>,
    scanning: Boolean,
    selectedPkg: String?,
    onSelect: (ManagerInfo) -> Unit,
    onRefresh: () -> Unit,
) {
    ElevatedCard(shape = MaterialTheme.shapes.large) {
        Column(Modifier.padding(vertical = 8.dp)) {
            if (scanning) {
                Text(
                    "正在扫描管理器…",
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.padding(horizontal = 16.dp, vertical = 12.dp),
                )
            } else {
                managers.forEachIndexed { index, manager ->
                    ManagerRow(
                        manager = manager,
                        selected = selectedPkg == manager.pkg,
                        onClick = { onSelect(manager) },
                    )
                    if (index != managers.lastIndex) {
                        HorizontalDivider(Modifier.padding(start = 16.dp, end = 16.dp))
                    }
                }
            }
            HorizontalDivider(Modifier.padding(horizontal = 16.dp))
            TextButton(
                onClick = onRefresh,
                modifier = Modifier.padding(start = 8.dp),
            ) {
                Icon(
                    Icons.Rounded.Refresh,
                    contentDescription = null,
                    modifier = Modifier.size(18.dp),
                )
                Spacer(Modifier.width(6.dp))
                Text("重新扫描管理器")
            }
        }
    }
}

@Composable
private fun DiagnosticsCard(state: StellarUiState, viewModel: StellarViewModel) {
    ElevatedCard(shape = MaterialTheme.shapes.large) {
        Row(
            Modifier
                .fillMaxWidth()
                .padding(16.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Column(Modifier.weight(1f)) {
                Text("诊断模式", style = MaterialTheme.typography.titleSmall)
                Text(
                    "记录 timer 环境、memlock、slab 和 io_uring 细节。",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            Switch(
                checked = state.diagnosticsEnabled,
                onCheckedChange = viewModel::setDiagnostics,
            )
        }
    }
}

@Composable
private fun UpdateCard(state: StellarUiState, viewModel: StellarViewModel) {    val context = LocalContext.current
    val info = state.updateInfo
    val currentVersion = info?.currentVersion ?: BuildConfig.VERSION_NAME
    val openUrl: (String) -> Unit = { url ->
        if (url.isNotBlank()) {
            runCatching {
                context.startActivity(
                    Intent(Intent.ACTION_VIEW, Uri.parse(url))
                        .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
                )
            }
        }
    }

    ElevatedCard(shape = MaterialTheme.shapes.large) {
        Column(Modifier.padding(16.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Surface(
                    shape = CircleShape,
                    color = MaterialTheme.colorScheme.primaryContainer,
                    contentColor = MaterialTheme.colorScheme.onPrimaryContainer,
                    modifier = Modifier.size(38.dp),
                ) {
                    Column(
                        verticalArrangement = Arrangement.Center,
                        horizontalAlignment = Alignment.CenterHorizontally,
                    ) {
                        Icon(
                            Icons.Rounded.Update,
                            contentDescription = null,
                            modifier = Modifier.size(19.dp),
                        )
                    }
                }
                Spacer(Modifier.width(12.dp))
                Column(Modifier.weight(1f)) {
                    Text("软件更新", style = MaterialTheme.typography.titleSmall)
                    Text(
                        "当前版本 $currentVersion",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                if (state.updateChecking) {
                    CircularProgressIndicator(
                        modifier = Modifier.size(20.dp),
                        strokeWidth = 2.dp,
                    )
                }
            }

            if (info?.hasUpdate == true) {
                Spacer(Modifier.height(12.dp))
                Surface(
                    color = MaterialTheme.colorScheme.tertiaryContainer,
                    contentColor = MaterialTheme.colorScheme.onTertiaryContainer,
                    shape = MaterialTheme.shapes.medium,
                ) {
                    Column(Modifier.padding(12.dp)) {
                        Text(
                            "最新版本 ${info.latestVersion}",
                            style = MaterialTheme.typography.labelLarge,
                        )
                        if (info.notes.isNotBlank()) {
                            Spacer(Modifier.height(4.dp))
                            Text(
                                info.notes,
                                style = MaterialTheme.typography.bodySmall,
                            )
                        }
                        if (info.forceUpdate) {
                            Spacer(Modifier.height(4.dp))
                            Text(
                                "此版本为强制更新",
                                style = MaterialTheme.typography.labelMedium,
                                color = MaterialTheme.colorScheme.error,
                            )
                        }
                    }
                }
                Spacer(Modifier.height(8.dp))
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Button(
                        onClick = { openUrl(info.downloadUrl) },
                        enabled = info.downloadUrl.isNotBlank(),
                    ) {
                        Text("前往更新")
                    }
                    Spacer(Modifier.width(4.dp))
                    TextButton(onClick = { viewModel.checkUpdate(true) }) {
                        Text("重新检查")
                    }
                }
                if (info.downloadUrl.isBlank()) {
                    Text(
                        "服务器未配置下载地址",
                        style = MaterialTheme.typography.labelMedium,
                        color = MaterialTheme.colorScheme.error,
                    )
                }
            } else {
                Spacer(Modifier.height(6.dp))
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(
                        when {
                            state.updateChecking -> "正在检查更新…"
                            info != null -> "已是最新版本"
                            state.updateError != null -> "检查更新失败"
                            else -> "尚未检查更新"
                        },
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.weight(1f),
                    )
                    TextButton(
                        onClick = { viewModel.checkUpdate(true) },
                        enabled = !state.updateChecking,
                    ) {
                        Text("检查更新")
                    }
                }
            }
            state.updateError?.let { error ->
                Spacer(Modifier.height(4.dp))
                Text(
                    error,
                    style = MaterialTheme.typography.labelMedium,
                    color = MaterialTheme.colorScheme.error,
                )
            }
        }
    }
}

@Composable
private fun ManagerRow(manager: ManagerInfo, selected: Boolean, onClick: () -> Unit) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clickable(onClick = onClick)
            .padding(horizontal = 12.dp, vertical = 6.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        RadioButton(selected = selected, onClick = onClick)
        Column(Modifier.weight(1f)) {
            Text(
                manager.name,
                style = MaterialTheme.typography.bodyLarge,
            )
            Text(
                if (manager.installed) "已安装" else "未安装",
                style = MaterialTheme.typography.labelMedium,
                color = if (manager.installed) StellarGreen
                else MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
}

@Composable
private fun BoxDot(active: Boolean) {
    Surface(
        shape = CircleShape,
        color = if (active) StellarGreen else MaterialTheme.colorScheme.outline,
        modifier = Modifier.size(10.dp),
    ) {}
}

private const val REQ_SHIZUKU = 100
