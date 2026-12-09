@file:OptIn(androidx.compose.material3.ExperimentalMaterial3Api::class)

package com.stellar.app.ui

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.scaleIn
import androidx.compose.animation.scaleOut
import androidx.compose.animation.core.spring
import androidx.compose.animation.core.tween
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.foundation.background
import androidx.compose.foundation.gestures.detectTapGestures
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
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
import androidx.compose.material.icons.rounded.Bolt
import androidx.compose.material.icons.rounded.ChevronRight
import androidx.compose.material.icons.rounded.DeleteSweep
import androidx.compose.material.icons.rounded.DeveloperBoard
import androidx.compose.material.icons.rounded.Memory
import androidx.compose.material.icons.rounded.PlayArrow
import androidx.compose.material.icons.rounded.PowerSettingsNew
import androidx.compose.material.icons.rounded.Settings
import androidx.compose.material.icons.rounded.Smartphone
import androidx.compose.material.icons.rounded.Timer
import androidx.compose.material.icons.rounded.Terminal
import androidx.compose.material.icons.rounded.Tune
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ElevatedCard
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.stellar.app.domain.RunPhase
import com.stellar.app.domain.StellarUiState

@Composable
fun HomeScreen(state: StellarUiState, viewModel: StellarViewModel) {
    var showRestartDialog by remember { mutableStateOf(false) }
    Box(Modifier.fillMaxSize()) {
    Scaffold(
        modifier = Modifier.fillMaxSize(),
        containerColor = MaterialTheme.colorScheme.background,
        topBar = {
            TopAppBar(
                title = {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Icon(
                            Icons.Rounded.Timer,
                            contentDescription = null,
                            modifier = Modifier.size(26.dp),
                        )
                        Spacer(Modifier.width(8.dp))
                        Text(
                            "Timer",
                            style = MaterialTheme.typography.titleLarge,
                            fontWeight = FontWeight.Bold,
                        )
                    }
                },
                actions = {
                    IconButton(
                        onClick = { showRestartDialog = true },
                    ) {
                        Icon(Icons.Rounded.PowerSettingsNew, contentDescription = "重启")
                    }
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
            contentPadding = PaddingValues(start = 20.dp, end = 20.dp, top = 8.dp, bottom = 32.dp),
            verticalArrangement = Arrangement.spacedBy(16.dp),
        ) {
            item {
                OffsetCard(state = state, onClick = viewModel::openOffsets)
            }
            item {
                DeviceStatusCard(state)
            }
            item {
                val busy = state.run.phase == RunPhase.PREPARING ||
                    state.run.phase == RunPhase.RUNNING
                Button(
                    onClick = viewModel::requestRun,
                    enabled = state.selected != null && !busy,
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(58.dp),
                    shape = MaterialTheme.shapes.large,
                ) {
                    Icon(Icons.Rounded.PlayArrow, contentDescription = null)
                    Spacer(Modifier.width(10.dp))
                    Text(
                        when {
                            state.run.phase == RunPhase.PREPARING -> "正在准备…"
                            state.run.phase == RunPhase.RUNNING -> "Timer 运行中"
                            else -> "运行 Timer"
                        },
                        style = MaterialTheme.typography.titleMedium,
                    )
                }
            }
            item {
                if (state.logs.isNotEmpty() || state.run.phase != RunPhase.IDLE) {
                    OutlinedButton(
                        onClick = viewModel::openLogSheet,
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(48.dp),
                        shape = MaterialTheme.shapes.medium,
                    ) {
                        Icon(Icons.Rounded.Terminal, contentDescription = null)
                        Spacer(Modifier.width(8.dp))
                        Text("查看运行日志 (${state.logs.size})")
                    }
                }
            }
            item {
                Column(Modifier.padding(horizontal = 4.dp)) {
                    Text(
                        "临时 Root 重启后失效；Timer 运行结束后进程会驻留以保持内核状态。",
                        style = MaterialTheme.typography.labelMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
        }
    }

    if (showRestartDialog) {
        Box(
            Modifier
                .fillMaxSize()
                .pointerInput(Unit) {
                    detectTapGestures { showRestartDialog = false }
                },
        )
    }
    AnimatedVisibility(
        visible = showRestartDialog,
        modifier = Modifier
            .align(Alignment.TopEnd)
            .padding(top = 56.dp, end = 8.dp),
        enter = scaleIn(
            initialScale = 0.5f,
            animationSpec = spring(dampingRatio = 0.8f, stiffness = 320f),
        ) + fadeIn(animationSpec = tween(180, easing = FastOutSlowInEasing)),
        exit = scaleOut(
            targetScale = 0.85f,
            animationSpec = tween(100, easing = FastOutSlowInEasing),
        ) + fadeOut(animationSpec = tween(100)),
    ) {
        ElevatedCard(
            modifier = Modifier.width(84.dp),
            shape = MaterialTheme.shapes.medium,
        ) {
            Column(Modifier.padding(2.dp)) {
                TextButton(
                    onClick = {
                        showRestartDialog = false
                        viewModel.rebootDevice(soft = false)
                    },
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(36.dp),
                    contentPadding = PaddingValues(horizontal = 8.dp),
                ) {
                    Text("重启", style = MaterialTheme.typography.labelMedium)
                }
                TextButton(
                    onClick = {
                        showRestartDialog = false
                        viewModel.rebootDevice(soft = true)
                    },
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(36.dp),
                    contentPadding = PaddingValues(horizontal = 8.dp),
                ) {
                    Text("软重启", style = MaterialTheme.typography.labelMedium)
                }
            }
        }
    }
    }
}

@Composable
private fun OffsetCard(state: StellarUiState, onClick: () -> Unit) {
    val selected = state.selected
    val missing = selected == null || !selected.usable
    val iconContainer = when {
        selected == null -> MaterialTheme.colorScheme.tertiaryContainer
        !selected.usable -> MaterialTheme.colorScheme.errorContainer
        else -> MaterialTheme.colorScheme.primaryContainer
    }
    val iconColor = when {
        selected == null -> MaterialTheme.colorScheme.onTertiaryContainer
        !selected.usable -> MaterialTheme.colorScheme.onErrorContainer
        else -> MaterialTheme.colorScheme.onPrimaryContainer
    }
    ElevatedCard(
        onClick = onClick,
        modifier = Modifier.fillMaxWidth(),
        shape = MaterialTheme.shapes.large,
    ) {
        Row(
            modifier = Modifier.padding(18.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Surface(
                shape = CircleShape,
                color = iconContainer,
                contentColor = iconColor,
                modifier = Modifier.size(46.dp),
            ) {
                Column(
                    verticalArrangement = Arrangement.Center,
                    horizontalAlignment = Alignment.CenterHorizontally,
                ) {
                    Icon(
                        Icons.Rounded.Tune,
                        contentDescription = null,
                        modifier = Modifier.size(23.dp),
                    )
                }
            }
            Spacer(Modifier.width(14.dp))
            Column(Modifier.weight(1f)) {
                Text(
                    "偏移配置",
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.SemiBold,
                )
                Text(
                    when {
                        selected == null -> "需要获取当前偏移量"
                        !selected.usable -> "配置缺少字段"
                        else -> selected.release
                    },
                    style = MaterialTheme.typography.bodyMedium,
                    color = if (missing) {
                        MaterialTheme.colorScheme.error
                    } else {
                        MaterialTheme.colorScheme.onSurface
                    },
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
                Text(
                    when {
                        selected == null -> "从本地提取，或选择内置配置"
                        !selected.usable -> "点击重新提取或更换配置"
                        else -> "点击查看或更换配置"
                    },
                    style = MaterialTheme.typography.labelMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            Icon(
                Icons.Rounded.ChevronRight,
                contentDescription = null,
                tint = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
}

@Composable
private fun DeviceStatusCard(state: StellarUiState) {
    ElevatedCard(
        modifier = Modifier.fillMaxWidth(),
        shape = MaterialTheme.shapes.large,
    ) {
        Column(Modifier.padding(18.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(
                    "设备状态",
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.SemiBold,
                    modifier = Modifier.weight(1f),
                )
                StatusChip(state.run)
            }
            Spacer(Modifier.height(16.dp))
            InfoRow(
                Icons.Rounded.Smartphone,
                "手机型号",
                state.device.displayModel,
            )
            HorizontalDivider(Modifier.padding(vertical = 14.dp))
            InfoRow(
                Icons.Rounded.Memory,
                "内核版本",
                state.device.kernel,
            )
            HorizontalDivider(Modifier.padding(vertical = 14.dp))
            InfoRow(
                Icons.Rounded.DeveloperBoard,
                "处理器",
                "${state.device.soc} · ${state.device.abi}",
            )
            HorizontalDivider(Modifier.padding(vertical = 14.dp))
            InfoRow(
                Icons.Rounded.Bolt,
                "Shizuku 运行状态",
                when {
                    !state.shizuku.binder -> "未运行"
                    !state.shizuku.granted -> "已连接 · 等待授权"
                    else -> "就绪 · uid=${state.shizuku.uid}"
                },
            )
        }
    }
}
