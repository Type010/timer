@file:OptIn(androidx.compose.material3.ExperimentalMaterial3Api::class)

package com.stellar.app.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ArrowBack
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.DeleteSweep
import androidx.compose.material.icons.rounded.KeyboardArrowDown
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.derivedStateOf
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.stellar.app.domain.LogTone
import com.stellar.app.domain.StellarUiState
import com.stellar.app.ui.theme.StellarAmber
import com.stellar.app.ui.theme.StellarGreen
import com.stellar.app.ui.theme.StellarRed
import kotlinx.coroutines.launch

/**
 * Full-screen log viewer.
 *
 * This used to be a ModalBottomSheet. A bottom sheet and its LazyColumn share
 * the same vertical drag gesture, so after the list reached an edge the sheet
 * itself started moving and looked like it was twitching. A dedicated screen
 * has only one vertical scroll owner, which removes the conflict completely.
 */
@Composable
fun LogScreen(state: StellarUiState, viewModel: StellarViewModel) {
    val listState = rememberLazyListState()
    val clipboard = LocalClipboardManager.current
    val scope = rememberCoroutineScope()

    val atBottom by remember {
        derivedStateOf {
            val visible = listState.layoutInfo.visibleItemsInfo.lastOrNull()?.index ?: -1
            state.logs.isEmpty() || visible >= state.logs.lastIndex - 1
        }
    }
    LaunchedEffect(state.logs.size) {
        if (state.logs.isNotEmpty() && atBottom) {
            listState.animateScrollToItem(state.logs.lastIndex)
        }
    }

    Scaffold(
        modifier = Modifier.fillMaxSize(),
        containerColor = MaterialTheme.colorScheme.background,
        topBar = {
            TopAppBar(
                title = {
                    Text(
                        "运行日志",
                        style = MaterialTheme.typography.titleLarge,
                        fontWeight = FontWeight.SemiBold,
                    )
                },
                navigationIcon = {
                    IconButton(onClick = viewModel::closeLogSheet) {
                        Icon(Icons.AutoMirrored.Rounded.ArrowBack, contentDescription = "返回")
                    }
                },
                actions = {
                    IconButton(
                        onClick = {
                            clipboard.setText(
                                AnnotatedString(state.logs.joinToString("\n") { it.text }),
                            )
                            viewModel.notify("日志已复制")
                        },
                    ) {
                        Icon(Icons.Rounded.ContentCopy, contentDescription = "复制日志")
                    }
                    IconButton(onClick = viewModel::clearLogs) {
                        Icon(Icons.Rounded.DeleteSweep, contentDescription = "清空日志")
                    }
                },
                colors = TopAppBarDefaults.topAppBarColors(
                    containerColor = MaterialTheme.colorScheme.background,
                ),
            )
        },
    ) { padding ->
        Column(
            Modifier
                .fillMaxSize()
                .padding(padding),
        ) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 20.dp, vertical = 8.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                StatusChip(state.run)
                Spacer(Modifier.width(10.dp))
                Text(
                    "${state.logs.size} 行",
                    style = MaterialTheme.typography.labelMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                Spacer(Modifier.weight(1f))
                if (!atBottom) {
                    TextButton(
                        onClick = {
                            scope.launch {
                                if (state.logs.isNotEmpty()) {
                                    listState.animateScrollToItem(state.logs.lastIndex)
                                }
                            }
                        },
                    ) {
                        Icon(
                            Icons.Rounded.KeyboardArrowDown,
                            contentDescription = null,
                            modifier = Modifier.width(18.dp),
                        )
                        Text("最新")
                    }
                }
            }
            HorizontalDivider()
            if (state.logs.isEmpty()) {
                Column(
                    Modifier
                        .fillMaxWidth()
                        .weight(1f),
                    verticalArrangement = Arrangement.Center,
                    horizontalAlignment = Alignment.CenterHorizontally,
                ) {
                    Text(
                        "还没有日志",
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            } else {
                LazyColumn(
                    state = listState,
                    modifier = Modifier
                        .fillMaxWidth()
                        .weight(1f)
                        .background(MaterialTheme.colorScheme.surfaceContainerLowest),
                    contentPadding = PaddingValues(16.dp),
                    overscrollEffect = null,
                ) {
                    itemsIndexed(state.logs) { _, entry ->
                        MonoText(
                            entry.text,
                            color = when (entry.tone) {
                                LogTone.GOOD -> StellarGreen
                                LogTone.WARN -> StellarAmber
                                LogTone.BAD -> StellarRed
                                LogTone.COMMAND -> MaterialTheme.colorScheme.primary
                                LogTone.MUTED -> MaterialTheme.colorScheme.outline
                                LogTone.NORMAL -> MaterialTheme.colorScheme.onSurface
                            },
                            size = 11,
                            modifier = Modifier.padding(bottom = 3.dp),
                        )
                    }
                    item {
                        Spacer(Modifier.height(10.dp))
                        Text(
                            "Timer 运行结束后进程会驻留以保持内核状态；不要 kill 或强制停止，重启是唯一安全清理方式。",
                            style = MaterialTheme.typography.labelMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                }
            }
        }
    }
}
