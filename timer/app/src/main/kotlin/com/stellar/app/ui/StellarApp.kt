package com.stellar.app.ui

import android.app.Activity
import android.content.Context
import android.content.Intent
import android.net.Uri
import androidx.activity.compose.BackHandler
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.slideInHorizontally
import androidx.compose.animation.slideOutHorizontally
import androidx.compose.animation.core.animateDpAsState
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.pager.HorizontalPager
import androidx.compose.foundation.pager.rememberPagerState
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Build
import androidx.compose.material.icons.rounded.Home
import androidx.compose.material.icons.rounded.Settings
import androidx.compose.material.icons.rounded.Update
import androidx.compose.material.icons.rounded.Warning
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.runtime.snapshotFlow
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.stellar.app.domain.Screen

@Composable
private fun NavIcon(selected: Boolean, icon: ImageVector) {
    val size by animateDpAsState(
        targetValue = if (selected) 30.dp else 24.dp,
        label = "nav-icon",
    )
    Icon(icon, contentDescription = null, modifier = Modifier.size(size))
}

@Composable
fun StellarApp(viewModel: StellarViewModel) {
    val state by viewModel.state.collectAsStateWithLifecycle()
    val snackbar = remember { SnackbarHostState() }
    val context = LocalContext.current

    LaunchedEffect(state.message) {
        state.message?.let { message ->
            snackbar.showSnackbar(message)
            viewModel.messageShown()
        }
    }
    BackHandler(
        enabled = state.screen == Screen.OFFSETS ||
            state.screen == Screen.LOGS ||
            state.screen == Screen.TOOLS ||
            state.screen == Screen.SETTINGS,
    ) {
        if (state.screen == Screen.LOGS) viewModel.closeLogSheet() else viewModel.backToHome()
    }

    val tabs = remember { listOf(Screen.HOME, Screen.TOOLS, Screen.SETTINGS) }
    val pagerState = rememberPagerState(
        initialPage = tabs.indexOf(state.screen).takeIf { it >= 0 } ?: 0,
        pageCount = { tabs.size },
    )
    LaunchedEffect(state.screen) {
        val target = tabs.indexOf(state.screen)
        if (target >= 0 && pagerState.currentPage != target) {
            pagerState.animateScrollToPage(target)
        }
    }

    Column(
        Modifier
            .fillMaxSize()
            .background(MaterialTheme.colorScheme.background),
    ) {
        Box(Modifier.weight(1f)) {
            when {
                !state.bootstrapped -> {
                    CircularProgressIndicator(Modifier.align(Alignment.Center))
                }
                else -> {
                    HorizontalPager(
                        state = pagerState,
                        modifier = Modifier.fillMaxSize(),
                    ) { page ->
                        when (tabs[page]) {
                            Screen.HOME -> HomeScreen(state, viewModel)
                            Screen.TOOLS -> ToolsScreen(state, viewModel)
                            Screen.SETTINGS -> SettingsScreen(state, viewModel)
                            else -> Unit
                        }
                    }
                    // Mirror swipe/page changes into the ViewModel only while
                    // a tab screen is active.  This effect must live with the
                    // pager: at the top level it fired once on a cold start
                    // (page 0, not scrolling) and called backToHome() even
                    // when the license gate was showing, bypassing the gate.
                    LaunchedEffect(pagerState, state.screen) {
                        if (tabs.indexOf(state.screen) < 0) return@LaunchedEffect
                        snapshotFlow {
                            pagerState.currentPage to pagerState.isScrollInProgress
                        }.collect { (page, scrolling) ->
                            // Do not mirror intermediate pages while a
                            // programmatic animateScrollToPage() is passing
                            // through them, or a 2 -> 0 jump would be rewritten
                            // to 2 -> 1 and fight the animation.
                            if (!scrolling) {
                                when (page) {
                                    0 -> viewModel.backToHome()
                                    1 -> viewModel.openTools()
                                    2 -> viewModel.openSettings()
                                }
                            }
                        }
                    }
                    androidx.compose.animation.AnimatedVisibility(
                        visible = state.screen == Screen.OFFSETS,
                        modifier = Modifier.fillMaxSize(),
                        enter = slideInHorizontally(initialOffsetX = { it }) + fadeIn(),
                        exit = slideOutHorizontally(targetOffsetX = { it }) + fadeOut(),
                    ) {
                        OffsetsScreen(state, viewModel)
                    }
                    androidx.compose.animation.AnimatedVisibility(
                        visible = state.screen == Screen.LOGS,
                        modifier = Modifier.fillMaxSize(),
                        enter = slideInHorizontally(initialOffsetX = { it }) + fadeIn(),
                        exit = slideOutHorizontally(targetOffsetX = { it }) + fadeOut(),
                    ) {
                        LogScreen(state, viewModel)
                    }
                }
            }
            SnackbarHost(
                hostState = snackbar,
                modifier = Modifier
                    .align(Alignment.BottomCenter)
                    .navigationBarsPadding()
                    .padding(16.dp),
            )
        }
        if (state.screen == Screen.HOME ||
            state.screen == Screen.TOOLS ||
            state.screen == Screen.SETTINGS
        ) {
            NavigationBar {
                // Follow the pager's live page so the selected tab moves with
                // the finger instead of waiting for the settle callback.
                val page = pagerState.currentPage
                NavigationBarItem(
                    selected = page == 0,
                    onClick = viewModel::backToHome,
                    icon = { NavIcon(page == 0, Icons.Rounded.Home) },
                    label = { Text("首页") },
                )
                NavigationBarItem(
                    selected = page == 1,
                    onClick = viewModel::openTools,
                    icon = { NavIcon(page == 1, Icons.Rounded.Build) },
                    label = { Text("工具") },
                )
                NavigationBarItem(
                    selected = page == 2,
                    onClick = viewModel::openSettings,
                    icon = { NavIcon(page == 2, Icons.Rounded.Settings) },
                    label = { Text("设置") },
                )
            }
        }
    }

    state.updateInfo?.takeIf { state.forceUpdatePrompt && it.hasUpdate }?.let { info ->
        AlertDialog(
            onDismissRequest = { },
            icon = { Icon(Icons.Rounded.Update, contentDescription = null) },
            title = { Text("发现新版本 ${info.latestVersion}") },
            text = {
                Text(
                    buildString {
                        append("当前版本：").append(info.currentVersion)
                        if (info.notes.isNotBlank()) {
                            append("\n\n").append(info.notes)
                        }
                        append("\n\n此版本为强制更新。")
                    },
                )
            },
            confirmButton = {
                TextButton(
                    onClick = { openUrl(context, info.downloadUrl) },
                    enabled = info.downloadUrl.isNotBlank(),
                ) {
                    Text("立即更新")
                }
            },
            dismissButton = {
                TextButton(
                    onClick = {
                        viewModel.dismissForceUpdatePrompt()
                        (context as? Activity)?.finish()
                    },
                ) {
                    Text("退出")
                }
            },
        )
    }

}

private fun openUrl(context: Context, url: String) {
    if (url.isBlank()) return
    runCatching {
        context.startActivity(
            Intent(Intent.ACTION_VIEW, Uri.parse(url))
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
        )
    }.onFailure {
        (context as? Activity)?.let { activity ->
            android.widget.Toast.makeText(
                activity,
                "无法打开更新链接: ${it.message}",
                android.widget.Toast.LENGTH_LONG,
            ).show()
        }
    }
}
