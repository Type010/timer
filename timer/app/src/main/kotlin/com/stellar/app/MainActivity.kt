package com.stellar.app

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.enableEdgeToEdge
import androidx.activity.compose.setContent
import androidx.activity.viewModels
import androidx.lifecycle.viewmodel.initializer
import androidx.lifecycle.viewmodel.viewModelFactory
import com.stellar.app.ui.StellarApp
import com.stellar.app.ui.StellarViewModel
import com.stellar.app.ui.theme.StellarTheme
import rikka.shizuku.Shizuku

class MainActivity : ComponentActivity() {
    private val viewModel: StellarViewModel by viewModels<StellarViewModel> {
        viewModelFactory {
            initializer { StellarViewModel(application) }
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        enableEdgeToEdge()
        super.onCreate(savedInstanceState)
        Shizuku.addRequestPermissionResultListener { _, _ -> viewModel.refreshShizuku() }
        Shizuku.addBinderReceivedListenerSticky { viewModel.refreshShizuku() }
        Shizuku.addBinderDeadListener { viewModel.refreshShizuku() }
        setContent {
            StellarTheme {
                StellarApp(viewModel)
            }
        }
    }

    override fun onResume() {
        super.onResume()
        viewModel.onResume()
    }
}
