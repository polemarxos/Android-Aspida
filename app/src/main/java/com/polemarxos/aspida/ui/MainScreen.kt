package com.polemarxos.aspida.ui

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.List
import androidx.compose.material.icons.filled.Apps
import androidx.compose.material.icons.filled.Block
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material.icons.filled.VpnLock
import androidx.compose.material3.Icon
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.LaunchedEffect
import com.polemarxos.aspida.engine.Store
import com.polemarxos.aspida.update.Updater
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import com.polemarxos.aspida.MainActivity

/** One-shot requests between screens. */
object Nav {
    /** Home's "Trusted networks" button: the VPN tab scrolls to the trusted Wi-Fi card. */
    var showTrusted by mutableStateOf(false)
}

enum class Tab(val label: String, val icon: ImageVector) {
    HOME("Home", Icons.Default.Shield),
    APPS("Apps", Icons.Default.Apps),
    LOG("Log", Icons.AutoMirrored.Filled.List),
    ADS("Ad block", Icons.Default.Block),
    VPN("VPN", Icons.Default.VpnLock),
}

@Composable
fun MainScreen(activity: MainActivity) {
    var tab by activity.tab
    var settings by rememberSaveable { mutableStateOf(false) }
    val logFilterUid = remember { mutableStateOf<Int?>(null) }
    var update by remember { mutableStateOf<Updater.Update?>(null) }

    LaunchedEffect(Unit) {
        if (Store.checkUpdates) update = runCatching { Updater.check() }.getOrNull()
    }
    update?.let { UpdateDialog(it) { update = null } }

    if (settings) {
        BackHandler { settings = false }
        androidx.compose.material3.Surface(color = androidx.compose.material3.MaterialTheme.colorScheme.background) { SettingsScreen(onBack = { settings = false }) }
        return
    }
    BackHandler(enabled = tab != Tab.HOME) { tab = Tab.HOME }

    Scaffold(
        bottomBar = {
            NavigationBar {
                for (t in Tab.entries) {
                    NavigationBarItem(
                        selected = tab == t,
                        onClick = { tab = t },
                        icon = { Icon(t.icon, null) },
                        label = { Text(t.label) },
                    )
                }
            }
        },
    ) { pad ->
        Box(Modifier.fillMaxSize().padding(pad)) {
            when (tab) {
                Tab.HOME -> HomeScreen(
                    onStart = { activity.requestStart() },
                    onSettings = { settings = true },
                    onTab = { tab = it },
                )
                Tab.APPS -> AppsTab(onShowLog = { uid -> logFilterUid.value = uid; tab = Tab.LOG })
                Tab.LOG -> LogScreen(logFilterUid)
                Tab.ADS -> AdBlockScreen()
                Tab.VPN -> VpnScreen(activity)
            }
        }
    }
}
