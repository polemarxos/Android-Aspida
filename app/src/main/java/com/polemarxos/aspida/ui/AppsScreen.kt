package com.polemarxos.aspida.ui

import android.widget.Toast
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material.icons.filled.RemoveModerator
import androidx.compose.material.icons.filled.Clear
import androidx.compose.material.icons.filled.MoreVert
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.SignalCellularAlt
import androidx.compose.material.icons.filled.SignalCellularOff
import androidx.compose.material.icons.filled.Wifi
import androidx.compose.material.icons.filled.WifiOff
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.polemarxos.aspida.engine.AppInfo
import com.polemarxos.aspida.engine.AppRule
import com.polemarxos.aspida.engine.AppStats
import com.polemarxos.aspida.engine.Apps
import com.polemarxos.aspida.engine.Control
import com.polemarxos.aspida.engine.LogStore
import com.polemarxos.aspida.engine.Store

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun AppsScreen(onShowLog: (Int) -> Unit) {
    val ctx = LocalContext.current
    val apps by Apps.apps.collectAsState()
    val stats by LogStore.apps.collectAsState()
    val tick by Store.changes.collectAsState()
    val rules = remember(tick) { Store.rules() }
    val showSystem = tick.let { Store.showSystemApps }
    var query by rememberSaveable { mutableStateOf("") }
    var blockedOnly by rememberSaveable { mutableStateOf(false) }
    var skipsOnly by rememberSaveable { mutableStateOf(false) }
    var byActivity by rememberSaveable { mutableStateOf(false) }
    var menu by remember { mutableStateOf(false) }
    var detail by remember { mutableStateOf<AppInfo?>(null) }

    val shown = remember(apps, rules, showSystem, query, blockedOnly, skipsOnly, byActivity, if (byActivity) stats else null) {
        val q = query.trim().lowercase()
        apps.asSequence()
            .filter { it.internet }
            .filter { showSystem || !it.system || rules.containsKey(it.pkg) }
            .filter { q.isEmpty() || it.label.lowercase().contains(q) || it.pkg.contains(q) }
            .filter { !blockedOnly || rules[it.pkg]?.let { r -> !r.bypass && (r.wifi || r.mobile) } == true }
            .filter { !skipsOnly || rules[it.pkg]?.bypass == true }
            .let { s -> if (byActivity) s.sortedByDescending { stats[it.uid]?.last ?: 0 } else s }
            .toList()
    }

    fun setRule(app: AppInfo, rule: AppRule) {
        val old = rules[app.pkg] ?: AppRule()
        Store.setRule(app.pkg, rule)
        Control.applyRules()
        if (old.bypass != rule.bypass) {
            Control.restartIfRunning(ctx)
            Toast.makeText(
                ctx,
                if (rule.bypass) "${app.label} now skips Aspida: direct, without VPN, WireGuard, firewall or ad blocking"
                else "${app.label} is protected by Aspida again",
                Toast.LENGTH_LONG,
            ).show()
        }
    }

    Column(Modifier.fillMaxSize()) {
        Row(Modifier.padding(start = 16.dp, end = 4.dp, top = 4.dp), verticalAlignment = Alignment.CenterVertically) {
            Text(
                "Shield: protected by Aspida. Wi-Fi / mobile: allowed. Tap an icon to change it.",
                style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.weight(1f),
            )
            IconButton(onClick = { menu = true }) { Icon(Icons.Default.MoreVert, "More") }
            DropdownMenu(expanded = menu, onDismissRequest = { menu = false }, containerColor = MaterialTheme.colorScheme.surfaceContainerHighest) {
                DropdownMenuItem(text = { Text("Block all shown apps") }, onClick = {
                    menu = false
                    Store.setRules(shown.associate { it.pkg to (rules[it.pkg] ?: AppRule()).copy(wifi = true, mobile = true) })
                    Control.applyRules()
                })
                DropdownMenuItem(text = { Text("Allow all shown apps") }, onClick = {
                    menu = false
                    Store.setRules(shown.associate { it.pkg to (rules[it.pkg] ?: AppRule()).copy(wifi = false, mobile = false) })
                    Control.applyRules()
                })
            }
        }
        OutlinedTextField(
            value = query, onValueChange = { query = it },
            modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp),
            placeholder = { Text("Search apps") },
            leadingIcon = { Icon(Icons.Default.Search, null) },
            trailingIcon = { if (query.isNotEmpty()) IconButton(onClick = { query = "" }) { Icon(Icons.Default.Clear, "Clear") } },
            singleLine = true,
            keyboardOptions = KeyboardOptions(imeAction = ImeAction.Search),
        )
        Row(
            Modifier.horizontalScroll(rememberScrollState()).padding(horizontal = 16.dp, vertical = 6.dp),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            FilterChip(showSystem, { Store.showSystemApps = !showSystem }, label = { Text("System apps") })
            FilterChip(blockedOnly, { blockedOnly = !blockedOnly }, label = { Text("Blocked") })
            FilterChip(skipsOnly, { skipsOnly = !skipsOnly }, label = { Text("Skip Aspida") })
            FilterChip(byActivity, { byActivity = !byActivity }, label = { Text("Recent") })
        }
        LazyColumn(Modifier.fillMaxSize()) {
            items(shown, key = { it.pkg }) { app ->
                AppRow(app, rules[app.pkg] ?: AppRule(), stats[app.uid], onClick = { detail = app }) { setRule(app, it) }
                HorizontalDivider(Modifier.padding(start = 68.dp), color = MaterialTheme.colorScheme.outlineVariant)
            }
        }
    }

    detail?.let { app ->
        ModalBottomSheet(onDismissRequest = { detail = null }) {
            AppDetail(app, rules[app.pkg] ?: AppRule(), stats[app.uid], { setRule(app, it) }) {
                detail = null
                onShowLog(app.uid)
            }
        }
    }
}

@Composable
private fun AppRow(app: AppInfo, rule: AppRule, st: AppStats?, onClick: () -> Unit, onRule: (AppRule) -> Unit) {
    Row(
        Modifier.fillMaxWidth().clickable(onClick = onClick).padding(horizontal = 16.dp, vertical = 10.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        AppIcon(app.pkg)
        Spacer(Modifier.size(12.dp))
        Column(Modifier.weight(1f)) {
            Text(app.label, maxLines = 1, overflow = TextOverflow.Ellipsis, style = MaterialTheme.typography.bodyLarge)
            val line = when {
                rule.bypass -> "Skips Aspida"
                st != null -> "${formatBytes(st.up + st.down)} · ${st.blocked} blocked"
                else -> app.pkg
            }
            Text(line, maxLines = 1, overflow = TextOverflow.Ellipsis, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        val off = MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.35f)
        IconButton(onClick = { onRule(rule.copy(bypass = !rule.bypass)) }, Modifier.size(42.dp)) {
            Icon(
                if (rule.bypass) Icons.Default.RemoveModerator else Icons.Default.Shield,
                if (rule.bypass) "Skips Aspida" else "Protected by Aspida",
                tint = if (rule.bypass) Danger else MaterialTheme.colorScheme.tertiary,
            )
        }
        // An app that skips Aspida can't be blocked: Aspida doesn't see it.
        IconButton(onClick = { onRule(rule.copy(wifi = !rule.wifi)) }, Modifier.size(42.dp), enabled = !rule.bypass) {
            Icon(
                if (rule.wifi) Icons.Default.WifiOff else Icons.Default.Wifi,
                if (rule.wifi) "Blocked on Wi-Fi" else "Allowed on Wi-Fi",
                tint = if (rule.bypass) off else if (rule.wifi) Danger else MaterialTheme.colorScheme.tertiary,
            )
        }
        IconButton(onClick = { onRule(rule.copy(mobile = !rule.mobile)) }, Modifier.size(42.dp), enabled = !rule.bypass) {
            Icon(
                if (rule.mobile) Icons.Default.SignalCellularOff else Icons.Default.SignalCellularAlt,
                if (rule.mobile) "Blocked on mobile data" else "Allowed on mobile data",
                tint = if (rule.bypass) off else if (rule.mobile) Danger else MaterialTheme.colorScheme.tertiary,
            )
        }
    }
}

@Composable
private fun AppDetail(app: AppInfo, rule: AppRule, st: AppStats?, onRule: (AppRule) -> Unit, onLog: () -> Unit) {
    Column(
        Modifier.fillMaxWidth().padding(horizontal = 20.dp).padding(bottom = 24.dp).navigationBarsPadding(),
        verticalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            AppIcon(app.pkg, 48.dp)
            Spacer(Modifier.size(14.dp))
            Column {
                Text(app.label, style = MaterialTheme.typography.titleLarge)
                Text(app.pkg, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        }
        val shared = Apps.forUid(app.uid).filter { it.pkg != app.pkg }
        if (shared.isNotEmpty()) {
            Text(
                "Shares internet access with: ${shared.joinToString { it.label }}.",
                style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
        if (st != null) {
            Text(
                "${st.allowed} allowed · ${st.blocked} blocked\nSent ${formatBytes(st.up)} · received ${formatBytes(st.down)}",
                style = MaterialTheme.typography.bodyMedium,
            )
        }
        SwitchRow("Block on Wi-Fi", null, rule.wifi, enabled = !rule.bypass) { onRule(rule.copy(wifi = it)) }
        SwitchRow("Block on mobile data", null, rule.mobile, enabled = !rule.bypass) { onRule(rule.copy(mobile = it)) }
        SwitchRow(
            "Skip Aspida completely",
            "Connects directly, as if Aspida were off: no VPN, WireGuard, firewall or ad blocking. For apps that don't work with any VPN, like Android Auto.",
            rule.bypass,
        ) { onRule(rule.copy(bypass = it)) }
        OutlinedButton(onClick = onLog) { Text("Show this app's connections") }
    }
}
