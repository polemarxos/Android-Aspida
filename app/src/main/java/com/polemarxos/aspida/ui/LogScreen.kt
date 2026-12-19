package com.polemarxos.aspida.ui

import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Clear
import androidx.compose.material.icons.filled.DeleteSweep
import androidx.compose.material.icons.filled.Search
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.InputChip
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.MutableState
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.polemarxos.aspida.engine.AppRule
import com.polemarxos.aspida.engine.Apps
import com.polemarxos.aspida.engine.Blocklists
import com.polemarxos.aspida.engine.Control
import com.polemarxos.aspida.engine.LogEntry
import com.polemarxos.aspida.engine.LogStore
import com.polemarxos.aspida.engine.Store
import androidx.compose.ui.platform.LocalContext
import kotlinx.coroutines.launch
import androidx.compose.runtime.rememberCoroutineScope

private enum class LogFilter(val label: String) { ALL("All"), BLOCKED("Blocked"), DNS("DNS"), CONN("Connections") }

@Composable
fun LogScreen(uidFilter: MutableState<Int?>) {
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    val entries by LogStore.entries.collectAsState()
    val listTotal by Blocklists.total.collectAsState()
    val tick by Store.changes.collectAsState()
    val logOn = tick.let { Store.logEnabled }
    var filter by rememberSaveable { mutableStateOf(LogFilter.ALL) }
    var query by rememberSaveable { mutableStateOf("") }
    var selected by remember { mutableStateOf<LogEntry?>(null) }
    val uid = uidFilter.value

    val shown = remember(entries, filter, query, uid) {
        val q = query.trim().lowercase()
        entries.filter { e ->
            (uid == null || e.uid == uid) &&
                when (filter) {
                    LogFilter.ALL -> true
                    LogFilter.BLOCKED -> e.blocked
                    LogFilter.DNS -> e.isDns
                    LogFilter.CONN -> !e.isDns
                } &&
                (q.isEmpty() || e.host.contains(q) || e.addr.contains(q) || Apps.name(e.uid).lowercase().contains(q))
        }
    }

    Column(Modifier.fillMaxSize().statusBarsPadding()) {
        Row(Modifier.padding(start = 16.dp, end = 4.dp, top = 8.dp), verticalAlignment = Alignment.CenterVertically) {
            Text("Log", style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.Bold, modifier = Modifier.weight(1f))
            IconButton(onClick = { LogStore.clear() }) { Icon(Icons.Default.DeleteSweep, "Clear the log") }
        }
        Row(Modifier.padding(horizontal = 16.dp)) {
            SwitchRow(
                "Record connections",
                if (logOn) "Shows every connection. Kept only until Aspida stops."
                else "Off. Blocking still works.",
                logOn,
            ) {
                Store.logEnabled = it
                Control.applyOptions()
            }
        }
        OutlinedTextField(
            value = query, onValueChange = { query = it },
            modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp),
            placeholder = { Text("Search domains or apps") },
            leadingIcon = { Icon(Icons.Default.Search, null) },
            trailingIcon = { if (query.isNotEmpty()) IconButton(onClick = { query = "" }) { Icon(Icons.Default.Clear, "Clear") } },
            singleLine = true,
        )
        Row(
            Modifier.horizontalScroll(rememberScrollState()).padding(horizontal = 16.dp, vertical = 6.dp),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            if (uid != null) {
                InputChip(
                    selected = true, onClick = { uidFilter.value = null }, label = { Text(Apps.name(uid)) },
                    trailingIcon = { Icon(Icons.Default.Clear, "Show all apps", Modifier.size(18.dp)) },
                )
            }
            for (f in LogFilter.entries) FilterChip(filter == f, { filter = f }, label = { Text(f.label) })
        }
        if (shown.isEmpty()) {
            Box(Modifier.fillMaxSize().padding(32.dp), contentAlignment = Alignment.Center) {
                Text(
                    when {
                        entries.isNotEmpty() -> "Nothing matches."
                        !logOn -> "The log is off."
                        else -> "Nothing yet."
                    },
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        } else {
            LazyColumn(Modifier.fillMaxSize()) {
                items(shown, key = { it.seq }) { e -> LogRow(e) { selected = e } }
            }
        }
    }

    selected?.let { e ->
        val name = e.host
        val apps = Apps.forUid(e.uid)
        AlertDialog(
            onDismissRequest = { selected = null },
            title = { Text(name.ifEmpty { e.addr }) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    Text("App: ${Apps.name(e.uid)}")
                    Text("Result: ${LogEntry.reason(e.act)}")
                    if (e.isDns) Text("DNS lookup ${LogEntry.qtypeName(e.qtype)}")
                    else if (e.kind == "page") Text("Inside a page: https://${e.host}${e.path}")
                    else Text("${e.kind.uppercase()} to ${e.addr} port ${e.port}")
                    Text("Time: ${clock(e.time)}")
                    if (name.isNotEmpty()) Text(if (listTotal > 0 && com.polemarxos.aspida.engine.Native.available() && com.polemarxos.aspida.engine.Native.isBlocked(name)) "This name is on the block list." else "This name is not blocked.")
                }
            },
            confirmButton = {
                Column(horizontalAlignment = Alignment.End) {
                    if (name.isNotEmpty()) {
                        TextButton(onClick = {
                            Store.allowedDomains = Store.allowedDomains - name
                            Store.blockedDomains = Store.blockedDomains + name
                            scope.launch { Blocklists.apply(ctx) }
                            selected = null
                        }) { Text("Always block $name") }
                        TextButton(onClick = {
                            Store.blockedDomains = Store.blockedDomains - name
                            Store.allowedDomains = Store.allowedDomains + name
                            scope.launch { Blocklists.apply(ctx) }
                            selected = null
                        }) { Text("Always allow $name") }
                    }
                    if (apps.isNotEmpty()) {
                        TextButton(onClick = {
                            Store.setRules(apps.associate { it.pkg to AppRule(wifi = true, mobile = true) })
                            Control.applyRules()
                            selected = null
                        }) { Text("Block ${Apps.name(e.uid)}") }
                    }
                    TextButton(onClick = { selected = null }) { Text("Close") }
                }
            },
        )
    }
}

@Composable
private fun LogRow(e: LogEntry, onClick: () -> Unit) {
    val pkg = Apps.forUid(e.uid).firstOrNull()?.pkg
    Row(
        Modifier.fillMaxWidth().clickable(onClick = onClick).padding(horizontal = 16.dp, vertical = 8.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        AppIcon(pkg, 32.dp)
        Spacer(Modifier.size(10.dp))
        Column(Modifier.weight(1f)) {
            Text(
                e.host.ifEmpty { e.addr },
                maxLines = 1, overflow = TextOverflow.Ellipsis,
                style = MaterialTheme.typography.bodyMedium,
                color = if (e.blocked) Danger else MaterialTheme.colorScheme.onSurface,
            )
            val what = when {
                e.isDns -> "DNS ${LogEntry.qtypeName(e.qtype)}"
                e.kind == "page" -> e.path.ifEmpty { "/" }
                else -> "${e.kind.uppercase()} ${e.port}"
            }
            Text(
                "${Apps.name(e.uid)} · $what" + if (e.act != LogEntry.ACT_ALLOWED) " · ${LogEntry.reason(e.act)}" else "",
                maxLines = 1, overflow = TextOverflow.Ellipsis,
                style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
        Text(clock(e.time), style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
    }
}
