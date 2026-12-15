package com.polemarxos.aspida.ui

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Intent
import android.net.Uri
import android.provider.Settings
import android.widget.Toast
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.CameraAlt
import androidx.compose.material.icons.filled.Clear
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.LocationOn
import androidx.compose.material.icons.filled.Mic
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Search
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.SecondaryTabRow
import androidx.compose.material3.Tab
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.polemarxos.aspida.engine.AppAudit
import com.polemarxos.aspida.engine.AppRule
import com.polemarxos.aspida.engine.Auditor
import com.polemarxos.aspida.engine.Control
import com.polemarxos.aspida.engine.LastUse
import com.polemarxos.aspida.engine.Sensitive
import com.polemarxos.aspida.engine.Store
import kotlinx.coroutines.launch

private enum class AuditSort(val label: String) { TRACKERS("Trackers"), RECENT("Recent use"), NAME("Name") }

private const val ADB_COMMAND = "adb shell pm grant com.polemarxos.aspida android.permission.GET_APP_OPS_STATS"

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun AuditScreen() {
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    val audits by Auditor.audits.collectAsState()
    val progress by Auditor.progress.collectAsState()
    val lastUse by Auditor.lastUse.collectAsState()
    val opsError by Auditor.opsError.collectAsState()
    val showSystem = Store.showSystemApps
    var sort by rememberSaveable { mutableStateOf(AuditSort.TRACKERS) }
    var query by rememberSaveable { mutableStateOf("") }
    var detail by remember { mutableStateOf<AppAudit?>(null) }
    val canReadOps = remember(lastUse, opsError) { Auditor.canReadOps(ctx) }

    LaunchedEffect(Unit) { Auditor.refresh(ctx) }

    val shown = remember(audits, lastUse, showSystem, sort, query) {
        val q = query.trim().lowercase()
        audits.values.asSequence()
            .filter { showSystem || !it.app.system }
            .filter { q.isEmpty() || it.app.label.lowercase().contains(q) || it.app.pkg.contains(q) }
            .let { s ->
                when (sort) {
                    AuditSort.TRACKERS -> s.sortedWith(compareByDescending<AppAudit> { it.trackers?.size ?: -1 }.thenBy { it.app.label.lowercase() })
                    AuditSort.RECENT -> s.sortedByDescending { lastUse[it.app.pkg]?.latest ?: 0L }
                    AuditSort.NAME -> s.sortedBy { it.app.label.lowercase() }
                }
            }.toList()
    }

    LazyColumn(Modifier.fillMaxSize()) {
        item {
            Column(Modifier.padding(horizontal = 16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                val visible = audits.values.filter { showSystem || !it.app.system }
                val withTrackers = visible.count { !it.trackers.isNullOrEmpty() }
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(
                        "${visible.size} apps · $withTrackers with trackers · " +
                            "${visible.count { Sensitive.CAMERA in it.granted }} camera · ${visible.count { Sensitive.MIC in it.granted }} microphone · " +
                            "${visible.count { Sensitive.LOCATION in it.granted || Sensitive.BACKGROUND_LOCATION in it.granted }} location",
                        style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.weight(1f),
                    )
                    IconButton(onClick = { scope.launch { Auditor.refresh(ctx) } }, enabled = progress == null) {
                        Icon(Icons.Default.Refresh, "Scan again")
                    }
                }
                progress?.let { (done, total) ->
                    Text("Looking for trackers in the apps' code… $done of $total", style = MaterialTheme.typography.bodySmall)
                    LinearProgressIndicator(progress = { if (total == 0) 0f else done.toFloat() / total }, modifier = Modifier.fillMaxWidth())
                }
                if (!canReadOps) OpsPermissionCard()
                opsError?.let { Text(it, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error) }
                OutlinedTextField(
                    value = query, onValueChange = { query = it }, modifier = Modifier.fillMaxWidth(),
                    placeholder = { Text("Search apps") }, singleLine = true,
                    leadingIcon = { Icon(Icons.Default.Search, null) },
                    trailingIcon = { if (query.isNotEmpty()) IconButton(onClick = { query = "" }) { Icon(Icons.Default.Clear, "Clear") } },
                )
                Row(Modifier.horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    for (s in AuditSort.entries) {
                        if (s == AuditSort.RECENT && !canReadOps) continue
                        FilterChip(sort == s, { sort = s }, label = { Text(s.label) })
                    }
                    FilterChip(showSystem, { Store.showSystemApps = !showSystem }, label = { Text("System") })
                }
            }
        }
        items(shown, key = { it.app.pkg }) { a ->
            AuditRow(a, lastUse[a.app.pkg]) { detail = a }
            HorizontalDivider(Modifier.padding(start = 68.dp), color = MaterialTheme.colorScheme.outlineVariant)
        }
    }

    detail?.let { d ->
        val current = audits[d.app.pkg] ?: d
        ModalBottomSheet(onDismissRequest = { detail = null }) {
            AuditDetail(current, lastUse[d.app.pkg], canReadOps)
        }
    }
}

private val LastUse.latest get() = maxOf(camera, mic, location)

@Composable
private fun OpsPermissionCard() {
    val ctx = LocalContext.current
    Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.secondaryContainer)) {
        Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Text("Last use of camera, microphone and location", fontWeight = FontWeight.SemiBold)
            Text(
                "Android keeps this history but lets an app read it only after a one-time permission given from a computer " +
                    "(USB debugging on, then this command):",
                style = MaterialTheme.typography.bodySmall,
            )
            Row(verticalAlignment = Alignment.CenterVertically) {
                SelectionContainer(Modifier.weight(1f)) {
                    Text(ADB_COMMAND, style = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace))
                }
                IconButton(onClick = {
                    ctx.getSystemService(ClipboardManager::class.java).setPrimaryClip(ClipData.newPlainText("adb", ADB_COMMAND))
                    Toast.makeText(ctx, "Copied", Toast.LENGTH_SHORT).show()
                }) { Icon(Icons.Default.ContentCopy, "Copy the command") }
            }
            Text("Permissions and trackers are shown without it.", style = MaterialTheme.typography.bodySmall)
        }
    }
}

@Composable
private fun AuditRow(a: AppAudit, use: LastUse?, onClick: () -> Unit) {
    Row(
        Modifier.fillMaxWidth().clickable(onClick = onClick).padding(horizontal = 16.dp, vertical = 10.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        AppIcon(a.app.pkg)
        Spacer(Modifier.size(12.dp))
        Column(Modifier.weight(1f)) {
            Text(a.app.label, maxLines = 1, overflow = TextOverflow.Ellipsis, style = MaterialTheme.typography.bodyLarge)
            val t = a.trackers
            Text(
                when {
                    t == null -> "Not scanned yet"
                    t.isEmpty() -> "No known trackers"
                    t.size == 1 -> "1 tracker: ${t[0].name}"
                    else -> "${t.size} trackers: ${t.joinToString { it.name }}"
                },
                maxLines = 1, overflow = TextOverflow.Ellipsis, style = MaterialTheme.typography.bodySmall,
                color = if (!t.isNullOrEmpty()) Danger else MaterialTheme.colorScheme.onSurfaceVariant,
            )
            val recent = use?.let { u ->
                listOfNotNull(
                    u.camera.takeIf { it > 0 }?.let { "camera ${timeAgo(it)}" },
                    u.mic.takeIf { it > 0 }?.let { "mic ${timeAgo(it)}" },
                    u.location.takeIf { it > 0 }?.let { "location ${timeAgo(it)}" },
                )
            }.orEmpty()
            if (recent.isNotEmpty()) {
                Text("Used " + recent.joinToString(", "), maxLines = 1, overflow = TextOverflow.Ellipsis, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        }
        val g = a.granted
        SensorIcon(Icons.Default.CameraAlt, "Camera", Sensitive.CAMERA in g, use?.activeNow?.any { it.contains("camera") } == true)
        SensorIcon(Icons.Default.Mic, "Microphone", Sensitive.MIC in g, use?.activeNow?.any { it.contains("audio") } == true)
        SensorIcon(Icons.Default.LocationOn, "Location", Sensitive.LOCATION in g || Sensitive.BACKGROUND_LOCATION in g, use?.activeNow?.any { it.contains("location") } == true)
    }
}

@Composable
private fun SensorIcon(icon: ImageVector, what: String, granted: Boolean, active: Boolean) {
    val tint = when {
        active -> Safe
        granted -> MaterialTheme.colorScheme.primary
        else -> MaterialTheme.colorScheme.outlineVariant
    }
    Icon(icon, if (granted) "$what allowed" else "$what not allowed", Modifier.padding(start = 6.dp).size(20.dp), tint = tint)
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun AuditDetail(a: AppAudit, use: LastUse?, canReadOps: Boolean) {
    val ctx = LocalContext.current
    val rule = Store.rules()[a.app.pkg] ?: AppRule()
    Column(
        Modifier.fillMaxWidth().verticalScroll(rememberScrollState()).padding(horizontal = 20.dp).padding(bottom = 24.dp).navigationBarsPadding(),
        verticalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            AppIcon(a.app.pkg, 48.dp)
            Spacer(Modifier.size(14.dp))
            Column {
                Text(a.app.label, style = MaterialTheme.typography.titleLarge)
                Text(a.app.pkg, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        }

        Text("Last used", style = MaterialTheme.typography.titleMedium)
        if (!canReadOps) {
            Text("Needs the one-time permission described at the top of the list.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        } else {
            val u = use ?: LastUse()
            for ((label, t, key) in listOf(Triple("Camera", u.camera, "camera"), Triple("Microphone", u.mic, "audio"), Triple("Location", u.location, "location"))) {
                val now = u.activeNow.any { it.contains(key) }
                Text("$label: " + if (now) "in use now" else if (t > 0) "${timeAgo(t)} (${clock(t)})" else "not used recently", color = if (now) Safe else Color.Unspecified)
            }
        }

        Text("Trackers", style = MaterialTheme.typography.titleMedium)
        val t = a.trackers
        when {
            t == null -> Text("Not scanned yet.")
            a.scanError != null -> Text("Could not read the app: ${a.scanError}", color = MaterialTheme.colorScheme.error)
            t.isEmpty() -> Text("No known tracker library found in the app's code.")
            else -> for (tr in t) {
                Row {
                    Text("• ${tr.name}", Modifier.weight(1f), color = Danger)
                    Text(tr.kind.label, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
            }
        }
        Text(
            "Found by the names of the libraries in the app's code. Code that was renamed (obfuscated) can hide a tracker, and finding one doesn't prove it is used.",
            style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant,
        )

        Text("Permissions", style = MaterialTheme.typography.titleMedium)
        if (a.perms.isEmpty()) Text("No sensitive permissions.")
        FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            for (p in a.perms) {
                Text(
                    (if (p.granted) "✓ " else "✗ ") + p.label,
                    Modifier
                        .background(
                            if (p.granted) MaterialTheme.colorScheme.primaryContainer else MaterialTheme.colorScheme.surfaceContainerHigh,
                            RoundedCornerShape(8.dp),
                        )
                        .padding(horizontal = 8.dp, vertical = 4.dp),
                    style = MaterialTheme.typography.bodySmall,
                    color = if (p.granted) MaterialTheme.colorScheme.onSurface else MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }
        Text("✓ allowed · ✗ asked for, not allowed", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)

        Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
            OutlinedButton(modifier = Modifier.fillMaxWidth(), onClick = {
                ctx.startActivity(
                    Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.parse("package:${a.app.pkg}")).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
                )
            }) { Text("Android app settings") }
            val blocked = rule.wifi && rule.mobile
            OutlinedButton(modifier = Modifier.fillMaxWidth(), onClick = {
                Store.setRule(a.app.pkg, rule.copy(wifi = !blocked, mobile = !blocked))
                Control.applyRules()
            }) { Text(if (blocked) "Allow internet" else "Block internet") }
        }
    }
}

/** The Apps tab: the firewall and the App Auditor. */
@Composable
fun AppsTab(onShowLog: (Int) -> Unit, auditFirst: Boolean = false) {
    var page by rememberSaveable { mutableStateOf(if (auditFirst) 1 else 0) }
    Column(Modifier.fillMaxSize().statusBarsPadding()) {
        Text(
            "Apps", style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.Bold,
            modifier = Modifier.padding(start = 16.dp, top = 8.dp),
        )
        SecondaryTabRow(selectedTabIndex = page, containerColor = Color.Transparent) {
            Tab(selected = page == 0, onClick = { page = 0 }, text = { Text("Firewall") })
            Tab(selected = page == 1, onClick = { page = 1 }, text = { Text("Auditor") })
        }
        if (page == 0) AppsScreen(onShowLog) else AuditScreen()
    }
}
