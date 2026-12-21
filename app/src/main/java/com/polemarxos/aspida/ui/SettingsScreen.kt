package com.polemarxos.aspida.ui

import android.annotation.SuppressLint
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.PowerManager
import android.provider.Settings
import android.widget.Toast
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.polemarxos.aspida.BuildConfig
import com.polemarxos.aspida.engine.Blocklists
import com.polemarxos.aspida.engine.DebugInfo
import com.polemarxos.aspida.engine.StatsStore
import com.polemarxos.aspida.engine.Store
import com.polemarxos.aspida.update.Updater
import kotlinx.coroutines.launch

@Composable
fun SettingsScreen(onBack: () -> Unit) {
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    val tick by Store.changes.collectAsState()
    var update by remember { mutableStateOf<Updater.Update?>(null) }
    var checking by remember { mutableStateOf(false) }
    var checkResult by remember { mutableStateOf<String?>(null) }
    var listErrors by remember { mutableStateOf<List<String>>(emptyList()) }
    var listDone by remember { mutableStateOf(false) }
    var confirmReset by remember { mutableStateOf(false) }
    var debugText by remember { mutableStateOf<String?>(null) }

    Column(
        Modifier.fillMaxSize().statusBarsPadding().navigationBarsPadding().verticalScroll(rememberScrollState()).padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp),
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            IconButton(onClick = onBack) { Icon(Icons.AutoMirrored.Filled.ArrowBack, "Back", tint = MaterialTheme.colorScheme.onBackground) }
            Text("Settings", style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.Bold, color = MaterialTheme.colorScheme.onBackground)
        }

        SectionCard("Protection") {
            SwitchRow("Start with the phone", "Turns on when the phone starts", tick.let { Store.startOnBoot }) {
                Store.startOnBoot = it
            }
            if (isXiaomi()) {
                Text(
                    "Xiaomi phones also need \"Autostart\" for this.",
                    style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                TextButton(onClick = { openXiaomiAutostart(ctx) }) { Text("Open Autostart settings") }
            }
            SwitchRow("Block newly installed apps", "New apps get no internet until you allow them", Store.blockNewApps) {
                Store.blockNewApps = it
            }
            Text(
                "Best protection: set Aspida as \"Always-on VPN\".",
                style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            TextButton(onClick = { ctx.startActivity(Intent(Settings.ACTION_VPN_SETTINGS).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)) }) {
                Text("Open VPN settings")
            }
            val pm = ctx.getSystemService(PowerManager::class.java)
            if (!pm.isIgnoringBatteryOptimizations(ctx.packageName)) {
                Text(
                    "Battery saving can stop Aspida.",
                    style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                TextButton(onClick = { askBatteryExemption(ctx) }) { Text("Don't optimise Aspida's battery use") }
            }
        }

        SectionCard("Block lists") {
            val busy by Blocklists.busy.collectAsState()
            val last = Blocklists.all.filter { Blocklists.enabled(it) && it.url != null }
                .maxOfOrNull { Store.listInfo(it.id).first } ?: 0L
            Text(
                if (last > 0) "Last updated ${timeAgo(last)}" else "Not downloaded yet",
                style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            Row(verticalAlignment = Alignment.CenterVertically) {
                Button(enabled = !busy, onClick = {
                    listErrors = emptyList()
                    listDone = false
                    scope.launch {
                        listErrors = Blocklists.updateAll(ctx)
                        listDone = listErrors.isEmpty()
                    }
                }) { Text(if (busy) "Updating…" else "Update block lists") }
                if (busy) {
                    Spacer(Modifier.size(12.dp))
                    CircularProgressIndicator(Modifier.size(24.dp))
                }
            }
            if (listDone) Text("Up to date.", style = MaterialTheme.typography.bodySmall)
            for (e in listErrors) Text(e, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall)
            SwitchRow("Update every week", null, Store.autoUpdateLists) { Store.autoUpdateLists = it }
        }

        SectionCard("Statistics") {
            val since by StatsStore.since.collectAsState()
            Text(
                if (since > 0) "Counted since ${java.text.DateFormat.getDateInstance(java.text.DateFormat.MEDIUM).format(java.util.Date(since))}. Kept when Aspida updates or the phone restarts."
                else "Kept when Aspida updates or the phone restarts.",
                style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            TextButton(onClick = { confirmReset = true }) { Text("Reset statistics") }
        }

        SectionCard("Look") {
            for ((key, label) in listOf("system" to "Like the phone", "dark" to "Dark", "light" to "Light")) {
                Row(Modifier.fillMaxWidth().clickable { Store.theme = key }, verticalAlignment = Alignment.CenterVertically) {
                    RadioButton(selected = Store.theme == key, onClick = null)
                    Spacer(Modifier.size(8.dp))
                    Text(label)
                }
            }
        }

        SectionCard("Updates") {
            SwitchRow("Look for new versions", "When the app opens, and twice a day with a notification", Store.checkUpdates) { Store.checkUpdates = it }
            TextButton(enabled = !checking, onClick = {
                checking = true
                checkResult = null
                scope.launch {
                    try {
                        val u = Updater.check()
                        if (u == null) checkResult = "You have the newest version." else update = u
                    } catch (e: Exception) {
                        checkResult = "Could not check: ${e.message}"
                    }
                    checking = false
                }
            }) { Text(if (checking) "Checking…" else "Check now") }
            checkResult?.let { Text(it, style = MaterialTheme.typography.bodySmall) }
        }

        SectionCard("About") {
            Text("Aspida ${BuildConfig.VERSION_NAME}", style = MaterialTheme.typography.bodyLarge)
            Text(
                "Firewall, ad blocker and VPN in one app. Everything stays on your phone.",
                style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text("Package: ${ctx.packageName}", style = MaterialTheme.typography.bodySmall, modifier = Modifier.weight(1f))
                IconButton(onClick = {
                    ctx.getSystemService(ClipboardManager::class.java).setPrimaryClip(ClipData.newPlainText("package", ctx.packageName))
                    Toast.makeText(ctx, "Copied", Toast.LENGTH_SHORT).show()
                }) { Icon(Icons.Default.ContentCopy, "Copy package name") }
            }
            TextButton(onClick = {
                ctx.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse("https://github.com/${Updater.REPO}")).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
            }) { Text("github.com/${Updater.REPO}") }
            Row(verticalAlignment = Alignment.CenterVertically) {
                Column(Modifier.weight(1f)) {
                    Text("Debug log", style = MaterialTheme.typography.bodyLarge)
                    Text(
                        "If something is slow or doesn't work, copy this and send it to the developer",
                        style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                IconButton(onClick = { copyDebugLog(ctx) }) { Icon(Icons.Default.ContentCopy, "Copy debug log") }
            }
            TextButton(onClick = { debugText = DebugInfo.collect(ctx) }) { Text("Show debug log") }
        }
    }

    update?.let { u -> UpdateDialog(u) { update = null } }
    debugText?.let { text ->
        AlertDialog(
            onDismissRequest = { debugText = null },
            title = { Text("Debug log") },
            text = {
                Text(
                    text, style = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
                    modifier = Modifier.verticalScroll(rememberScrollState()),
                )
            },
            confirmButton = { TextButton(onClick = { copyDebugLog(ctx, text) }) { Text("Copy") } },
            dismissButton = { TextButton(onClick = { debugText = null }) { Text("Close") } },
        )
    }
    if (confirmReset) {
        AlertDialog(
            onDismissRequest = { confirmReset = false },
            title = { Text("Reset statistics?") },
            text = { Text("All counters go back to zero.") },
            confirmButton = { TextButton(onClick = { confirmReset = false; scope.launch { StatsStore.reset(ctx) } }) { Text("Reset") } },
            dismissButton = { TextButton(onClick = { confirmReset = false }) { Text("Cancel") } },
        )
    }
}

private fun copyDebugLog(ctx: Context, text: String = DebugInfo.collect(ctx)) {
    ctx.getSystemService(ClipboardManager::class.java).setPrimaryClip(ClipData.newPlainText("Aspida debug log", text))
    Toast.makeText(ctx, "Debug log copied", Toast.LENGTH_SHORT).show()
}

/** Xiaomi, Redmi and POCO phones need Autostart to start apps in the background. */
internal fun isXiaomi() = listOf("Xiaomi", "Redmi", "POCO").any { Build.MANUFACTURER.equals(it, true) }

/** Xiaomi's Autostart list (HyperOS / MIUI); falls back to the app's settings page. */
internal fun openXiaomiAutostart(ctx: Context) {
    val tries = listOf(
        Intent().setClassName("com.miui.securitycenter", "com.miui.permcenter.autostart.AutoStartManagementActivity"),
        Intent("miui.intent.action.OP_AUTO_START").addCategory(Intent.CATEGORY_DEFAULT),
        Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.parse("package:${ctx.packageName}")),
    )
    for (i in tries) {
        try {
            ctx.startActivity(i.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
            return
        } catch (_: Exception) {
        }
    }
}

@SuppressLint("BatteryLife")
internal fun askBatteryExemption(ctx: Context) {
    try {
        ctx.startActivity(
            Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS, Uri.parse("package:${ctx.packageName}"))
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
        )
    } catch (_: Exception) {
        ctx.startActivity(Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
    }
}

/** Shows a new version and downloads / installs it inside the app. */
@Composable
fun UpdateDialog(u: Updater.Update, onDismiss: () -> Unit) {
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    var progress by remember { mutableStateOf<Float?>(null) }
    var error by remember { mutableStateOf<String?>(null) }
    AlertDialog(
        onDismissRequest = { if (progress == null) onDismiss() },
        title = { Text("Aspida ${u.version} is available") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(u.notes, style = MaterialTheme.typography.bodySmall)
                progress?.let { LinearProgressIndicator(progress = { it }, modifier = Modifier.fillMaxWidth()) }
                error?.let { Text(it, color = MaterialTheme.colorScheme.error) }
            }
        },
        confirmButton = {
            TextButton(enabled = progress == null, onClick = {
                if (!Updater.canInstall(ctx)) {
                    Updater.openInstallPermissionSettings(ctx)
                    return@TextButton
                }
                error = null
                progress = 0f
                scope.launch {
                    try {
                        val apk = Updater.download(ctx, u) { progress = it }
                        Updater.install(ctx, apk)
                        onDismiss()
                    } catch (e: Exception) {
                        error = e.message ?: "Download failed"
                    }
                    progress = null
                }
            }) { Text(if (Updater.canInstall(ctx)) "Update" else "Allow installing updates") }
        },
        dismissButton = { if (progress == null) TextButton(onClick = onDismiss) { Text("Later") } },
    )
}
