package com.polemarxos.aspida.ui

import android.content.Intent
import android.provider.Settings
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ContentPaste
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.FileOpen
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.polemarxos.aspida.MainActivity
import com.polemarxos.aspida.engine.AspidaVpnService
import com.polemarxos.aspida.engine.Control
import com.polemarxos.aspida.engine.Native
import com.polemarxos.aspida.engine.Store
import com.polemarxos.aspida.engine.VpnState
import com.polemarxos.aspida.engine.WgConfig
import kotlinx.coroutines.delay
import org.json.JSONObject

private data class Import(val name: String, val text: String)

@Composable
fun TunnelScreen(activity: MainActivity) {
    val ctx = LocalContext.current
    val tick by Store.changes.collectAsState()
    val state by AspidaVpnService.state.collectAsState()
    val names = remember(tick) { Store.configNames() }
    var importing by remember { mutableStateOf<Import?>(null) }
    var importError by remember { mutableStateOf<String?>(null) }
    var deleting by remember { mutableStateOf<String?>(null) }
    var paste by remember { mutableStateOf(false) }

    val pending by activity.pendingImport
    LaunchedEffect(pending) {
        pending?.let {
            importing = Import("tunnel", it)
            activity.pendingImport.value = null
        }
    }

    val picker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        uri ?: return@rememberLauncherForActivityResult
        val text = activity.readUri(uri)
        if (text == null) importError = "The file could not be read" else importing = Import(activity.displayName(uri), text)
    }

    Column(
        Modifier.fillMaxSize().statusBarsPadding().verticalScroll(rememberScrollState()).padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp),
    ) {
        Text("WireGuard", style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.Bold)

        val on = state as? VpnState.On
        if (on?.tunnel != null) TunnelStatus(on.tunnel)

        SectionCard {
            SwitchRow(
                "All traffic through WireGuard",
                if (names.isEmpty()) "Import a configuration below" else "Firewall and ad blocking keep working inside the tunnel",
                tick.let { Store.useTunnel } && names.isNotEmpty(),
                enabled = names.isNotEmpty(),
            ) {
                Store.useTunnel = it
                Control.applyOptions()
                Control.restartIfRunning(ctx)
            }
            Text(
                "Kill switch: while the tunnel is on, apps reach the internet only through it. If the server can't be reached, " +
                    "traffic stops instead of leaving unprotected. To keep it so also while Aspida is restarting, turn on " +
                    "\"Always-on VPN\" and \"Block connections without VPN\" for Aspida in the system settings.",
                style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            TextButton(onClick = {
                ctx.startActivity(Intent(Settings.ACTION_VPN_SETTINGS).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
            }) { Text("Open VPN settings") }
        }

        SectionCard("Configurations") {
            if (names.isEmpty()) {
                Text(
                    "Import the .conf file from your WireGuard server or VPN provider (Mullvad, Proton, your own server…).",
                    style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            for (n in names) {
                val cfg = remember(n, tick) { Store.configText(n)?.let { runCatching { WgConfig.parse(it) }.getOrNull() } }
                Row(
                    Modifier.fillMaxWidth().clickable {
                        Store.activeConfig = n
                        Control.applyOptions()
                        if (Store.useTunnel) Control.restartIfRunning(ctx)
                    },
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    RadioButton(selected = Store.activeConfig == n, onClick = null)
                    Spacer(Modifier.size(8.dp))
                    Column(Modifier.weight(1f)) {
                        Text(n, style = MaterialTheme.typography.bodyLarge)
                        Text(
                            cfg?.let { c -> (c.peers.firstOrNull()?.endpoint ?: "no endpoint") + " · " + c.addresses.joinToString() }
                                ?: "Not a valid configuration",
                            style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                    IconButton(onClick = { deleting = n }) { Icon(Icons.Default.Delete, "Delete $n") }
                }
            }
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(onClick = { picker.launch(arrayOf("*/*")) }) {
                    Icon(Icons.Default.FileOpen, null, Modifier.size(18.dp)); Spacer(Modifier.size(6.dp)); Text("Import file")
                }
                OutlinedButton(onClick = { paste = true }) {
                    Icon(Icons.Default.ContentPaste, null, Modifier.size(18.dp)); Spacer(Modifier.size(6.dp)); Text("Paste")
                }
            }
            importError?.let { Text(it, color = MaterialTheme.colorScheme.error) }
        }
    }

    if (paste) {
        var text by remember { mutableStateOf("") }
        AlertDialog(
            onDismissRequest = { paste = false },
            title = { Text("Paste a configuration") },
            text = {
                OutlinedTextField(
                    value = text, onValueChange = { text = it },
                    modifier = Modifier.fillMaxWidth().heightIn(min = 200.dp),
                    placeholder = { Text("[Interface]\nPrivateKey = …\nAddress = …\n\n[Peer]\n…") },
                    textStyle = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
                )
            },
            confirmButton = { TextButton(onClick = { paste = false; importing = Import("tunnel", text) }) { Text("Next") } },
            dismissButton = { TextButton(onClick = { paste = false }) { Text("Cancel") } },
        )
    }

    importing?.let { imp ->
        var name by remember(imp) { mutableStateOf(imp.name) }
        val error = remember(imp) { runCatching { WgConfig.parse(imp.text); null }.getOrElse { it.message } }
        AlertDialog(
            onDismissRequest = { importing = null },
            title = { Text(if (error == null) "Save configuration" else "Not a valid configuration") },
            text = {
                if (error != null) Text(error)
                else OutlinedTextField(value = name, onValueChange = { name = it }, label = { Text("Name") }, singleLine = true)
            },
            confirmButton = {
                if (error == null) TextButton(onClick = {
                    importError = null
                    val saved = Store.saveConfig(name, imp.text)
                    Store.activeConfig = saved
                    importing = null
                    if (Store.useTunnel) Control.restartIfRunning(ctx)
                }) { Text("Save") }
                else TextButton(onClick = { importing = null }) { Text("OK") }
            },
            dismissButton = { if (error == null) TextButton(onClick = { importing = null }) { Text("Cancel") } },
        )
    }

    deleting?.let { n ->
        AlertDialog(
            onDismissRequest = { deleting = null },
            title = { Text("Delete \"$n\"?") },
            text = { Text("The configuration and its keys are removed from this phone.") },
            confirmButton = {
                TextButton(onClick = {
                    val wasActive = Store.activeConfig == n
                    Store.deleteConfig(n)
                    if (Store.configNames().isEmpty()) Store.useTunnel = false
                    deleting = null
                    if (wasActive) Control.restartIfRunning(ctx)
                }) { Text("Delete") }
            },
            dismissButton = { TextButton(onClick = { deleting = null }) { Text("Cancel") } },
        )
    }
}

@Composable
private fun TunnelStatus(name: String) {
    var st by remember { mutableStateOf(JSONObject()) }
    LaunchedEffect(Unit) {
        while (true) {
            if (Native.available()) st = runCatching { JSONObject(Native.wgStatus()) }.getOrDefault(JSONObject())
            delay(1000)
        }
    }
    val hs = st.optLong("handshake")
    val now = System.currentTimeMillis() / 1000
    val healthy = hs > 0 && now - hs < 180
    SectionCard("Tunnel \"$name\"") {
        Text(
            when {
                hs == 0L -> "Connecting to the server…"
                healthy -> "Connected · last handshake ${timeAgo(hs * 1000)}"
                else -> "No answer from the server since ${timeAgo(hs * 1000)}"
            },
            color = if (healthy) Safe else Danger,
            fontWeight = FontWeight.SemiBold,
        )
        st.optString("endpoint").takeIf { it.isNotEmpty() }?.let { Text("Server: $it", style = MaterialTheme.typography.bodySmall) }
        Text(
            "Received ${formatBytes(st.optLong("rx"))} · sent ${formatBytes(st.optLong("tx"))}",
            style = MaterialTheme.typography.bodySmall,
        )
        if (!healthy) st.optString("error").takeIf { it.isNotEmpty() }?.let {
            Text(it, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error)
        }
    }
}
