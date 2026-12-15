package com.polemarxos.aspida.ui

import android.Manifest
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.net.wifi.WifiManager
import android.os.Build
import android.provider.Settings
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.ContentPaste
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Edit
import androidx.compose.material.icons.filled.MoreVert
import androidx.compose.material.icons.filled.FileOpen
import androidx.compose.material.icons.filled.QrCodeScanner
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.VpnLock
import androidx.compose.material.icons.filled.Wifi
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Checkbox
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.RadioButton
import androidx.compose.material3.SegmentedButton
import androidx.compose.material3.SegmentedButtonDefaults
import androidx.compose.material3.SingleChoiceSegmentedButtonRow
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.MutableState
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.journeyapps.barcodescanner.ScanContract
import com.journeyapps.barcodescanner.ScanOptions
import com.polemarxos.aspida.engine.AppInfo
import com.polemarxos.aspida.engine.Apps
import com.polemarxos.aspida.engine.AppRule
import com.polemarxos.aspida.engine.AspidaVpnService
import com.polemarxos.aspida.engine.Control
import com.polemarxos.aspida.engine.DnsChoice
import com.polemarxos.aspida.engine.Native
import com.polemarxos.aspida.engine.SplitMode
import com.polemarxos.aspida.engine.Store
import com.polemarxos.aspida.engine.Tunnel
import com.polemarxos.aspida.engine.TunnelMode
import com.polemarxos.aspida.engine.VpnState
import com.polemarxos.aspida.engine.WgConfig
import kotlinx.coroutines.delay
import org.json.JSONObject

private data class Import(val name: String, val text: String)

/** What the VPN screen needs from the activity (a stand-in in the screen tests). */
interface VpnHost {
    /** A configuration opened with or shared to Aspida, waiting to be saved. */
    val pendingImport: MutableState<String?>
    fun readUri(uri: Uri): String?
    fun displayName(uri: Uri): String
    fun requestStart()
}

/** The Wi-Fi name right now (needs the location permission), or null. */
@Suppress("DEPRECATION")
fun currentSsid(ctx: Context): String? =
    runCatching { Tunnel.cleanSsid(ctx.applicationContext.getSystemService(WifiManager::class.java).connectionInfo?.ssid) }.getOrNull()

private fun hasLocation(ctx: Context) =
    ctx.checkSelfPermission(Manifest.permission.ACCESS_FINE_LOCATION) == PackageManager.PERMISSION_GRANTED

private fun hasBackgroundLocation(ctx: Context) =
    ctx.checkSelfPermission(Manifest.permission.ACCESS_BACKGROUND_LOCATION) == PackageManager.PERMISSION_GRANTED

@Composable
fun VpnScreen(activity: VpnHost) {
    val ctx = LocalContext.current
    val tick by Store.changes.collectAsState()
    val state by AspidaVpnService.state.collectAsState()
    val names = remember(tick) { Store.configNames() }
    var importing by remember { mutableStateOf<Import?>(null) }
    var importError by remember { mutableStateOf<String?>(null) }
    var deleting by remember { mutableStateOf<String?>(null) }
    var renaming by remember { mutableStateOf<String?>(null) }
    var paste by remember { mutableStateOf(false) }
    var picker by remember { mutableStateOf(false) }
    var skipPicker by remember { mutableStateOf(false) }

    val pending by activity.pendingImport
    LaunchedEffect(pending) {
        pending?.let {
            importing = Import("tunnel", it)
            activity.pendingImport.value = null
        }
    }

    val filePicker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        uri ?: return@rememberLauncherForActivityResult
        val text = activity.readUri(uri)
        if (text == null) importError = "The file could not be read" else importing = Import(activity.displayName(uri), text)
    }
    val qr = rememberLauncherForActivityResult(ScanContract()) { result ->
        val text = result.contents ?: return@rememberLauncherForActivityResult
        if (text.contains("[Interface]", ignoreCase = true)) importing = Import("tunnel", text)
        else importError = "That QR code is not a WireGuard configuration"
    }

    fun tunnelChanged() {
        Control.applyOptions()
        Control.restartIfRunning(ctx)
    }

    Column(
        Modifier.fillMaxSize().statusBarsPadding().verticalScroll(rememberScrollState()).padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp),
    ) {
        Text("VPN", style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.Bold)

        // ---- status ----
        StatusCard(state, names.isNotEmpty(), onConnect = {
            Store.tunnelMode = TunnelMode.ALWAYS
            if (state is VpnState.On || state is VpnState.Starting) tunnelChanged()
            else {
                Control.applyOptions()
                activity.requestStart()
            }
        }, onDisconnect = {
            Store.tunnelMode = TunnelMode.OFF
            tunnelChanged()
        })

        // ---- when ----
        SectionCard("Use the tunnel") {
            val mode = Store.tunnelMode
            SingleChoiceSegmentedButtonRow(Modifier.fillMaxWidth()) {
                val options = listOf(TunnelMode.OFF to "Off", TunnelMode.ALWAYS to "Always", TunnelMode.AUTO to "Auto")
                options.forEachIndexed { i, (m, label) ->
                    SegmentedButton(
                        selected = mode == m,
                        onClick = { if (mode != m) { Store.tunnelMode = m; tunnelChanged() } },
                        shape = SegmentedButtonDefaults.itemShape(i, options.size),
                        enabled = names.isNotEmpty() || m == TunnelMode.OFF,
                        icon = {}, // no check mark: the words need the room on small screens
                    ) { Text(label, maxLines = 1) }
                }
            }
            Text(
                when (mode) {
                    TunnelMode.OFF -> "The tunnel is not used."
                    TunnelMode.ALWAYS -> "On every network."
                    TunnelMode.AUTO -> "On Wi-Fi you don't trust" + if (Store.autoOnMobile) " and on mobile data." else "."
                },
                style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            if (mode == TunnelMode.AUTO) AutoSettings()
        }

        // ---- servers ----
        SectionCard("Servers") {
            if (names.isEmpty()) {
                Text(
                    "Add your WireGuard server: a .conf file, its text or its QR code.",
                    style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            for (n in names) {
                val cfg = remember(n, tick) { Store.configText(n)?.let { runCatching { WgConfig.parse(it) }.getOrNull() } }
                Row(
                    Modifier.fillMaxWidth().clickable { Control.switchServer(ctx, n) },
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    RadioButton(selected = Store.activeConfig == n, onClick = null)
                    Spacer(Modifier.size(8.dp))
                    Column(Modifier.weight(1f)) {
                        Text(n, style = MaterialTheme.typography.bodyLarge, maxLines = 1, overflow = TextOverflow.Ellipsis)
                        Text(
                            cfg?.peers?.firstOrNull()?.endpoint ?: if (cfg == null) "Not a valid configuration" else "No endpoint",
                            style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant,
                            maxLines = 1, overflow = TextOverflow.Ellipsis,
                        )
                        cfg?.let { c ->
                            Text(
                                c.addresses.joinToString(), style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant, maxLines = 1, overflow = TextOverflow.Ellipsis,
                            )
                        }
                    }
                    var menu by remember { mutableStateOf(false) }
                    Box {
                        IconButton(onClick = { menu = true }) { Icon(Icons.Default.MoreVert, "Options for $n") }
                        DropdownMenu(expanded = menu, onDismissRequest = { menu = false }, containerColor = MaterialTheme.colorScheme.surfaceContainerHighest) {
                            DropdownMenuItem(
                                text = { Text("Rename") }, leadingIcon = { Icon(Icons.Default.Edit, null) },
                                onClick = { menu = false; renaming = n },
                            )
                            DropdownMenuItem(
                                text = { Text("Delete") }, leadingIcon = { Icon(Icons.Default.Delete, null) },
                                onClick = { menu = false; deleting = n },
                            )
                        }
                    }
                }
            }
            @OptIn(ExperimentalLayoutApi::class)
            FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                OutlinedButton(onClick = { filePicker.launch(arrayOf("*/*")) }) {
                    Icon(Icons.Default.FileOpen, null, Modifier.size(18.dp)); Spacer(Modifier.size(6.dp)); Text("File")
                }
                OutlinedButton(onClick = { paste = true }) {
                    Icon(Icons.Default.ContentPaste, null, Modifier.size(18.dp)); Spacer(Modifier.size(6.dp)); Text("Paste")
                }
                OutlinedButton(onClick = {
                    qr.launch(
                        ScanOptions().setDesiredBarcodeFormats(ScanOptions.QR_CODE).setPrompt("Point the camera at the WireGuard QR code")
                            .setBeepEnabled(false).setOrientationLocked(false),
                    )
                }) {
                    Icon(Icons.Default.QrCodeScanner, null, Modifier.size(18.dp)); Spacer(Modifier.size(6.dp)); Text("Scan QR")
                }
            }
            importError?.let { Text(it, color = MaterialTheme.colorScheme.error) }
        }

        // ---- split tunneling ----
        SectionCard("Split tunneling") {
            Text("Which apps go through the tunnel", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            for (m in SplitMode.entries) {
                Row(
                    Modifier.fillMaxWidth().clickable { Store.splitMode = m; Control.applyRoutes() }.padding(vertical = 2.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    RadioButton(selected = Store.splitMode == m, onClick = null)
                    Spacer(Modifier.size(8.dp))
                    Text(m.label)
                }
            }
            if (Store.splitMode != SplitMode.ALL) {
                val count = Store.splitApps.size
                Button(onClick = { picker = true }) {
                    Text(if (count == 0) "Choose apps" else "Choose apps ($count chosen)")
                }
                if (count == 0 && Store.splitMode == SplitMode.ONLY) {
                    Text("No apps chosen yet.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error)
                }
            }
            Text(
                "Other apps still get the firewall and ad blocking.",
                style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }

        // ---- apps outside Aspida ----
        SectionCard("Skip Aspida completely") {
            val skipping = Store.rules().count { it.value.bypass }
            Text(
                "These apps connect directly, as if Aspida were off: no VPN, no WireGuard, no firewall, no ad blocking. For apps that don't work with any VPN, like Android Auto.",
                style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            Button(onClick = { skipPicker = true }) {
                Text(if (skipping == 0) "Choose apps" else "Choose apps ($skipping chosen)")
            }
        }

        // ---- protection ----
        SectionCard("Kill switch & DNS") {
            Text(
                "Apps in the tunnel never use the internet without it. DNS also goes through the tunnel.",
                style = MaterialTheme.typography.bodySmall,
            )
            Text(
                "Best protection: set Aspida as \"Always-on VPN\" in Android.",
                style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            TextButton(onClick = {
                ctx.startActivity(Intent(Settings.ACTION_VPN_SETTINGS).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
            }) { Text("Open Android's VPN settings") }
            Text("DNS server", style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold)
            for (c in DnsChoice.entries) {
                Row(
                    Modifier.fillMaxWidth().clickable { Store.dnsChoice = c; Control.applyOptions() }.padding(vertical = 2.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    RadioButton(selected = Store.dnsChoice == c, onClick = null)
                    Spacer(Modifier.size(8.dp))
                    Text(c.label)
                }
            }
            if (Store.dnsChoice == DnsChoice.CUSTOM) {
                var text by rememberSaveable { mutableStateOf(Store.customDns) }
                OutlinedTextField(
                    value = text, onValueChange = { text = it },
                    label = { Text("DNS addresses (IPv4)") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Uri, imeAction = ImeAction.Done),
                    keyboardActions = KeyboardActions(onDone = { Store.customDns = text; Control.applyOptions() }),
                )
                TextButton(onClick = { Store.customDns = text; Control.applyOptions() }) { Text("Save") }
            }
        }
    }

    if (picker) AppPicker { picker = false }
    if (skipPicker) {
        val ctx = LocalContext.current
        val before = remember { Store.rules().filterValues { it.bypass }.keys }
        AppPicker(
            title = "Apps that skip Aspida",
            initial = before,
            save = { chosen ->
                if (chosen != before) {
                    val rules = Store.rules()
                    Store.setRules(
                        (chosen + before).associateWith { pkg ->
                            (rules[pkg] ?: AppRule()).copy(bypass = pkg in chosen)
                        },
                    )
                    Control.restartIfRunning(ctx)
                }
            },
        ) { skipPicker = false }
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
            title = { Text(if (error == null) "Save server" else "Not a valid configuration") },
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
                    if (Store.tunnelEnabled) tunnelChanged()
                }) { Text("Save") }
                else TextButton(onClick = { importing = null }) { Text("OK") }
            },
            dismissButton = { if (error == null) TextButton(onClick = { importing = null }) { Text("Cancel") } },
        )
    }

    renaming?.let { old ->
        var name by remember(old) { mutableStateOf(old) }
        var error by remember(old) { mutableStateOf<String?>(null) }
        fun save() {
            try {
                Store.renameConfig(old, name)
                renaming = null
            } catch (e: IllegalArgumentException) {
                error = e.message
            }
        }
        AlertDialog(
            onDismissRequest = { renaming = null },
            title = { Text("Rename server") },
            text = {
                OutlinedTextField(
                    value = name, onValueChange = { name = it; error = null }, label = { Text("Name") }, singleLine = true,
                    isError = error != null, supportingText = error?.let { { Text(it) } },
                    keyboardOptions = KeyboardOptions(imeAction = ImeAction.Done), keyboardActions = KeyboardActions(onDone = { save() }),
                )
            },
            confirmButton = { TextButton(onClick = { save() }) { Text("Save") } },
            dismissButton = { TextButton(onClick = { renaming = null }) { Text("Cancel") } },
        )
    }

    deleting?.let { n ->
        AlertDialog(
            onDismissRequest = { deleting = null },
            title = { Text("Delete \"$n\"?") },
            text = { Text("It will be removed from this phone.") },
            confirmButton = {
                TextButton(onClick = {
                    val wasActive = Store.activeConfig == n
                    Store.deleteConfig(n)
                    if (Store.configNames().isEmpty()) Store.tunnelMode = TunnelMode.OFF
                    deleting = null
                    if (wasActive) tunnelChanged()
                }) { Text("Delete") }
            },
            dismissButton = { TextButton(onClick = { deleting = null }) { Text("Cancel") } },
        )
    }
}

@Composable
private fun StatusCard(state: VpnState, hasServers: Boolean, onConnect: () -> Unit, onDisconnect: () -> Unit) {
    var st by remember { mutableStateOf(JSONObject()) }
    val on = state as? VpnState.On
    val tunnelName = on?.tunnel
    LaunchedEffect(tunnelName) {
        while (tunnelName != null) {
            val js = Tunnel.demoStatus ?: if (Native.available()) Native.wgStatus() else null
            if (js != null) st = runCatching { JSONObject(js) }.getOrDefault(JSONObject())
            delay(1000)
        }
    }
    val hs = st.optLong("handshake")
    val now = System.currentTimeMillis() / 1000
    val healthy = tunnelName != null && hs > 0 && now - hs < 180
    SectionCard {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Icon(
                Icons.Default.VpnLock, null, Modifier.size(36.dp),
                tint = when {
                    healthy -> Safe
                    tunnelName != null -> MaterialTheme.colorScheme.primary
                    else -> MaterialTheme.colorScheme.onSurfaceVariant
                },
            )
            Spacer(Modifier.size(12.dp))
            Column(Modifier.weight(1f)) {
                Text(
                    when {
                        state is VpnState.Starting -> "Connecting…"
                        tunnelName == null && on == null -> "Not connected"
                        tunnelName == null -> "Tunnel off"
                        hs == 0L -> "Connecting to \"$tunnelName\"…"
                        healthy -> "Connected to \"$tunnelName\""
                        else -> "No answer from \"$tunnelName\""
                    },
                    style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold,
                    maxLines = 2, overflow = TextOverflow.Ellipsis,
                )
                val sub = when {
                    on == null && state !is VpnState.Starting -> "Protection is off"
                    tunnelName == null -> Tunnel.reasonOff() ?: "Firewall and ad blocking are on"
                    hs > 0 -> "Last handshake ${timeAgo(hs * 1000)}"
                    else -> "Waiting for the server"
                }
                Text(sub, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        }
        if (tunnelName != null) {
            st.optString("endpoint").takeIf { it.isNotEmpty() }?.let { Text("Server: $it", style = MaterialTheme.typography.bodySmall) }
            Text(
                "Received ${formatBytes(st.optLong("rx"))} · sent ${formatBytes(st.optLong("tx"))} · " +
                    when (Store.splitMode) {
                        SplitMode.ALL -> "all apps"
                        SplitMode.ONLY -> Store.splitApps.size.let { if (it == 1) "1 app" else "$it apps" }
                        SplitMode.EXCEPT -> Store.splitApps.size.let { if (it == 0) "all apps" else if (it == 1) "all apps but 1" else "all apps but $it" }
                    },
                style = MaterialTheme.typography.bodySmall,
            )
            if (!healthy && hs > 0) st.optString("error").takeIf { it.isNotEmpty() }?.let {
                Text(it, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error)
            }
            OutlinedButton(onClick = onDisconnect, modifier = Modifier.fillMaxWidth()) { Text("Disconnect") }
        } else {
            Button(onClick = onConnect, enabled = hasServers && state !is VpnState.Starting, modifier = Modifier.fillMaxWidth()) {
                Text(if (hasServers) "Connect" else "Add a server first")
            }
        }
    }
}

@Composable
private fun AutoSettings() {
    val ctx = LocalContext.current
    var granted by remember { mutableStateOf(hasLocation(ctx)) }
    var ssid by remember { mutableStateOf(if (granted) currentSsid(ctx) else null) }
    val ask = rememberLauncherForActivityResult(ActivityResultContracts.RequestMultiplePermissions()) {
        granted = hasLocation(ctx)
        ssid = if (granted) currentSsid(ctx) else null
    }
    LaunchedEffect(granted) {
        while (granted) {
            ssid = currentSsid(ctx)
            delay(3000)
        }
    }
    SwitchRow("Use on mobile data", null, Store.autoOnMobile) {
        Store.autoOnMobile = it
        Control.applyOptions()
        Control.restartIfRunning(ctx)
    }
    Text("Trusted Wi-Fi networks", style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold)
    if (!granted) {
        Text(
            "Android needs the location permission to tell Aspida the Wi-Fi name. Your location is not used.",
            style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        TextButton(onClick = {
            ask.launch(arrayOf(Manifest.permission.ACCESS_FINE_LOCATION, Manifest.permission.ACCESS_COARSE_LOCATION))
        }) { Text("Allow") }
    } else {
        if (!hasBackgroundLocation(ctx)) {
            Text(
                "Set location to \"Allow all the time\" so this also works in the background.",
                style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            TextButton(onClick = {
                ctx.startActivity(
                    Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.parse("package:${ctx.packageName}")).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
                )
            }) { Text("Open app permissions") }
        }
        val trusted = Store.trustedWifi
        val current = ssid
        if (current != null && current !in trusted) {
            OutlinedButton(onClick = {
                Store.trustedWifi = trusted + current
                Control.applyOptions()
                Control.restartIfRunning(ctx)
            }) {
                Icon(Icons.Default.Wifi, null, Modifier.size(18.dp)); Spacer(Modifier.size(6.dp))
                Text("Trust \"$current\"", maxLines = 1, overflow = TextOverflow.Ellipsis)
            }
        } else if (current == null) {
            Text("Not on Wi-Fi now.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
    }
    for (w in Store.trustedWifi) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Icon(Icons.Default.Wifi, null, Modifier.size(18.dp), tint = Safe)
            Spacer(Modifier.size(8.dp))
            Text(w + if (w == ssid) " (now)" else "", Modifier.weight(1f), maxLines = 1, overflow = TextOverflow.Ellipsis)
            IconButton(onClick = {
                Store.trustedWifi = Store.trustedWifi - w
                Control.applyOptions()
                Control.restartIfRunning(ctx)
            }) { Icon(Icons.Default.Close, "Stop trusting $w") }
        }
    }
    if (Store.trustedWifi.isEmpty()) {
        Text("No trusted Wi-Fi yet.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
    }
}

/** Choose apps: for split tunneling, or for skipping Aspida completely. */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun AppPicker(
    title: String = if (Store.splitMode == SplitMode.ONLY) "Apps that use the tunnel" else "Apps that skip the tunnel",
    initial: Set<String> = Store.splitApps,
    save: (Set<String>) -> Unit = { Store.splitApps = it; Control.applyRoutes() },
    onDone: () -> Unit,
) {
    val apps by Apps.apps.collectAsState()
    var chosen by remember { mutableStateOf(initial) }
    var query by rememberSaveable { mutableStateOf("") }
    var system by rememberSaveable { mutableStateOf(false) }
    fun close() {
        save(chosen)
        onDone()
    }
    val shown = remember(apps, query, system, chosen) {
        val q = query.trim().lowercase()
        apps.filter { it.internet && (system || !it.system || it.pkg in chosen) }
            .filter { q.isEmpty() || it.label.lowercase().contains(q) || it.pkg.contains(q) }
            .sortedWith(compareBy<AppInfo>({ it.pkg !in chosen }, { it.label.lowercase() }))
    }
    ModalBottomSheet(onDismissRequest = { close() }, sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)) {
        Column(Modifier.fillMaxWidth().padding(horizontal = 16.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(
                    title,
                    style = MaterialTheme.typography.titleLarge, modifier = Modifier.weight(1f),
                )
                TextButton(onClick = { close() }) { Text("Done") }
            }
            OutlinedTextField(
                value = query, onValueChange = { query = it }, modifier = Modifier.fillMaxWidth(),
                placeholder = { Text("Search apps") }, singleLine = true, leadingIcon = { Icon(Icons.Default.Search, null) },
            )
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.padding(vertical = 6.dp)) {
                FilterChip(system, { system = !system }, label = { Text("System apps") })
                if (chosen.isNotEmpty()) FilterChip(false, { chosen = emptySet() }, label = { Text("Clear (${chosen.size})") })
            }
        }
        LazyColumn(Modifier.fillMaxWidth().heightIn(max = 560.dp)) {
            items(shown, key = { it.pkg }) { app ->
                val on = app.pkg in chosen
                Row(
                    Modifier.fillMaxWidth().clickable { chosen = if (on) chosen - app.pkg else chosen + app.pkg }
                        .padding(horizontal = 16.dp, vertical = 8.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    AppIcon(app.pkg, 36.dp)
                    Spacer(Modifier.size(12.dp))
                    Column(Modifier.weight(1f)) {
                        Text(app.label, maxLines = 1, overflow = TextOverflow.Ellipsis)
                        Text(app.pkg, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant, maxLines = 1, overflow = TextOverflow.Ellipsis)
                    }
                    Checkbox(checked = on, onCheckedChange = null)
                }
            }
        }
    }
}
