package com.polemarxos.aspida.ui

import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.collectIsPressedAsState
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.IntrinsicSize
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ArrowDropDown
import androidx.compose.material.icons.filled.Check
import androidx.compose.material.icons.filled.ErrorOutline
import androidx.compose.material.icons.filled.PowerSettingsNew
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material.icons.filled.Sync
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.Icon
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.scale
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import com.polemarxos.aspida.engine.HttpsFilter
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.polemarxos.aspida.engine.Apps
import com.polemarxos.aspida.engine.AspidaVpnService
import com.polemarxos.aspida.engine.Control
import com.polemarxos.aspida.engine.LogEntry
import com.polemarxos.aspida.engine.LogStore
import com.polemarxos.aspida.engine.StatsStore
import com.polemarxos.aspida.engine.Store
import com.polemarxos.aspida.engine.TunnelMode
import com.polemarxos.aspida.engine.Tunnel
import com.polemarxos.aspida.engine.VpnState

@Composable
fun HomeScreen(onStart: () -> Unit, onSettings: () -> Unit, onTab: (Tab) -> Unit) {
    val ctx = LocalContext.current
    val state by AspidaVpnService.state.collectAsState()
    val totals by LogStore.totals.collectAsState()
    val entries by LogStore.entries.collectAsState()
    val tick by Store.changes.collectAsState()
    val tunnelMode = tick.let { Store.tunnelMode }
    val configName = Store.activeConfig
    val hasConfigs = Store.configNames().isNotEmpty()
    val on = state is VpnState.On
    val busy = state is VpnState.Starting
    var checkUpdates by remember { mutableStateOf(false) }

    Column(
        Modifier.fillMaxSize().statusBarsPadding().verticalScroll(rememberScrollState()).padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp),
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text("Aspida", style = MaterialTheme.typography.headlineMedium, fontWeight = FontWeight.Bold, modifier = Modifier.weight(1f))
            IconButton(onClick = { checkUpdates = true }) { Icon(Icons.Default.Sync, "Check for updates") }
            IconButton(onClick = onSettings) { Icon(Icons.Default.Settings, "Settings") }
        }
        if (checkUpdates) UpdateAllDialog { checkUpdates = false }

        Box(Modifier.fillMaxWidth(), contentAlignment = Alignment.Center) {
            PowerShield(on = on, busy = busy) {
                if (on || busy) Control.stop(ctx) else onStart()
            }
        }
        Text(
            when (val s = state) {
                is VpnState.On -> if (s.tunnel != null) "Protected · through WireGuard" else "Protected"
                VpnState.Starting -> "Starting…"
                is VpnState.Failed -> "Not protected"
                VpnState.Off -> "Not protected · tap the shield"
            },
            Modifier.fillMaxWidth(),
            textAlign = TextAlign.Center,
            style = MaterialTheme.typography.titleMedium,
            color = if (on) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurfaceVariant,
        )
        (state as? VpnState.Failed)?.let { f ->
            Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.errorContainer)) {
                Row(Modifier.padding(14.dp), verticalAlignment = Alignment.CenterVertically) {
                    Icon(Icons.Default.ErrorOutline, null, tint = MaterialTheme.colorScheme.onErrorContainer)
                    Spacer(Modifier.size(10.dp))
                    Text(f.message, color = MaterialTheme.colorScheme.onErrorContainer)
                }
            }
        }

        // Battery saving (HyperOS especially) can stop Aspida in the background.
        var batteryFree by remember { mutableStateOf(true) }
        val lifecycle = androidx.lifecycle.compose.LocalLifecycleOwner.current
        DisposableEffect(lifecycle) {
            val pm = ctx.getSystemService(android.os.PowerManager::class.java)
            val check = {
                batteryFree = runCatching { pm.isIgnoringBatteryOptimizations(ctx.packageName) }.getOrDefault(true)
                // Allowed once is enough: some phones (Xiaomi) reset it after a restart, and
                // asking every time would only annoy. Settings still offers it.
                if (batteryFree) Store.batteryAllowedOnce = true
            }
            check()
            val obs = androidx.lifecycle.LifecycleEventObserver { _, e -> if (e == androidx.lifecycle.Lifecycle.Event.ON_RESUME) check() }
            lifecycle.lifecycle.addObserver(obs)
            onDispose { lifecycle.lifecycle.removeObserver(obs) }
        }
        val batteryDone = batteryFree || tick.let { Store.batteryAllowedOnce }
        val autostartDone = !isXiaomi() || tick.let { Store.autostartOpened }
        if (Store.enabled && !(batteryDone && autostartDone) && !tick.let { Store.batteryHintHidden }) {
            KeepRunningHint(
                batteryDone = batteryDone,
                autostart = isXiaomi(),
                autostartDone = autostartDone,
                onBattery = { askBatteryExemption(ctx) },
                onAutostart = {
                    Store.autostartOpened = true
                    openXiaomiAutostart(ctx)
                },
                onHide = { Store.batteryHintHidden = true },
            )
        }

        val https by HttpsFilter.state.collectAsState()
        LaunchedEffect(Unit) { kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) { HttpsFilter.refresh(ctx) } }
        if (Store.adBlock && Store.httpsFilter && !https.installed && !Store.httpsHintHidden && https.browsers.isNotEmpty()) {
            HttpsHint(onOpen = { onTab(Tab.ADS) }, onHide = { Store.httpsHintHidden = true })
        }

        SectionCard {
            SwitchRow(
                "WireGuard tunnel",
                when {
                    !hasConfigs -> "Add a server first"
                    tunnelMode == TunnelMode.AUTO -> "Auto · $configName"
                    tunnelMode == TunnelMode.ALWAYS -> "Always · $configName"
                    else -> "Off"
                },
                checked = tunnelMode != TunnelMode.OFF && hasConfigs,
                enabled = hasConfigs,
            ) {
                Store.tunnelMode = if (it) TunnelMode.ALWAYS else TunnelMode.OFF
                Control.applyOptions()
                Control.restartIfRunning(ctx)
            }
            val servers = Store.configNames()
            if (servers.size > 1) {
                var open by remember { mutableStateOf(false) }
                Box {
                    OutlinedButton(onClick = { open = true }, modifier = Modifier.fillMaxWidth()) {
                        Text("Server: $configName", Modifier.weight(1f), maxLines = 1, overflow = TextOverflow.Ellipsis)
                        Icon(Icons.Default.ArrowDropDown, "Choose a server")
                    }
                    DropdownMenu(expanded = open, onDismissRequest = { open = false }, containerColor = MaterialTheme.colorScheme.surfaceContainerHighest) {
                        for (n in servers) {
                            DropdownMenuItem(
                                text = { Text(n, fontWeight = if (n == configName) FontWeight.Bold else null) },
                                leadingIcon = { if (n == configName) Icon(Icons.Default.Check, null) },
                                onClick = { open = false; Control.switchServer(ctx, n) },
                            )
                        }
                    }
                }
            }
            TextButton(onClick = { onTab(Tab.VPN) }) { Text(if (hasConfigs) "VPN settings" else "Add a WireGuard server") }
            SwitchRow("Ad blocking", "In all apps and browsers", Store.adBlock) {
                Store.adBlock = it
                Control.applyOptions()
            }
            SwitchRow(
                "HTTPS ad blocking",
                "Also in encrypted connections",
                Store.sniBlock, enabled = Store.adBlock,
            ) { Store.sniBlock = it; Control.applyOptions() }
            SwitchRow(
                "Local Network Protection",
                if (Store.localProtection) "Local devices reachable only on trusted Wi-Fi" else "Local devices reachable on every network",
                Store.localProtection,
            ) {
                Store.localProtection = it
                currentSsid(ctx)?.let { name -> Tunnel.ssid = name }
                Control.restartIfRunning(ctx)
            }
            if (Store.localProtection && Store.trustedWifi.isNotEmpty() && Tunnel.onWifi && !hasBackgroundLocation(ctx)) {
                // Aspida works in the background, where Android hides the Wi-Fi name without this.
                Text(
                    "To know your trusted Wi-Fi in the background, Aspida needs Location set to \"Allow all the time\". Your location is not used.",
                    style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error,
                )
                TextButton(onClick = {
                    ctx.startActivity(
                        android.content.Intent(android.provider.Settings.ACTION_APPLICATION_DETAILS_SETTINGS, android.net.Uri.parse("package:${ctx.packageName}"))
                            .addFlags(android.content.Intent.FLAG_ACTIVITY_NEW_TASK),
                    )
                }) { Text("Open app permissions") }
            }
            TextButton(onClick = { Nav.showTrusted = true; onTab(Tab.VPN) }) { Text("Trusted networks") }
        }

        // Tiles in a row keep the same height when a label needs two lines.
        Row(Modifier.height(IntrinsicSize.Min), horizontalArrangement = Arrangement.spacedBy(12.dp)) {
            StatTile("Ads blocked", formatCount(totals.adsBlocked), Modifier.weight(1f).fillMaxHeight()) { onTab(Tab.LOG) }
            StatTile("Data saved (about)", formatBytes(totals.dataSaved), Modifier.weight(1f).fillMaxHeight()) { onTab(Tab.ADS) }
        }
        Row(Modifier.height(IntrinsicSize.Min), horizontalArrangement = Arrangement.spacedBy(12.dp)) {
            StatTile("Apps blocked", formatCount(totals.fwBlocked), Modifier.weight(1f).fillMaxHeight()) { onTab(Tab.LOG) }
            StatTile("DNS lookups", formatCount(totals.dns), Modifier.weight(1f).fillMaxHeight()) { onTab(Tab.LOG) }
        }
        StatTile("Data", "↑ ${formatBytes(totals.up)}\n↓ ${formatBytes(totals.down)}", Modifier.fillMaxWidth()) { onTab(Tab.APPS) }

        val since by StatsStore.since.collectAsState()
        if (since > 0) {
            Text(
                "Since ${java.text.DateFormat.getDateInstance(java.text.DateFormat.MEDIUM).format(java.util.Date(since))}",
                style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.fillMaxWidth(), textAlign = TextAlign.End,
            )
        }

        val blocked = entries.asSequence().filter { it.blocked }.take(6).toList()
        if (blocked.isNotEmpty()) {
            SectionCard("Recently blocked") {
                for (e in blocked) BlockedRow(e)
                TextButton(onClick = { onTab(Tab.LOG) }) { Text("Show the whole log") }
            }
        }
    }
}

@Composable
private fun PowerShield(on: Boolean, busy: Boolean, onClick: () -> Unit) {
    // 0 = off, 1 = on: colours slide between the two instead of jumping.
    val t by androidx.compose.animation.core.animateFloatAsState(
        if (on) 1f else 0f, tween(700, easing = androidx.compose.animation.core.FastOutSlowInEasing), label = "onOff",
    )
    val loop = rememberInfiniteTransition(label = "loop")
    // While starting: the ring breathes and a gold arc runs round it.
    val breathe by loop.animateFloat(1f, if (busy) 1.05f else 1f, infiniteRepeatable(tween(700), RepeatMode.Reverse), label = "breathe")
    val spin by loop.animateFloat(0f, 360f, infiniteRepeatable(tween(1100, easing = androidx.compose.animation.core.LinearEasing)), label = "spin")
    // Turned on: one wave goes out from the button.
    val wave = remember { androidx.compose.animation.core.Animatable(1f) }
    LaunchedEffect(on) {
        if (on) {
            wave.snapTo(0f)
            wave.animateTo(1f, tween(1000, easing = androidx.compose.animation.core.FastOutSlowInEasing))
        }
    }
    // A small press-in when tapped.
    val press = remember { androidx.compose.foundation.interaction.MutableInteractionSource() }
    val pressed by press.collectIsPressedAsState()
    val pressScale by androidx.compose.animation.core.animateFloatAsState(if (pressed) 0.93f else 1f, tween(120), label = "press")

    fun mix(a: Color, b: Color) = androidx.compose.ui.graphics.lerp(a, b, t)
    val ring = Brush.linearGradient(listOf(mix(Color(0xFF66748A), Color(0xFFF5C76A)), mix(Color(0xFF3A4658), Color(0xFFB07A26))))
    val field = Brush.radialGradient(listOf(mix(Color(0xFF2A3546), Color(0xFF3478BF)), mix(Color(0xFF182230), Color(0xFF12345F))))
    val gold = Color(0xFFF5C76A)
    Box(Modifier.size(240.dp), contentAlignment = Alignment.Center) {
        Canvas(Modifier.fillMaxSize()) {
            val r = 95.dp.toPx()
            if (wave.value < 1f) {
                drawCircle(gold.copy(alpha = 0.45f * (1f - wave.value)), r * (1f + 0.25f * wave.value), style = Stroke(width = 6.dp.toPx() * (1f - wave.value) + 1f))
            }
            if (busy) {
                drawCircle(gold.copy(alpha = 0.18f), r * 1.08f * breathe)
            }
        }
        Box(
            Modifier.size(190.dp).scale(breathe * pressScale).clip(CircleShape)
                .clickable(interactionSource = press, indication = null, onClick = onClick),
            contentAlignment = Alignment.Center,
        ) {
            Canvas(Modifier.fillMaxSize()) {
                val r = size.minDimension / 2
                drawCircle(ring, r)
                drawCircle(Color(0xFF2A1A06), r * 0.84f)
                drawCircle(field, r * 0.80f, center = Offset(size.width / 2, size.height / 2))
                drawCircle(Color.White.copy(alpha = 0.25f), r * 0.97f, style = Stroke(width = r * 0.02f))
                if (busy) {
                    val w = r * 0.08f
                    drawArc(
                        Color(0xFFFFE08A), spin, 80f, false,
                        topLeft = Offset(w / 2, w / 2), size = androidx.compose.ui.geometry.Size(size.width - w, size.height - w),
                        style = Stroke(width = w, cap = androidx.compose.ui.graphics.StrokeCap.Round),
                    )
                }
            }
            Icon(
                Icons.Default.PowerSettingsNew, if (on) "Turn off" else "Turn on",
                Modifier.size(72.dp).scale(1f + 0.08f * (1f - wave.value) * t),
                tint = mix(Color(0xFF8E9AAD), Color(0xFFFFE08A)),
            )
        }
    }
}

@Composable
private fun StatTile(label: String, value: String, modifier: Modifier, onClick: () -> Unit) {
    Column(
        modifier.clip(RoundedCornerShape(20.dp)).background(MaterialTheme.colorScheme.surfaceContainer)
            .clickable(onClick = onClick).padding(16.dp),
    ) {
        Text(
            value,
            // Two lines (data up and down) get a smaller size so the numbers don't break.
            style = if ('\n' in value) MaterialTheme.typography.titleMedium else MaterialTheme.typography.headlineSmall,
            fontWeight = FontWeight.Bold, color = MaterialTheme.colorScheme.primary, maxLines = if ('\n' in value) 2 else 1,
        )
        Spacer(Modifier.height(2.dp))
        Text(label, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
    }
}

@Composable
fun BlockedRow(e: LogEntry) {
    val pkg = Apps.forUid(e.uid).firstOrNull()?.pkg
    Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.fillMaxWidth()) {
        AppIcon(pkg, 32.dp)
        Spacer(Modifier.size(10.dp))
        Column(Modifier.weight(1f)) {
            Text(e.host.ifEmpty { "${e.addr}:${e.port}" }, maxLines = 1, overflow = TextOverflow.Ellipsis, style = MaterialTheme.typography.bodyMedium)
            Text(
                "${Apps.name(e.uid)} · ${LogEntry.reason(e.act)}", maxLines = 1, overflow = TextOverflow.Ellipsis,
                style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
        Text(timeAgo(e.time), style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
    }
}

/** Home: page filtering blocks many more ads in browsers, but needs a one-time setup. */
@Composable
private fun KeepRunningHint(
    batteryDone: Boolean,
    autostart: Boolean,
    autostartDone: Boolean,
    onBattery: () -> Unit,
    onAutostart: () -> Unit,
    onHide: () -> Unit,
) {
    val fg = MaterialTheme.colorScheme.onPrimaryContainer
    Card(
        Modifier.fillMaxWidth(),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.primaryContainer),
        shape = RoundedCornerShape(20.dp),
    ) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Text("Keep Aspida running", fontWeight = FontWeight.SemiBold, color = fg)
            Text(
                if (autostart) "Your phone can stop Aspida in the background or after a restart, and then you're not protected. Two steps:"
                else "Battery saving can stop Aspida in the background, and then you're not protected.",
                style = MaterialTheme.typography.bodySmall, color = fg,
            )
            KeepStep(if (autostart) "1. No battery limits" else "No battery limits", batteryDone, "Allow", onBattery)
            if (autostart) KeepStep("2. Autostart: find Aspida and turn it on", autostartDone, "Open", onAutostart)
            TextButton(onClick = onHide) { Text("Not now") }
        }
    }
}

@Composable
private fun KeepStep(text: String, done: Boolean, button: String, onClick: () -> Unit) {
    val fg = MaterialTheme.colorScheme.onPrimaryContainer
    Row(verticalAlignment = Alignment.CenterVertically) {
        Text(text, Modifier.weight(1f), style = MaterialTheme.typography.bodyMedium, color = fg)
        if (done) Text("Done ✓", style = MaterialTheme.typography.labelLarge, color = fg)
        else TextButton(onClick = onClick) { Text(button) }
    }
}

@Composable
private fun HttpsHint(onOpen: () -> Unit, onHide: () -> Unit) {
    Card(
        Modifier.fillMaxWidth().clickable(onClick = onOpen),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.primaryContainer),
        shape = RoundedCornerShape(20.dp),
    ) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Text("Block ads inside web pages too", fontWeight = FontWeight.SemiBold, color = MaterialTheme.colorScheme.onPrimaryContainer)
            Text(
                "Empty ad boxes, cookie pop-ups and video ads in browsers need one more step: installing Aspida's certificate. It takes a minute.",
                style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onPrimaryContainer,
            )
            Row {
                TextButton(onClick = onOpen) { Text("Set it up") }
                TextButton(onClick = onHide) { Text("Not now") }
            }
        }
    }
}
