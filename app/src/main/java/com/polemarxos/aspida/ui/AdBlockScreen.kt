package com.polemarxos.aspida.ui

import android.content.Intent
import android.net.ConnectivityManager
import android.provider.Settings
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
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
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import com.polemarxos.aspida.engine.Blocklists
import com.polemarxos.aspida.engine.Control
import com.polemarxos.aspida.engine.DnsChoice
import com.polemarxos.aspida.engine.Native
import com.polemarxos.aspida.engine.Store
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

@Composable
fun AdBlockScreen() {
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    val tick by Store.changes.collectAsState()
    val total by Blocklists.total.collectAsState()
    val busy by Blocklists.busy.collectAsState()
    var errors by remember { mutableStateOf<List<String>>(emptyList()) }
    var privateDns by remember { mutableStateOf<String?>(null) }

    LaunchedEffect(Unit) {
        while (true) {
            val cm = ctx.getSystemService(ConnectivityManager::class.java)
            val lp = cm.activeNetwork?.let { cm.getLinkProperties(it) }
            privateDns = lp?.takeIf { it.isPrivateDnsActive }?.privateDnsServerName
            delay(5000)
        }
    }

    fun reload() = scope.launch { Blocklists.apply(ctx) }

    Column(
        Modifier.fillMaxSize().statusBarsPadding().verticalScroll(rememberScrollState()).padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp),
    ) {
        Text("Ad block", style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.Bold)

        privateDns?.let { name ->
            Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.errorContainer)) {
                Column(Modifier.padding(14.dp)) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Icon(Icons.Default.Warning, null, tint = MaterialTheme.colorScheme.onErrorContainer)
                        Spacer(Modifier.size(8.dp))
                        Text("Private DNS is set to $name", fontWeight = FontWeight.SemiBold, color = MaterialTheme.colorScheme.onErrorContainer)
                    }
                    Text(
                        "Android then sends name lookups encrypted around Aspida, so ads can only be blocked by their HTTPS server name. " +
                            "Set Private DNS to Off (Settings → Connections / Network → Private DNS).",
                        style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onErrorContainer,
                    )
                    TextButton(onClick = {
                        ctx.startActivity(Intent(Settings.ACTION_WIRELESS_SETTINGS).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
                    }) { Text("Open network settings") }
                }
            }
        }

        SectionCard {
            SwitchRow("Block ads and trackers", "$total names on the active lists", tick.let { Store.adBlock }) {
                Store.adBlock = it; Control.applyOptions()
            }
            SwitchRow(
                "Block HTTPS ad servers",
                "Also stops encrypted connections to listed servers, by the server name every HTTPS connection announces. Catches apps that look names up on their own.",
                Store.sniBlock, enabled = Store.adBlock,
            ) { Store.sniBlock = it; Control.applyOptions() }
            SwitchRow(
                "Block QUIC",
                "Makes apps use normal HTTPS, where ad servers can be recognised. Recommended.",
                Store.blockQuic,
            ) { Store.blockQuic = it; Control.applyOptions() }
        }

        SectionCard("Block lists") {
            for (l in Blocklists.all) {
                val (time, count) = Store.listInfo(l.id)
                Row(
                    Modifier.fillMaxWidth().clickable {
                        Store.setListEnabled(l.id, !Blocklists.enabled(l))
                        scope.launch {
                            if (Blocklists.enabled(l) && !Blocklists.file(ctx, l.id).exists()) Blocklists.download(ctx, l)?.let { errors = listOf(it) }
                            Blocklists.apply(ctx)
                        }
                    },
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Checkbox(checked = Blocklists.enabled(l), onCheckedChange = null)
                    Spacer(Modifier.size(8.dp))
                    Column(Modifier.weight(1f)) {
                        Text(l.name, style = MaterialTheme.typography.bodyLarge)
                        Text(l.description, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        if (time > 0) Text("$count entries · updated ${timeAgo(time)}", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                }
            }
            Row(verticalAlignment = Alignment.CenterVertically) {
                Button(onClick = { scope.launch { errors = Blocklists.updateAll(ctx) } }, enabled = !busy) { Text("Update lists now") }
                if (busy) {
                    Spacer(Modifier.size(12.dp))
                    CircularProgressIndicator(Modifier.size(24.dp))
                }
            }
            for (e in errors) Text(e, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall)
            SwitchRow("Update every week", null, Store.autoUpdateLists) { Store.autoUpdateLists = it }
        }

        DomainList(
            "My blocked domains", "Blocked with all their subdomains",
            Store.blockedDomains, onAdd = { Store.blockedDomains = Store.blockedDomains + it; reload() },
        ) { Store.blockedDomains = Store.blockedDomains - it; reload() }
        DomainList(
            "Always allowed", "Never blocked, even if a list has them (fixes a broken app or site)",
            Store.allowedDomains, onAdd = { Store.allowedDomains = Store.allowedDomains + it; reload() },
        ) { Store.allowedDomains = Store.allowedDomains - it; reload() }

        TestDomain()

        SectionCard("DNS server") {
            Text(
                "Lookups that pass the filter are sent on to this server" +
                    (if (Store.useTunnel) ", through the WireGuard tunnel." else "."),
                style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            for (c in DnsChoice.entries) {
                Row(
                    Modifier.fillMaxWidth().clickable { Store.dnsChoice = c; Control.applyOptions() },
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    RadioButton(selected = Store.dnsChoice == c, onClick = null)
                    Spacer(Modifier.size(8.dp))
                    Text(c.label + if (c == DnsChoice.TUNNEL) " (Cloudflare without a tunnel)" else "")
                }
            }
            if (Store.dnsChoice == DnsChoice.CUSTOM) {
                var text by rememberSaveable { mutableStateOf(Store.customDns) }
                OutlinedTextField(
                    value = text, onValueChange = { text = it },
                    label = { Text("IPv4 addresses, separated by commas") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Uri, imeAction = ImeAction.Done),
                    keyboardActions = KeyboardActions(onDone = { Store.customDns = text; Control.applyOptions() }),
                )
                TextButton(onClick = { Store.customDns = text; Control.applyOptions() }) { Text("Save") }
            }
        }
    }
}

@Composable
private fun DomainList(title: String, subtitle: String, items: List<String>, onAdd: (String) -> Unit, onRemove: (String) -> Unit) {
    var text by rememberSaveable(title) { mutableStateOf("") }
    fun add() {
        val d = text.trim().lowercase().removePrefix("https://").removePrefix("http://").substringBefore('/').trimEnd('.')
        if (d.contains('.')) onAdd(d)
        text = ""
    }
    SectionCard(title) {
        Text(subtitle, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        Row(verticalAlignment = Alignment.CenterVertically) {
            OutlinedTextField(
                value = text, onValueChange = { text = it }, modifier = Modifier.weight(1f),
                placeholder = { Text("example.com") }, singleLine = true,
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Uri, imeAction = ImeAction.Done),
                keyboardActions = KeyboardActions(onDone = { add() }),
            )
            IconButton(onClick = { add() }) { Icon(Icons.Default.Add, "Add") }
        }
        for (d in items) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(d, Modifier.weight(1f))
                IconButton(onClick = { onRemove(d) }) { Icon(Icons.Default.Close, "Remove $d") }
            }
        }
    }
}

@Composable
private fun TestDomain() {
    var text by rememberSaveable { mutableStateOf("") }
    var result by remember { mutableStateOf<String?>(null) }
    SectionCard("Test a domain") {
        Row(verticalAlignment = Alignment.CenterVertically) {
            OutlinedTextField(
                value = text, onValueChange = { text = it; result = null }, modifier = Modifier.weight(1f),
                placeholder = { Text("ads.example.com") }, singleLine = true,
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Uri),
            )
            TextButton(onClick = {
                val d = text.trim().lowercase()
                result = if (d.isEmpty() || !Native.available()) null
                else if (Native.isBlocked(d)) "$d is blocked" else "$d is not blocked"
            }) { Text("Check") }
        }
        result?.let { Text(it, fontWeight = FontWeight.SemiBold) }
    }
}
