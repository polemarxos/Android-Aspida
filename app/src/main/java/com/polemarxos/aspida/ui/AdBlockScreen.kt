package com.polemarxos.aspida.ui

import android.content.Intent
import android.net.ConnectivityManager
import android.provider.Settings
import androidx.compose.animation.AnimatedVisibility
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
import androidx.compose.material.icons.filled.Campaign
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.ExpandLess
import androidx.compose.material.icons.filled.ExpandMore
import androidx.compose.material.icons.filled.Share
import androidx.compose.material.icons.filled.TrackChanges
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material.icons.filled.WebAssetOff
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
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
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import com.polemarxos.aspida.engine.BlockList
import com.polemarxos.aspida.engine.Blocklists
import com.polemarxos.aspida.engine.Control
import com.polemarxos.aspida.engine.ListCategory
import com.polemarxos.aspida.engine.Native
import com.polemarxos.aspida.engine.Store
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import java.text.NumberFormat

private fun ListCategory.icon(): ImageVector = when (this) {
    ListCategory.ADS -> Icons.Default.Campaign
    ListCategory.TRACKERS -> Icons.Default.TrackChanges
    ListCategory.SOCIAL -> Icons.Default.Share
    ListCategory.ANNOYANCES -> Icons.Default.WebAssetOff
}

@Composable
fun AdBlockScreen() {
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    val total by Blocklists.total.collectAsState()
    val busy by Blocklists.busy.collectAsState()
    var errors by remember { mutableStateOf<List<String>>(emptyList()) }
    var privateDns by remember { mutableStateOf<String?>(null) }
    val adBlock = Store.adBlock

    LaunchedEffect(Unit) {
        while (true) {
            val cm = ctx.getSystemService(ConnectivityManager::class.java)
            val lp = cm.activeNetwork?.let { cm.getLinkProperties(it) }
            privateDns = lp?.takeIf { it.isPrivateDnsActive }?.privateDnsServerName
            delay(5000)
        }
    }

    fun reload() = scope.launch { Blocklists.apply(ctx) }

    /** After lists were switched on: fetch the new ones, then use them. */
    fun listsChanged() = scope.launch {
        errors = Blocklists.updateAll(ctx, onlyMissing = true)
    }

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
            SwitchRow("Ad blocking", "${NumberFormat.getIntegerInstance().format(total)} servers blocked by the chosen lists", adBlock) {
                Store.adBlock = it; Control.applyOptions()
            }
        }

        for (c in ListCategory.entries) CategoryCard(c, enabled = adBlock, onChanged = { listsChanged() })

        SectionCard("Lists") {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Button(onClick = { scope.launch { errors = Blocklists.updateAll(ctx) } }, enabled = !busy) { Text("Update lists now") }
                if (busy) {
                    Spacer(Modifier.size(12.dp))
                    CircularProgressIndicator(Modifier.size(24.dp))
                }
            }
            for (e in errors) Text(e, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall)
            SwitchRow("Update every week", null, Store.autoUpdateLists) { Store.autoUpdateLists = it }
            Text(
                "Aspida blocks whole servers by name, for every app. Browser lists also hide parts of pages; " +
                    "those rules can't apply here, so the counts show only the rules Aspida uses.",
                style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }

        SectionCard("HTTPS and QUIC") {
            SwitchRow(
                "Block HTTPS ad servers",
                "Also stops encrypted connections to listed servers, by the server name every HTTPS connection announces. Catches apps that look names up on their own.",
                Store.sniBlock, enabled = adBlock,
            ) { Store.sniBlock = it; Control.applyOptions() }
            SwitchRow(
                "Block QUIC",
                "Makes apps use normal HTTPS, where ad servers can be recognised. Recommended.",
                Store.blockQuic,
            ) { Store.blockQuic = it; Control.applyOptions() }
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
    }
}

@Composable
private fun CategoryCard(c: ListCategory, enabled: Boolean, onChanged: () -> Unit) {
    var open by rememberSaveable(c.name) { mutableStateOf(false) }
    val lists = Blocklists.inCategory(c)
    val on = lists.count { Blocklists.enabled(it) }
    SectionCard {
        Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.fillMaxWidth().clickable { open = !open }) {
            Icon(c.icon(), null, tint = if (on > 0 && enabled) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurfaceVariant)
            Spacer(Modifier.size(12.dp))
            Column(Modifier.weight(1f)) {
                Text(c.label, style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(
                        if (on == 0) "Off" else "$on of ${lists.size} lists",
                        style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    Icon(
                        if (open) Icons.Default.ExpandLess else Icons.Default.ExpandMore, if (open) "Hide the lists" else "Show the lists",
                        Modifier.size(20.dp), tint = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
            Switch(checked = on > 0, enabled = enabled, onCheckedChange = { Blocklists.setCategory(c, it); onChanged() })
        }
        Text(c.description, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        AnimatedVisibility(open) {
            Column {
                for (l in lists) {
                    HorizontalDivider(Modifier.padding(vertical = 6.dp), color = MaterialTheme.colorScheme.outlineVariant)
                    ListRow(l, enabled) { Store.setListEnabled(l.id, it); onChanged() }
                }
            }
        }
    }
}

@Composable
private fun ListRow(l: BlockList, enabled: Boolean, onChange: (Boolean) -> Unit) {
    val (time, count) = Store.listInfo(l.id)
    Row(verticalAlignment = Alignment.CenterVertically) {
        Column(Modifier.weight(1f).padding(start = 12.dp, end = 8.dp)) {
            Text(l.name, style = MaterialTheme.typography.bodyLarge)
            Text(l.description, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            val info = when {
                l.asset != null -> if (count > 0) "${NumberFormat.getIntegerInstance().format(count)} servers · comes with Aspida" else "Comes with Aspida"
                time > 0 -> "${NumberFormat.getIntegerInstance().format(count)} servers · updated ${timeAgo(time)}"
                else -> "Downloaded when switched on"
            }
            Text(info, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        Switch(checked = Blocklists.enabled(l), enabled = enabled, onCheckedChange = onChange)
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
