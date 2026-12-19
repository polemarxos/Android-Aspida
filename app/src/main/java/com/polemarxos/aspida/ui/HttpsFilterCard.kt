package com.polemarxos.aspida.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Check
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.polemarxos.aspida.engine.Blocklists
import com.polemarxos.aspida.engine.HttpsFilter
import com.polemarxos.aspida.engine.Store
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/** Ad block tab: HTTPS filtering — ads, empty ad boxes and pop-ups inside pages. */
@Composable
fun HttpsFilterCard(enabled: Boolean) {
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    val st by HttpsFilter.state.collectAsState()
    var error by remember { mutableStateOf<String?>(null) }
    var editSites by remember { mutableStateOf(false) }
    var working by remember { mutableStateOf(false) }

    // The certificate is installed in Android's settings: notice it when the user comes back.
    LaunchedEffect(Unit) {
        while (true) {
            withContext(Dispatchers.IO) { HttpsFilter.refresh(ctx) }
            delay(3000)
        }
    }

    SectionCard("Ads inside web pages") {
        Text(
            "Removes ads, empty ad boxes, cookie pop-ups and many video ads inside pages. Works in browsers.",
            style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        val names = st.browsers.joinToString { it.label }.ifEmpty { "no browser found" }
        fun applyPages() {
            working = true
            scope.launch(Dispatchers.IO) {
                Blocklists.apply(ctx) // loads (or frees) the rules for inside pages
                HttpsFilter.apply(ctx)
                working = false
            }
        }
        SwitchRow(
            "HTTPS filtering",
            when {
                !Store.httpsFilter -> "Off: ads inside most sites stay"
                !st.installed -> "Most sites. Needs Aspida's certificate (2 steps below)"
                else -> "In $names"
            },
            Store.httpsFilter, enabled = enabled && !working,
        ) { on ->
            Store.httpsFilter = on
            applyPages()
        }

        if (Store.httpsFilter && !st.installed) {
            Step(1, "Save the certificate", st.certSaved) {
                OutlinedButton(onClick = {
                    scope.launch(Dispatchers.IO) { error = HttpsFilter.saveCertificate(ctx) }
                }) { Text(if (st.certSaved) "Save again" else "Save to Downloads") }
            }
            Step(2, "Install it", false) {
                if (st.olderInstalled) {
                    Text(
                        "An older Aspida certificate is on the phone, not the current one. Save the new one (step 1) and install it. " +
                            "You can remove the old one in Trusted credentials → User.",
                        style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error,
                    )
                }
                val word = HttpsFilter.searchWord()
                Text(
                    "Tap Open Settings, scroll down to \"More security settings\" → ${HttpsFilter.installPath()} → " +
                        "\"${word.replaceFirstChar { it.uppercase() }}\" → \"Install anyway\", and pick ${HttpsFilter.CERT_FILE_NAME} from Downloads.\n" +
                        "Quicker: search Settings for \"$word\" (copied when you tap the button).",
                    style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                Button(onClick = {
                    HttpsFilter.openInstallScreen(ctx)
                    runCatching {
                        ctx.getSystemService(android.content.ClipboardManager::class.java)
                            .setPrimaryClip(android.content.ClipData.newPlainText("search", word))
                    }
                }) { Text("Open Settings") }
            }
        } else if (st.installed) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Icon(Icons.Default.Check, null, tint = MaterialTheme.colorScheme.primary, modifier = Modifier.size(18.dp))
                Spacer(Modifier.width(6.dp))
                Text("Certificate installed", style = MaterialTheme.typography.bodySmall)
            }
        }
        error?.let { Text(it, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall) }

        if (Store.httpsFilter && st.browsers.any { HttpsFilter.isFirefoxBased(it.pkg) }) {
            Text(
                "Firefox needs one more step: Settings → About Firefox → tap the Firefox logo 5 times → go back → " +
                    "Secret settings → turn on \"Use third party CA certificates\".",
                style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
        if (st.untrusted.isNotEmpty() && Store.httpsFilter) {
            Row(verticalAlignment = Alignment.Top) {
                Icon(Icons.Default.Warning, null, tint = MaterialTheme.colorScheme.error, modifier = Modifier.size(18.dp))
                Spacer(Modifier.width(6.dp))
                Text(
                    "${st.untrusted.joinToString()} didn't accept the certificate, so its pages aren't filtered for now. " +
                        "If you just changed its setting, close it fully (swipe it away) and tap Try again.",
                    style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error,
                )
            }
            TextButton(onClick = { scope.launch(Dispatchers.IO) { HttpsFilter.apply(ctx) } }) { Text("Try again") }
        }

        Row(verticalAlignment = Alignment.CenterVertically) {
            Column(Modifier.weight(1f)) {
                Text("Sites never filtered", style = MaterialTheme.typography.bodyLarge)
                Text(
                    "Banks, payments and government sites are never filtered." +
                        if (Store.httpsExcluded.isNotEmpty()) " Yours: ${Store.httpsExcluded.size}." else "",
                    style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            TextButton(onClick = { editSites = true }) { Text("Edit") }
        }
    }

    if (editSites) {
        var text by remember { mutableStateOf(Store.httpsExcluded.joinToString("\n")) }
        AlertDialog(
            onDismissRequest = { editSites = false },
            title = { Text("Sites never filtered") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(
                        "One per line, like mybank.com. Use it if a site doesn't work with filtering.",
                        style = MaterialTheme.typography.bodySmall,
                    )
                    OutlinedTextField(text, { text = it }, Modifier.fillMaxWidth().heightIn(min = 120.dp))
                }
            },
            confirmButton = {
                TextButton(onClick = {
                    Store.httpsExcluded = text.lines().map { it.trim().lowercase().removePrefix("https://").removePrefix("http://").substringBefore('/') }
                        .filter { it.contains('.') }.distinct()
                    editSites = false
                    scope.launch(Dispatchers.IO) { HttpsFilter.apply(ctx) }
                }) { Text("Save") }
            },
            dismissButton = { TextButton(onClick = { editSites = false }) { Text("Cancel") } },
        )
    }
}

@Composable
private fun Step(n: Int, title: String, done: Boolean, content: @Composable () -> Unit) {
    Row(verticalAlignment = Alignment.Top) {
        Box(
            Modifier.size(24.dp).clip(CircleShape)
                .background(if (done) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.surfaceContainerHighest),
            contentAlignment = Alignment.Center,
        ) {
            if (done) Icon(Icons.Default.Check, null, tint = MaterialTheme.colorScheme.onPrimary, modifier = Modifier.size(16.dp))
            else Text("$n", style = MaterialTheme.typography.labelMedium)
        }
        Spacer(Modifier.width(10.dp))
        Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Text(title, style = MaterialTheme.typography.bodyLarge, fontWeight = FontWeight.Medium)
            content()
        }
    }
}
