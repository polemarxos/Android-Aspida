package com.polemarxos.aspida.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.ErrorOutline
import androidx.compose.material.icons.filled.NewReleases
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import kotlinx.coroutines.launch
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import com.polemarxos.aspida.BuildConfig
import com.polemarxos.aspida.engine.Blocklists
import com.polemarxos.aspida.update.Updater

/** One line of the "check for updates" dialog. */
sealed interface CheckLine {
    data object Working : CheckLine
    data class Done(val text: String) : CheckLine
    data class Found(val text: String) : CheckLine
    data class Failed(val text: String) : CheckLine
}

/** The checks keep running when the dialog is closed. */
object UpdateCheck {
    private val scope = kotlinx.coroutines.CoroutineScope(kotlinx.coroutines.SupervisorJob() + kotlinx.coroutines.Dispatchers.Main)
    val app = kotlinx.coroutines.flow.MutableStateFlow<CheckLine>(CheckLine.Working)
    val lists = kotlinx.coroutines.flow.MutableStateFlow<CheckLine>(CheckLine.Working)
    val update = kotlinx.coroutines.flow.MutableStateFlow<Updater.Update?>(null)
    private var job: kotlinx.coroutines.Job? = null

    /** Screenshot tests: show the values as they are, check nothing. */
    internal var showDemo = false

    fun start(ctx: android.content.Context) {
        if (showDemo || job?.isActive == true) return
        val appCtx = ctx.applicationContext
        app.value = CheckLine.Working
        lists.value = CheckLine.Working
        job = scope.launch {
            val a = launch {
                app.value = try {
                    val u = Updater.check()
                    update.value = u
                    if (u == null) CheckLine.Done("Aspida ${BuildConfig.VERSION_NAME} is the newest version")
                    else CheckLine.Found("Aspida ${u.version} is available")
                } catch (e: Exception) {
                    CheckLine.Failed("Aspida: could not check (${e.message ?: "no internet?"})")
                }
            }
            val l = launch {
                lists.value = try {
                    val errors = Blocklists.updateAll(appCtx)
                    if (errors.isEmpty()) CheckLine.Done("Block lists are up to date")
                    else CheckLine.Failed("Some block lists could not be updated:\n" + errors.joinToString("\n"))
                } catch (e: Exception) {
                    CheckLine.Failed("Block lists: ${e.message}")
                }
            }
            a.join()
            l.join()
        }
    }
}

/**
 * The update button at the top right: checks Aspida itself and updates the block lists, both at
 * once. A newer Aspida opens the usual update dialog.
 */
@Composable
fun UpdateAllDialog(onDismiss: () -> Unit) {
    val ctx = LocalContext.current
    val app by UpdateCheck.app.collectAsState()
    val lists by UpdateCheck.lists.collectAsState()
    val update by UpdateCheck.update.collectAsState()
    var showUpdate by remember { mutableStateOf(false) }
    LaunchedEffect(Unit) { UpdateCheck.start(ctx) }

    if (showUpdate) {
        update?.let { UpdateDialog(it) { showUpdate = false; onDismiss() } }
        return
    }
    val working = app is CheckLine.Working || lists is CheckLine.Working
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(if (working) "Checking for updates…" else "Updates") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(14.dp)) {
                Line(app, "Checking Aspida…")
                Line(lists, "Updating block lists…")
            }
        },
        confirmButton = {
            if (update != null) TextButton(onClick = { showUpdate = true }) { Text("Update Aspida") }
            else TextButton(onClick = onDismiss) { Text(if (working) "Close (keeps going)" else "OK") }
        },
        dismissButton = {
            if (update != null) TextButton(onClick = onDismiss) { Text("Later") }
        },
    )
}

@Composable
private fun Line(line: CheckLine, working: String) {
    Row(verticalAlignment = Alignment.Top) {
        when (line) {
            CheckLine.Working -> CircularProgressIndicator(Modifier.size(20.dp), strokeWidth = 2.dp)
            is CheckLine.Done -> Icon(Icons.Default.CheckCircle, null, Modifier.size(20.dp), tint = MaterialTheme.colorScheme.primary)
            is CheckLine.Found -> Icon(Icons.Default.NewReleases, null, Modifier.size(20.dp), tint = MaterialTheme.colorScheme.tertiary)
            is CheckLine.Failed -> Icon(Icons.Default.ErrorOutline, null, Modifier.size(20.dp), tint = MaterialTheme.colorScheme.error)
        }
        Spacer(Modifier.width(10.dp))
        Text(
            when (line) {
                CheckLine.Working -> working
                is CheckLine.Done -> line.text
                is CheckLine.Found -> line.text
                is CheckLine.Failed -> line.text
            },
            style = MaterialTheme.typography.bodyMedium,
        )
    }
}
