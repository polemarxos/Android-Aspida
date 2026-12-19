package com.polemarxos.aspida

import android.Manifest
import android.app.Activity
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import com.polemarxos.aspida.engine.Control
import com.polemarxos.aspida.engine.LogStore
import com.polemarxos.aspida.engine.StatsStore
import kotlinx.coroutines.launch
import com.polemarxos.aspida.engine.Store
import com.polemarxos.aspida.ui.AspidaTheme
import com.polemarxos.aspida.ui.MainScreen
import com.polemarxos.aspida.ui.Tab
import com.polemarxos.aspida.ui.VpnHost

class MainActivity : ComponentActivity(), VpnHost {
    /** The tab to show (set when a .conf file is opened with the app). */
    val tab = mutableStateOf(Tab.HOME)

    /** A WireGuard configuration handed to the app, waiting to be named and saved. */
    override val pendingImport = mutableStateOf<String?>(null)

    private val vpnPermission = registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { r ->
        if (r.resultCode == Activity.RESULT_OK) Control.start(this)
        else Toast.makeText(this, "Aspida needs the VPN permission to protect the phone", Toast.LENGTH_LONG).show()
    }

    // The notification question comes first, then the VPN question (two system dialogs at once can get lost).
    private val notifPermission = registerForActivityResult(ActivityResultContracts.RequestPermission()) { askVpn() }

    override fun onCreate(savedInstanceState: Bundle?) {
        enableEdgeToEdge()
        super.onCreate(savedInstanceState)
        handleIntent(intent)
        setContent {
            val tick by Store.changes.collectAsState()
            AspidaTheme(mode = tick.let { Store.theme }) {
                MainScreen(this)
            }
        }
    }

    override fun onStart() {
        super.onStart()
        LogStore.uiVisible = true
        App.scope.launch { LogStore.poll() }
    }

    override fun onResume() {
        super.onResume()
        // Back from Android's settings: if the screen closed at once, try the next one.
        com.polemarxos.aspida.engine.HttpsFilter.onResumed(this)
    }

    override fun onStop() {
        LogStore.uiVisible = false
        App.scope.launch { StatsStore.save(this@MainActivity, 60_000) }
        super.onStop()
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        handleIntent(intent)
    }

    /** Turns protection on, asking for the VPN (and notification) permission first if needed. */
    override fun requestStart() {
        if (Build.VERSION.SDK_INT >= 33 &&
            checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED &&
            !notifAsked
        ) {
            notifAsked = true
            notifPermission.launch(Manifest.permission.POST_NOTIFICATIONS)
            return
        }
        askVpn()
    }

    private var notifAsked = false

    private fun askVpn() {
        val ask = Control.permissionIntent(this)
        if (ask != null) {
            try {
                vpnPermission.launch(ask)
            } catch (_: Exception) {
                Toast.makeText(this, "This phone does not allow VPN apps", Toast.LENGTH_LONG).show()
            }
        } else {
            Control.start(this)
        }
    }

    private fun handleIntent(intent: Intent?) {
        intent ?: return
        val text = when (intent.action) {
            Intent.ACTION_VIEW -> intent.data?.let { readUri(it) }
            Intent.ACTION_SEND -> intent.getStringExtra(Intent.EXTRA_TEXT)
                ?: (if (Build.VERSION.SDK_INT >= 33) intent.getParcelableExtra(Intent.EXTRA_STREAM, Uri::class.java)
                else @Suppress("DEPRECATION") intent.getParcelableExtra(Intent.EXTRA_STREAM))?.let { readUri(it) }
            else -> null
        }
        if (text != null && text.contains("[Interface]", ignoreCase = true)) {
            pendingImport.value = text
            tab.value = Tab.VPN
        }
    }

    override fun readUri(uri: Uri): String? = try {
        contentResolver.openInputStream(uri)?.use { s ->
            // A configuration is a few hundred bytes; read at most 256 KB (readNBytes needs Android 13).
            val out = java.io.ByteArrayOutputStream()
            val buf = ByteArray(8192)
            while (out.size() < 256 * 1024) {
                val n = s.read(buf)
                if (n < 0) break
                out.write(buf, 0, n)
            }
            out.toString(Charsets.UTF_8.name())
        }
    } catch (_: Exception) {
        null
    }

    /** A file name for a picked configuration ("mullvad-se1.conf" → "mullvad-se1"). */
    override fun displayName(uri: Uri): String {
        var name: String? = null
        try {
            contentResolver.query(uri, arrayOf(android.provider.OpenableColumns.DISPLAY_NAME), null, null, null)?.use { c ->
                if (c.moveToFirst()) name = c.getString(0)
            }
        } catch (_: Exception) {
        }
        return (name ?: uri.lastPathSegment ?: "tunnel").substringAfterLast('/').removeSuffix(".conf")
    }
}
