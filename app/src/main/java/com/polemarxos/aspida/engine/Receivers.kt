package com.polemarxos.aspida.engine

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.launch

/** Turns protection back on after a restart or an app update, if it was on. */
class BootReceiver : BroadcastReceiver() {
    override fun onReceive(ctx: Context, intent: Intent) {
        Store.init(ctx)
        val boot = intent.action == Intent.ACTION_BOOT_COMPLETED
        // At start-up: protection goes on whenever "Start with the phone" is on.
        // After an app update: only if it was on before.
        if (if (boot) !Store.startOnBoot else !Store.enabled) return
        if (VpnService.prepare(ctx) != null) return // permission was taken away
        runCatching { Control.start(ctx) }
    }
}

/** Quick Settings tile: tap to turn protection on or off. */
class ToggleTile : TileService() {
    private var job: Job? = null

    override fun onStartListening() {
        job = CoroutineScope(Dispatchers.Main).launch {
            AspidaVpnService.state.collectLatest { update(it) }
        }
    }

    override fun onStopListening() {
        job?.cancel()
    }

    private fun update(st: VpnState) {
        val tile = qsTile ?: return
        tile.state = if (st is VpnState.On || st is VpnState.Starting) Tile.STATE_ACTIVE else Tile.STATE_INACTIVE
        tile.subtitle = when (st) {
            is VpnState.On -> if (st.tunnel != null) "WireGuard" else "On"
            VpnState.Starting -> "Starting"
            is VpnState.Failed -> "Error"
            VpnState.Off -> "Off"
        }
        tile.updateTile()
    }

    override fun onClick() {
        Store.init(this)
        val st = AspidaVpnService.state.value
        if (st is VpnState.On || st is VpnState.Starting) {
            Control.stop(this)
        } else if (VpnService.prepare(this) == null) {
            Control.start(this)
        } else {
            // The VPN permission has to be given in the app first.
            val i = Intent(this, com.polemarxos.aspida.MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            if (android.os.Build.VERSION.SDK_INT >= 34) {
                startActivityAndCollapse(
                    android.app.PendingIntent.getActivity(this, 0, i, android.app.PendingIntent.FLAG_IMMUTABLE),
                )
            } else {
                @Suppress("DEPRECATION", "StartActivityAndCollapseDeprecated")
                startActivityAndCollapse(i)
            }
        }
    }
}
