package com.polemarxos.aspida.engine

import android.content.Context
import android.content.Intent
import android.net.VpnService
import org.json.JSONArray
import org.json.JSONObject

/** Hands the settings to the engine and starts / stops protection. */
object Control {
    fun applyOptions() {
        if (!Native.available()) return
        val tunnel = if (Tunnel.wanted()) Store.activeWg() else null
        val o = JSONObject()
            .put("log", Store.logEnabled)
            .put("adblock", Store.adBlock)
            .put("sni", Store.sniBlock)
            .put("blockQuic", false) // not needed: QUIC ads are blocked by name too
            .put("pathMtu", Tunnel.pathMtu)
            .put("netIpv6", Tunnel.networkIpv6)
            .put("dns", JSONArray(Store.upstreamDns(tunnel)))
            .put("blockDoh", true) // apps' own encrypted DNS: filtered browsers get Aspida's answers, other apps the normal DNS
            .put("https", Store.httpsFilter && HttpsFilter.ready)
            .put("browsers", JSONArray(HttpsFilter.browserIds))
            .put("tunAddrs", JSONArray(tunnel?.addresses ?: emptyList<String>()))
        Native.setOptions(o.toString())
    }

    fun applyRules() {
        if (!Native.available()) return
        val o = JSONObject()
        for ((uid, r) in Apps.uidRules(Store.rules())) {
            if (r.wifi || r.mobile) o.put(uid.toString(), JSONObject().put("w", r.wifi).put("m", r.mobile))
        }
        Native.setRules(o.toString())
    }

    /** Which apps go through the tunnel (split tunneling). */
    fun applyRoutes() {
        if (!Native.available()) return
        val picked = Store.splitApps
        val uids = Apps.apps.value.filter { it.pkg in picked }.map { it.uid }.distinct()
        val o = JSONObject().put("mode", Store.splitMode.ordinal).put("uids", JSONArray(uids))
        Native.setRoutes(o.toString())
    }

    /** Switches to another WireGuard server; the tunnel reconnects to it if it is in use. */
    fun switchServer(ctx: Context, name: String) {
        if (Store.activeConfig == name) return
        Store.activeConfig = name
        applyOptions()
        if (Store.tunnelEnabled) restartIfRunning(ctx)
    }

    /** Needs the user's OK to become the VPN app: the intent to show, or null when already allowed. */
    fun permissionIntent(ctx: Context): Intent? = VpnService.prepare(ctx)

    fun start(ctx: Context) {
        Store.enabled = true
        val i = Intent(ctx, AspidaVpnService::class.java).setAction(AspidaVpnService.ACTION_START)
        ctx.startForegroundService(i)
    }

    fun stop(ctx: Context) {
        Store.enabled = false
        val i = Intent(ctx, AspidaVpnService::class.java).setAction(AspidaVpnService.ACTION_STOP)
        ctx.startService(i)
    }

    /** Rebuilds the VPN (needed when the tunnel or the apps that skip the VPN change). */
    fun restartIfRunning(ctx: Context) {
        if (AspidaVpnService.state.value !is VpnState.Off) start(ctx)
    }
}
