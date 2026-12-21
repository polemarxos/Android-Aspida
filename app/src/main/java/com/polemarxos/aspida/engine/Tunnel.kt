package com.polemarxos.aspida.engine

/** Decides whether the WireGuard tunnel is used right now (always, never, or by network). */
object Tunnel {
    /** The current network, as last seen by the VPN service. */
    @Volatile var onWifi = true
    /** The Wi-Fi name, or null when unknown (no location permission, or not on Wi-Fi). */
    @Volatile var ssid: String? = null
    /** MTU of the real network (0: unknown); the engine fits tunnel packets into it. */
    @Volatile var pathMtu = 0
    /** The network didn't tell its MTU; [pathMtu] is a safe guess. */
    @Volatile var pathMtuGuessed = false
    /** Whether the real network has IPv6 (apps that skip the tunnel can use it only then). */
    @Volatile var networkIpv6 = false

    /** For the store screenshots only: a WireGuard status to show instead of the engine's. */
    @Volatile internal var demoStatus: String? = null

    /** Wi-Fi names come in quotes, or as "<unknown ssid>" when Android doesn't tell. */
    fun cleanSsid(raw: String?): String? =
        raw?.removeSurrounding("\"")?.takeIf { it.isNotBlank() && it != "<unknown ssid>" && it != "0x" }

    /** The tunnel should run on the current network (and a configuration is there). */
    fun wanted(): Boolean {
        if (Store.activeWg() == null) return false
        return when (Store.tunnelMode) {
            TunnelMode.OFF -> false
            TunnelMode.ALWAYS -> true
            // An unknown Wi-Fi counts as untrusted: better protected than not.
            TunnelMode.AUTO -> if (onWifi) ssid == null || ssid !in Store.trustedWifi else Store.autoOnMobile
        }
    }

    /**
     * Local devices may skip the tunnel now: Local Network Protection off (every network), or on
     * but this Wi-Fi is trusted.
     */
    fun localWanted(): Boolean =
        !Store.localProtection || (onWifi && ssid != null && ssid in Store.trustedWifi)

    /**
     * Aspida's screen is open: Android shows the Wi-Fi name to apps in front even without the
     * "all the time" location permission. If the name tells something new about local devices,
     * the VPN is rebuilt.
     */
    fun refreshFromScreen(ctx: android.content.Context, name: String?) {
        if (!Store.localProtection || !onWifi || name == null) return
        if (name != ssid) ssid = name
        val tunnelOn = (AspidaVpnService.state.value as? VpnState.On)?.tunnel != null
        if (tunnelOn && localWanted() != AspidaVpnService.localOpen) Control.restartIfRunning(ctx)
    }

    /** Why the tunnel is off now (for the VPN screen), or null when it's wanted. */
    fun reasonOff(): String? = when {
        Store.configNames().isEmpty() -> "No server yet: add one below"
        Store.activeWg() == null -> "The chosen server is not valid"
        Store.tunnelMode == TunnelMode.OFF -> "The tunnel is off"
        Store.tunnelMode == TunnelMode.AUTO && onWifi -> "Off on trusted Wi-Fi \"$ssid\""
        Store.tunnelMode == TunnelMode.AUTO -> "Off on mobile data"
        else -> null
    }
}
