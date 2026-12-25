package com.polemarxos.aspida.engine

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.Build
import android.os.PowerManager
import android.provider.Settings
import com.polemarxos.aspida.BuildConfig
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/**
 * The debug log (Settings → About): settings, network and the engine's timings in one text the
 * user can copy and send. No keys, no Wi-Fi name and no list of visited sites.
 */
object DebugInfo {
    fun collect(ctx: Context): String = buildString {
        val time = SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.US)
        appendLine("Aspida debug log — ${time.format(Date())}")
        appendLine("App ${BuildConfig.VERSION_NAME} (${BuildConfig.VERSION_CODE}), Android ${Build.VERSION.RELEASE} (SDK ${Build.VERSION.SDK_INT}), ${Build.MANUFACTURER} ${Build.MODEL}")
        appendLine()

        appendLine("[Protection]")
        appendLine("state: ${AspidaVpnService.state.value}")
        appendLine("protection on: ${Store.enabled}, start with phone: ${Store.startOnBoot}")
        val started = AspidaVpnService.debugLastStart
        appendLine("VPN built ${AspidaVpnService.debugStarts}x (network changes: ${AspidaVpnService.debugNetworkRestarts}), last at ${if (started > 0) time.format(Date(started)) else "-"}")
        appendLine("VPN MTU: ${AspidaVpnService.debugMtu}, network MTU: ${if (Tunnel.pathMtuGuessed) "unknown (${Tunnel.pathMtu} assumed)" else Tunnel.pathMtu.takeIf { it > 0 } ?: "unknown"}, IPv6 used: ${AspidaVpnService.debugIpv6}, network has IPv6: ${AspidaVpnService.debugNetworkIpv6}")
        val battery = runCatching { ctx.getSystemService(PowerManager::class.java).isIgnoringBatteryOptimizations(ctx.packageName) }.getOrNull()
        appendLine("battery restriction off: $battery")
        appendLine()

        appendLine("[Settings]")
        appendLine("ad block: ${Store.adBlock}, HTTPS ad servers: ${Store.sniBlock}, log: ${Store.logEnabled}")
        appendLine("DNS: ${Store.dnsChoice.label}, servers used: ${Store.upstreamDns(if (Tunnel.wanted()) Store.activeWg() else null)}")
        appendLine("lists: ${Blocklists.total.value} blocked servers")
        val hs = HttpsFilter.state.value
        appendLine("Settings screen opened for the certificate: ${HttpsFilter.lastScreen ?: "-"}")
        appendLine("certificates: ${HttpsFilter.certReport(ctx)}, installed check now: ${HttpsFilter.certInstalled(ctx)}")
        appendLine("Local Network Protection: ${Store.localProtection}, trusted Wi-Fi: ${Store.trustedWifi.size}, local devices open now: ${AspidaVpnService.localOpen}, Wi-Fi name seen: ${Tunnel.ssid?.let { if (it in Store.trustedWifi) "a trusted one" else "not trusted" } ?: "unknown"}, location: ${when { ctx.checkSelfPermission(android.Manifest.permission.ACCESS_BACKGROUND_LOCATION) == android.content.pm.PackageManager.PERMISSION_GRANTED -> "all the time"; ctx.checkSelfPermission(android.Manifest.permission.ACCESS_FINE_LOCATION) == android.content.pm.PackageManager.PERMISSION_GRANTED -> "only while open"; else -> "not allowed" }}")
        appendLine("HTTPS filtering: ${Store.httpsFilter}, certificate installed: ${hs.installed}, browsers: ${hs.browsers.joinToString { it.label }}" +
            (if (hs.untrusted.isNotEmpty()) ", not trusted by: ${hs.untrusted.joinToString()}" else "") +
            ", own sites never filtered: ${Store.httpsExcluded.size}")
        val rules = Store.rules().values
        appendLine("app rules: ${rules.count { it.wifi || it.mobile }} blocked, ${rules.count { it.bypass }} skip Aspida completely, block new apps: ${Store.blockNewApps}")
        appendLine()

        appendLine("[Tunnel]")
        appendLine("mode: ${Store.tunnelMode}, wanted now: ${Tunnel.wanted()}${Tunnel.reasonOff()?.let { " ($it)" } ?: ""}")
        appendLine("servers saved: ${Store.configNames().size}, split: ${Store.splitMode.label} (${Store.splitApps.size} apps)")
        Store.activeWg()?.let { wg ->
            val host = wg.peers.firstOrNull()?.endpoint?.let { WgConfig.splitEndpoint(it).first }
            appendLine("server: IPv4 ${wg.hasIpv4}, IPv6 ${wg.hasIpv6}, MTU ${wg.mtu ?: "not set (1280 used)"}, DNS ${wg.dnsServers}, endpoint ${host ?: "-"}, keepalive ${wg.peers.firstOrNull()?.keepalive ?: "-"}")
        }
        if (Native.available()) runCatching {
            val st = org.json.JSONObject(Native.wgStatus())
            if (st.optBoolean("tunnel")) {
                val hs = st.optLong("handshake")
                val age = if (hs > 0) "${System.currentTimeMillis() / 1000 - hs} s ago" else "none yet"
                appendLine("WireGuard now: last handshake $age, received ${st.optLong("rx") / 1024} KB, sent ${st.optLong("tx") / 1024} KB${st.optString("error").takeIf { it.isNotEmpty() }?.let { ", error: $it" } ?: ""}")
            }
        }
        appendLine()

        appendLine("[VPN history]")
        AspidaVpnService.debugHistory().ifEmpty { listOf("-") }.forEach { appendLine(it) }
        appendLine()

        appendLine("[WireGuard drops]")
        WgDrops.lines().ifEmpty { listOf("-") }.forEach { appendLine(it) }
        appendLine()

        appendLine("[Network]")
        appendLine(network(ctx))
        val privateDns = runCatching {
            val mode = Settings.Global.getString(ctx.contentResolver, "private_dns_mode")
            val host = Settings.Global.getString(ctx.contentResolver, "private_dns_specifier")
            if (mode == "hostname") "$mode ($host)" else mode
        }.getOrNull()
        appendLine("Private DNS: ${privateDns ?: "unknown"}")
        appendLine("main network (Android): ${runCatching { ctx.getSystemService(ConnectivityManager::class.java).activeNetwork }.getOrNull() ?: "none"}")
        appendLine("main network (Aspida follows): ${AspidaVpnService.debugCallbackNetwork}")
        allNetworks(ctx).forEach { appendLine(it) }
        appendLine()

        appendLine("[Engine]")
        appendLine(if (Native.available()) Native.diagnostics() else "not loaded")
    }

    /** Every network the phone has right now, with Android's own "has internet" check. */
    @Suppress("DEPRECATION")
    private fun allNetworks(ctx: Context): List<String> {
        val cm = ctx.getSystemService(ConnectivityManager::class.java)
        return runCatching {
            cm.allNetworks.mapNotNull { n ->
                val c = cm.getNetworkCapabilities(n) ?: return@mapNotNull null
                val type = when {
                    c.hasTransport(NetworkCapabilities.TRANSPORT_VPN) -> "VPN"
                    c.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> "Wi-Fi"
                    c.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> "mobile data"
                    else -> "other"
                }
                "  network $n: $type, internet: ${c.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)}, " +
                    "working (checked by Android): ${c.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)}, " +
                    "sign-in page: ${c.hasCapability(NetworkCapabilities.NET_CAPABILITY_CAPTIVE_PORTAL)}"
            }
        }.getOrDefault(emptyList())
    }

    private fun network(ctx: Context): String {
        val cm = ctx.getSystemService(ConnectivityManager::class.java)
        // Aspida itself is outside its VPN, so this is the real network.
        val net = cm.activeNetwork ?: return "no network"
        val caps = cm.getNetworkCapabilities(net)
        val lp = cm.getLinkProperties(net)
        val type = when {
            caps == null -> "unknown"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> "Wi-Fi"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> "mobile data"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> "ethernet"
            else -> "other"
        }
        val validated = caps?.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)
        val down = caps?.linkDownstreamBandwidthKbps
        val dns = lp?.dnsServers?.joinToString { it.hostAddress ?: "" }
        val v4 = lp?.linkAddresses?.any { it.address is java.net.Inet4Address }
        return "type: $type, working: $validated, IPv4: $v4, IPv6: ${hasIpv6(lp)}, speed estimate: ${down?.let { "${it / 1000} Mbit/s" }}, " +
            "network DNS: $dns, interface MTU: ${lp?.mtu?.takeIf { it > 0 } ?: "default"}"
    }
}
