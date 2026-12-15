package com.polemarxos.aspida.engine

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.net.wifi.WifiInfo
import android.net.wifi.WifiManager
import android.os.Build
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import androidx.core.content.ContextCompat
import com.polemarxos.aspida.MainActivity
import com.polemarxos.aspida.R
import com.polemarxos.aspida.ui.formatBytes
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import java.net.InetAddress
import java.net.UnknownHostException

sealed class VpnState {
    data object Off : VpnState()
    data object Starting : VpnState()
    /** [tunnel]: the WireGuard configuration in use, or null without a tunnel. */
    data class On(val tunnel: String?) : VpnState()
    data class Failed(val message: String) : VpnState()
}

/** The VPN: every app's traffic comes through the engine, which filters it and sends it on. */
class AspidaVpnService : VpnService() {
    companion object {
        const val ACTION_START = "com.polemarxos.aspida.START"
        const val ACTION_STOP = "com.polemarxos.aspida.STOP"
        const val CHANNEL = "status"
        private const val NOTIF_ID = 1

        private val _state = MutableStateFlow<VpnState>(VpnState.Off)
        val state: StateFlow<VpnState> = _state

        /** For the store screenshots only. */
        internal fun showDemo(s: VpnState) {
            _state.value = s
        }

        /** For the debug log. */
        @Volatile var debugStarts = 0
        @Volatile var debugNetworkRestarts = 0
        @Volatile var debugLastStart = 0L
        @Volatile var debugMtu = 0
        @Volatile var debugIpv6 = false
        @Volatile var debugNetworkIpv6 = false
        @Volatile var debugCallbackNetwork = "-"
        private val history = ArrayDeque<String>()

        /** The last times the VPN was built and why, newest last. */
        fun debugHistory(): List<String> = synchronized(history) { history.toList() }

        internal fun note(what: String) = synchronized(history) {
            history.addLast(java.text.SimpleDateFormat("HH:mm:ss", java.util.Locale.US).format(java.util.Date()) + " " + what)
            while (history.size > 20) history.removeFirst()
        }

        fun createChannel(ctx: Context) {
            val ch = NotificationChannel(CHANNEL, "Protection status", NotificationManager.IMPORTANCE_LOW)
            ch.setShowBadge(false)
            ctx.getSystemService(NotificationManager::class.java).createNotificationChannel(ch)
        }
    }

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
    private val startLock = Mutex()
    private var pollJob: Job? = null
    private var netCallback: ConnectivityManager.NetworkCallback? = null
    private var pkgReceiver: BroadcastReceiver? = null
    private var shutdownReceiver: BroadcastReceiver? = null
    private var mtu = 1500

    override fun onCreate() {
        super.onCreate()
        Native.cm = getSystemService(ConnectivityManager::class.java)
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            Store.enabled = false
            shutdown()
            return START_NOT_STICKY
        }
        // Started by us, by "Always-on VPN" or after being killed: (re)build the VPN.
        Store.enabled = true
        goForeground(notification("Starting…", null))
        note(if (intent == null) "started again by Android" else "started (turned on or a setting changed)")
        scope.launch { startLock.withLock { startVpn() } }
        return START_STICKY
    }

    private suspend fun startVpn() {
        if (_state.value !is VpnState.On) _state.value = VpnState.Starting
        try {
            if (!Native.available()) throw IllegalStateException("The network engine could not be loaded")
            StatsStore.restore(this)
            if (Apps.apps.value.isEmpty()) Apps.load(this)
            readNetworkNow()
            Control.applyOptions()
            Control.applyRules()
            Control.applyRoutes()
            if (Blocklists.total.value == 0) Blocklists.apply(this)

            val tunnelName = Store.activeConfig
            val tunnel = if (Tunnel.wanted()) Store.activeWg() else null
            val uapi = if (tunnel != null) withContext(Dispatchers.IO) {
                tunnel.toUapi { host -> resolveServer(host) }
            } else ""

            val b = Builder()
                .setSession("Aspida")
                .setConfigureIntent(mainIntent())
            if (tunnel != null) {
                for (a in tunnel.addresses) {
                    val (ip, prefix) = WgConfig.parseCidr(a)!!
                    b.addAddress(ip, prefix)
                }
                mtu = tunnel.mtu ?: 1280
            } else {
                b.addAddress("10.111.222.1", 24)
                b.addAddress("fd00:a5:1d::1", 64)
                mtu = 1500
            }
            b.setMtu(mtu)
            // Everything comes in; what may not pass is dropped (with a tunnel: that is the kill switch).
            b.addRoute("0.0.0.0", 0)
            b.addRoute("::", 0)
            b.addDnsServer("10.111.222.3")
            // Aspida's own connections (WireGuard, list downloads) go straight to the network.
            b.addDisallowedApplication(packageName)
            for ((pkg, rule) in Store.rules()) {
                if (rule.bypass) try {
                    b.addDisallowedApplication(pkg)
                } catch (_: PackageManager.NameNotFoundException) {
                }
            }
            b.setMetered(false)
            b.setBlocking(false)

            val pfd = b.establish() ?: throw IllegalStateException("Aspida is no longer allowed to be the VPN; start it again")
            val fd = pfd.detachFd()
            // IPv6 only where it can really be used: otherwise apps would try it first and wait.
            val ipv6 = tunnel?.hasIpv6 ?: networkIpv6
            debugStarts++
            debugLastStart = System.currentTimeMillis()
            debugMtu = mtu
            debugIpv6 = ipv6
            val err = Native.start(fd, mtu, uapi, ipv6)
            if (err.isNotEmpty()) throw IllegalStateException(err)

            _state.value = VpnState.On(if (tunnel != null) tunnelName else null)
            watchNetwork()
            watchPackages()
            startPolling()
            scope.launch { Blocklists.refreshIfOld(this@AspidaVpnService) }
        } catch (e: Exception) {
            _state.value = VpnState.Failed(e.message ?: e.javaClass.simpleName)
            stopEngine()
            ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_REMOVE)
            stopSelf()
        }
    }

    /**
     * The server's address. Right after the phone starts the internet may not be up yet:
     * try again for about a minute before giving up.
     */
    private fun resolveServer(host: String): String {
        repeat(12) { attempt ->
            try {
                return InetAddress.getByName(host).hostAddress!!
            } catch (_: UnknownHostException) {
                if (attempt < 11) Thread.sleep(5000)
            }
        }
        throw IllegalStateException("Cannot find the WireGuard server \"$host\" (no internet?)")
    }

    private fun startPolling() {
        if (pollJob?.isActive == true) return
        pollJob = scope.launch {
            var lastNotif = 0L
            while (isActive) {
                LogStore.poll()
                StatsStore.save(this@AspidaVpnService)
                val now = System.currentTimeMillis()
                if (now - lastNotif >= 10_000) {
                    lastNotif = now
                    updateNotification()
                }
                delay(if (LogStore.uiVisible) 1000 else 5000)
            }
        }
    }

    private fun watchNetwork() {
        if (netCallback != null) return
        val cm = getSystemService(ConnectivityManager::class.java)
        fun changed(network: Network, caps: NetworkCapabilities) {
            // Android sometimes reports Aspida's own VPN here (with the real network's type on
            // it). Following that would make the VPN its own way out: ignore it.
            if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) return
            val wifi = caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) ||
                caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)
            Native.setWifi(wifi)
            Tunnel.onWifi = wifi
            // Some updates come without the Wi-Fi name: keep the one we know for this network,
            // or automatic mode would switch the tunnel on and off.
            val name = if (!wifi) null else Tunnel.cleanSsid((caps.transportInfo as? WifiInfo)?.ssid) ?: legacySsid()
            Tunnel.ssid = if (wifi && name == null && network == underlying) Tunnel.ssid else name
            releaseMobileRequest()
            debugCallbackNetwork = "$network (${if (wifi) "Wi-Fi" else if (caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)) "mobile data" else "other"}, working: ${caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)})"
            if (network != underlying) note("network: now ${if (wifi) "Wi-Fi" else if (caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)) "mobile data" else "other"}")
            if (networkSwitch.update(network.networkHandle)) {
                // Moved to another network: rebuild the VPN so nothing stays tied to the old one
                // (the WireGuard server's address is looked up again, all apps reconnect at once).
                setUnderlyingNetworks(arrayOf(network))
                restartForNewNetwork()
            } else if (underlying != network) {
                setUnderlyingNetworks(arrayOf(network))
                checkTunnelChoice()
            }
            underlying = network
        }
        // This callback only reports the default (real) network, so its details are the ones to use.
        fun linkChanged(network: Network, lp: LinkProperties) {
            if (cm.getNetworkCapabilities(network)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) != false) return
            val v6 = hasIpv6(lp)
            if (lp.mtu == Tunnel.pathMtu && v6 == Tunnel.networkIpv6) return
            Tunnel.pathMtu = lp.mtu
            Tunnel.networkIpv6 = v6
            Control.applyOptions()
        }
        // From Android 12 the Wi-Fi name comes only to callbacks asking for location info.
        val cb = if (Build.VERSION.SDK_INT >= 31) {
            object : ConnectivityManager.NetworkCallback(ConnectivityManager.NetworkCallback.FLAG_INCLUDE_LOCATION_INFO) {
                override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) = changed(network, caps)
                override fun onLinkPropertiesChanged(network: Network, lp: LinkProperties) = linkChanged(network, lp)
                override fun onLost(network: Network) = lost(network)
            }
        } else {
            object : ConnectivityManager.NetworkCallback() {
                override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) = changed(network, caps)
                override fun onLinkPropertiesChanged(network: Network, lp: LinkProperties) = linkChanged(network, lp)
                override fun onLost(network: Network) = lost(network)
            }
        }
        // Aspida is outside its own VPN, so its default network is the real one (Wi-Fi or mobile).
        // (lost() is a member: see below.)
        cm.registerDefaultNetworkCallback(cb)
        netCallback = cb
    }

    private var lostJob: Job? = null
    private var mobileRequest: ConnectivityManager.NetworkCallback? = null

    /** The network went away. If no other one takes over (Wi-Fi turned off and mobile data doesn't
     *  come up by itself), ask Android for mobile data. */
    private fun lost(network: Network) {
        if (underlying != null && network != underlying) return // not the one we follow (e.g. our own VPN)
        note("network: lost")
        debugCallbackNetwork = "lost"
        setUnderlyingNetworks(null)
        underlying = null
        lostJob?.cancel()
        lostJob = scope.launch {
            delay(3000)
            val cm = getSystemService(ConnectivityManager::class.java)
            if (cm.activeNetwork != null || mobileRequest != null || _state.value !is VpnState.On) return@launch
            note("no network after 3 s: asking for mobile data")
            val req = NetworkRequest.Builder()
                .addTransportType(NetworkCapabilities.TRANSPORT_CELLULAR)
                .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                .build()
            val cb = object : ConnectivityManager.NetworkCallback() {
                override fun onAvailable(network: Network) {
                    note("mobile data is up")
                }
            }
            runCatching { cm.requestNetwork(req, cb) }.onSuccess { mobileRequest = cb }
                .onFailure { note("asking for mobile data failed: ${it.message}") }
        }
    }

    private fun releaseMobileRequest() {
        lostJob?.cancel()
        val cb = mobileRequest ?: return
        mobileRequest = null
        runCatching { getSystemService(ConnectivityManager::class.java).unregisterNetworkCallback(cb) }
    }

    /** Before Android 12 the Wi-Fi name comes from WifiManager. */
    @Suppress("DEPRECATION")
    private fun legacySsid(): String? =
        runCatching { Tunnel.cleanSsid(applicationContext.getSystemService(WifiManager::class.java).connectionInfo?.ssid) }.getOrNull()

    /** The network right now, before the VPN is built (the callback follows changes later). */
    private fun readNetworkNow() {
        val cm = getSystemService(ConnectivityManager::class.java)
        // The default-network callback is the one source of truth once it has spoken; before
        // that (first start) the active network.
        val net = underlying ?: cm.activeNetwork?.takeIf {
            cm.getNetworkCapabilities(it)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == false
        }
        val caps = net?.let { cm.getNetworkCapabilities(it) } ?: return
        if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) return
        networkSwitch.start(net.networkHandle)
        builtOn = net.networkHandle
        val lp = cm.getLinkProperties(net)
        networkIpv6 = hasIpv6(lp)
        Tunnel.networkIpv6 = networkIpv6
        Tunnel.pathMtu = lp?.mtu ?: 0
        debugNetworkIpv6 = networkIpv6
        val wifi = caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) || caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)
        Tunnel.onWifi = wifi
        Native.setWifi(wifi)
        Tunnel.ssid = if (wifi) Tunnel.cleanSsid((caps.transportInfo as? WifiInfo)?.ssid) ?: legacySsid() else null
    }

    @Volatile private var networkIpv6 = false
    @Volatile private var builtOn: Long? = null

    private val networkSwitch = NetworkSwitch()
    private var underlying: Network? = null
    private var switchJob: Job? = null

    /** A short wait first, so a flickering connection doesn't rebuild the VPN again and again. */
    private fun restartForNewNetwork() {
        switchJob?.cancel()
        switchJob = scope.launch {
            delay(3000)
            if (_state.value !is VpnState.On) return@launch
            // Back on the network the VPN was built on (a short hop to mobile data and back,
            // as Xiaomi's "dual acceleration" does): nothing to rebuild.
            val now = underlying?.networkHandle
            if (now != null && now == builtOn) {
                networkSwitch.start(now)
                note("network hop ignored (back on the same network)")
                return@launch
            }
            debugNetworkRestarts++
            note("rebuilt: moved to another network")
            startLock.withLock { startVpn() }
        }
    }

    /** Automatic mode: the network changed so that the tunnel should go on or off. */
    private fun checkTunnelChoice() {
        val st = _state.value as? VpnState.On ?: return
        if ((st.tunnel != null) != Tunnel.wanted()) {
            note("rebuilt: tunnel ${if (Tunnel.wanted()) "on" else "off"} (automatic mode)")
            scope.launch { startLock.withLock { startVpn() } }
        }
    }

    /** New apps: block them if wanted, and refresh the UID → app table. */
    private fun watchPackages() {
        if (pkgReceiver != null) return
        val r = object : BroadcastReceiver() {
            override fun onReceive(ctx: Context, intent: Intent) {
                val pkg = intent.data?.schemeSpecificPart ?: return
                val replacing = intent.getBooleanExtra(Intent.EXTRA_REPLACING, false)
                if (intent.action == Intent.ACTION_PACKAGE_ADDED && !replacing && Store.blockNewApps) {
                    Store.setRule(pkg, AppRule(wifi = true, mobile = true))
                }
                scope.launch {
                    Apps.load(ctx)
                    Control.applyRules()
                    Control.applyRoutes()
                }
            }
        }
        val f = IntentFilter().apply {
            addAction(Intent.ACTION_PACKAGE_ADDED)
            addAction(Intent.ACTION_PACKAGE_REMOVED)
            addDataScheme("package")
        }
        ContextCompat.registerReceiver(this, r, f, ContextCompat.RECEIVER_EXPORTED)
        pkgReceiver = r
        // The phone is switching off: keep the statistics.
        val off = object : BroadcastReceiver() {
            override fun onReceive(ctx: Context, intent: Intent) = StatsStore.save(ctx, 0)
        }
        ContextCompat.registerReceiver(this, off, IntentFilter(Intent.ACTION_SHUTDOWN), ContextCompat.RECEIVER_EXPORTED)
        shutdownReceiver = off
    }

    private fun stopEngine() {
        pollJob?.cancel()
        pollJob = null
        netCallback?.let { runCatching { getSystemService(ConnectivityManager::class.java).unregisterNetworkCallback(it) } }
        netCallback = null
        releaseMobileRequest()
        pkgReceiver?.let { runCatching { unregisterReceiver(it) } }
        pkgReceiver = null
        shutdownReceiver?.let { runCatching { unregisterReceiver(it) } }
        shutdownReceiver = null
        if (Native.available()) Native.stop()
        LogStore.poll()
        StatsStore.save(this, 0)
    }

    private fun shutdown() {
        stopEngine()
        _state.value = VpnState.Off
        ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    override fun onRevoke() {
        // Another VPN app took over, or the user turned Aspida off in the system settings.
        Store.enabled = false
        shutdown()
    }

    override fun onDestroy() {
        if (_state.value !is VpnState.Failed) {
            stopEngine()
            _state.value = VpnState.Off
        }
        scope.cancel()
        super.onDestroy()
    }

    // ---- notification ----

    private fun mainIntent(): PendingIntent = PendingIntent.getActivity(
        this, 0, Intent(this, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
    )

    private fun notification(title: String, text: String?): Notification {
        val stop = PendingIntent.getService(
            this, 1, Intent(this, AspidaVpnService::class.java).setAction(ACTION_STOP), PendingIntent.FLAG_IMMUTABLE,
        )
        return NotificationCompat.Builder(this, CHANNEL)
            .setSmallIcon(R.drawable.ic_stat_shield)
            .setContentTitle(title)
            .setContentText(text)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setShowWhen(false)
            .setPriority(NotificationCompat.PRIORITY_LOW)
            .setCategory(NotificationCompat.CATEGORY_SERVICE)
            .setContentIntent(mainIntent())
            .addAction(0, "Turn off", stop)
            .build()
    }

    private fun goForeground(n: Notification) {
        val type = if (Build.VERSION.SDK_INT >= 34) ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE else 0
        ServiceCompat.startForeground(this, NOTIF_ID, n, type)
    }

    private fun updateNotification() {
        val st = _state.value as? VpnState.On ?: return
        val t = LogStore.totals.value
        val title = if (st.tunnel != null) "Protected · WireGuard (${st.tunnel})" else "Protected"
        val text = "${t.adsBlocked} ads · ${t.fwBlocked} connections blocked · ${formatBytes(t.up + t.down)}"
        getSystemService(NotificationManager::class.java).notify(NOTIF_ID, notification(title, text))
    }
}

/** Whether a network can reach the internet over IPv6: a public IPv6 address and an IPv6 default route. */
fun hasIpv6(lp: android.net.LinkProperties?): Boolean {
    if (lp == null) return false
    val addr = lp.linkAddresses.any {
        val a = it.address
        a is java.net.Inet6Address && !a.isLinkLocalAddress && !a.isLoopbackAddress && (a.address[0].toInt() and 0xfe) != 0xfc
    }
    val route = lp.routes.any { it.isDefaultRoute && it.destination.address is java.net.Inet6Address }
    return addr && route
}
