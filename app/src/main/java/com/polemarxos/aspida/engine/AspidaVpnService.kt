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
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.CancellationException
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
        /** Local devices are reachable now (Local Network Protection off, trusted Wi-Fi). */
        @Volatile var localOpen = false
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
    private var lastStartAsked = 0L
    /** A rebuild is waiting for its turn: more requests until it starts are the same rebuild. */
    private val startWaiting = java.util.concurrent.atomic.AtomicBoolean(false)

    /** Builds the VPN again (once, however many requests come at the same moment). */
    private fun requestStart(): Boolean {
        if (startWaiting.getAndSet(true)) return false
        scope.launch {
            startLock.withLock {
                startWaiting.set(false)
                startVpn()
            }
        }
        return true
    }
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
        // The same start asked twice at once (e.g. after an app update): build the VPN once.
        val now = android.os.SystemClock.elapsedRealtime()
        val repeat = now - lastStartAsked < 2_000 && _state.value !is VpnState.Off && _state.value !is VpnState.Failed
        lastStartAsked = now
        if (repeat) return START_STICKY
        if (requestStart()) note(if (intent == null) "started again by Android" else "started (turned on or a setting changed)")
        return START_STICKY
    }

    private suspend fun startVpn() {
        if (_state.value !is VpnState.On) _state.value = VpnState.Starting
        try {
            if (!Native.available()) throw IllegalStateException("The network engine could not be loaded")
            StatsStore.restore(this)
            if (Apps.apps.value.isEmpty()) Apps.load(this)
            Store.addDefaultSkips()
            readNetworkNow()
            // Aspida's own connections (WireGuard, list downloads) go out on exactly this network,
            // so right after a switch WireGuard doesn't send its first packets on the old one.
            bindToNetwork(followed)
            withContext(Dispatchers.IO) { HttpsFilter.apply(this@AspidaVpnService) } // also sets the options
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
            // Local Network Protection off on trusted Wi-Fi: home-network addresses stay outside,
            // except the tunnel's own (its DNS, its networks).
            localOpen = tunnel != null && Tunnel.localWanted()
            if (localOpen && tunnel != null) {
                for (p in LocalRoutes.allExcept(false, LocalRoutes.localV4) + LocalRoutes.allExcept(true, LocalRoutes.localV6)) {
                    b.addRoute(p.address, p.length)
                }
                for (p in LocalRoutes.keepInTunnel(tunnel)) b.addRoute(p.address, p.length)
                b.addRoute("10.111.222.3", 32) // Aspida's own DNS
            } else {
                b.addRoute("0.0.0.0", 0)
                b.addRoute("::", 0)
            }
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

            waitingForNetwork = false
            _state.value = VpnState.On(if (tunnel != null) tunnelName else null)
            followed?.let { runCatching { setUnderlyingNetworks(arrayOf(it)) } }
            updateNotification()
            watchNetwork()
            watchPackages()
            startPolling()
            scope.launch { Blocklists.refreshIfOld(this@AspidaVpnService) }
        } catch (e: CancellationException) {
            // Aspida is being closed: not an error to show.
            if (_state.value is VpnState.Starting) _state.value = VpnState.Off
            throw e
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
                checkWireGuard()
                com.polemarxos.aspida.update.UpdateNotifier.checkIfDue(this@AspidaVpnService)
                val now = System.currentTimeMillis()
                if (now - lastNotif >= 10_000) {
                    lastNotif = now
                    updateNotification()
                }
                delay(if (LogStore.uiVisible) 1000 else 5000)
            }
        }
    }

    // ---- WireGuard watchdog ----
    // A WireGuard connection can die without any error. Seen on the user's phone: the server
    // still answers ping and other connections, but no longer this one UDP connection, while a
    // fresh one works at once (a router or the network on the way forgot or blocked it).
    // While data is sent, WireGuard renews its keys every 2 minutes and retries every 5 s, so:
    //  1. apps sent something for 20 s and nothing came back, no handshake for 2 min 10 s while
    //     sending, or no answer 20 s after the start → move WireGuard to a new local port and
    //     greet the server from it at once (nothing restarts);
    //  2. still nothing 30 s later → reconnect everything, at most once a minute.
    // Small keepalives alone (WireGuard's own, every 20 s) never count as "sent something".
    // The first time a problem is seen, WgDrops checks the ways around the server for the log.

    private var wgLastCheck = 0L
    private var wgLastTx = 0L
    private var wgLastRx = 0L
    private var wgLastRestart = 0L
    private var wgNewPortAt = 0L
    private var wgLastHs = 0L
    private var wgQuietSent = 0L // bytes sent since anything last came back
    private var wgQuietChecks = 0
    private var wgProbe: Job? = null

    private fun checkWireGuard() {
        val st = _state.value as? VpnState.On ?: return
        if (st.tunnel == null || !Native.available()) return
        val now = System.currentTimeMillis()
        if (now - wgLastCheck < 10_000) return
        val js = runCatching { org.json.JSONObject(Native.wgStatus()) }.getOrNull() ?: return
        val hs = js.optLong("handshake") * 1000
        val tx = js.optLong("tx")
        val rx = js.optLong("rx")
        val sinceStart = now - debugLastStart
        val firstCheck = wgLastCheck == 0L || tx < wgLastTx // new engine: counters restarted
        val sent = if (firstCheck) 0 else tx - wgLastTx
        val got = if (firstCheck) 0 else rx - wgLastRx
        wgLastCheck = now
        wgLastTx = tx
        wgLastRx = rx
        if (hs > 0 && hs != wgLastHs) {
            wgLastHs = hs
            wgNewPortAt = 0L
            WgDrops.handshake(hs)
        }
        // Counts checks in a row where apps sent more than keepalives (32 bytes each) and
        // nothing at all came back. A TCP connection always gets something back within 10 s.
        if (!firstCheck && got == 0L && sent > 256) {
            wgQuietSent += sent
            wgQuietChecks++
        } else {
            wgQuietSent = 0L
            wgQuietChecks = 0
        }
        val why = when {
            hs == 0L && sinceStart > 20_000 -> "no answer from the server since the start"
            // Only while something is being sent: after the phone slept, WireGuard renews by itself.
            !firstCheck && hs > 0 && now - hs > 130_000 && sent > 0 -> "no handshake for ${(now - hs) / 60_000} min ${(now - hs) / 1000 % 60} s"
            !firstCheck && sent > 10_000 && got == 0L -> "sent ${sent / 1024} KB in 10 s, nothing came back"
            wgQuietChecks >= 2 && wgQuietSent >= 1024 -> "apps sent ${wgQuietSent / 1024} KB in ${wgQuietChecks * 10} s, nothing came back"
            else -> null
        }
        if (why == null) {
            // Data comes back again (after a new port that worked without a new handshake).
            if (got > 0) wgNewPortAt = 0L
            return
        }
        if (wgNewPortAt == 0L) {
            if (wgProbe?.isActive != true) {
                val endpoint = js.optString("endpoint")
                val net = followed
                val cm = getSystemService(ConnectivityManager::class.java)
                val sentKb = sent / 1024
                val gotKb = got / 1024
                wgProbe = scope.launch(Dispatchers.IO) {
                    val rec = WgDrops.begin(cm, net, why, sentKb, gotKb)
                    if (Native.available() && Native.wgNewPort()) WgDrops.newPort()
                    WgDrops.checks(rec, net, endpoint)
                }
            }
            wgNewPortAt = now
            note("WireGuard: $why, trying a new port")
            return
        }
        if (now - wgNewPortAt < 30_000 || now - wgLastRestart < 60_000) return
        wgNewPortAt = 0L
        wgLastRestart = now
        wgLastCheck = 0L
        note("WireGuard: $why, reconnecting")
        WgDrops.reconnecting()
        requestStart()
    }

    // ---- Network changes ----
    // When the phone moves to another network (Wi-Fi ↔ mobile data), everything stops: the VPN,
    // ad blocking and WireGuard. Android then switches networks freely, as if Aspida weren't
    // there. As soon as the new network works, everything starts again on it.
    // Android's "default network" callback reports Aspida's own VPN on some phones, so Aspida
    // watches the real networks itself and asks Android which one it uses.

    @Volatile private var networkIpv6 = false
    @Volatile private var builtOn: Long? = null
    private var followed: Network? = null
    private var checkJob: Job? = null
    /** Stopped because the network changed or went away; starts again with the next network. */
    @Volatile private var waitingForNetwork = false
    /** Network details as the callback gave them (only these carry the Wi-Fi name). */
    private val lastCaps = java.util.concurrent.ConcurrentHashMap<Long, NetworkCapabilities>()

    private fun watchNetwork() {
        if (netCallback != null) return
        val cm = getSystemService(ConnectivityManager::class.java)
        val req = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()
        // From Android 12 the Wi-Fi name comes only to callbacks asking for location info.
        val cb = if (Build.VERSION.SDK_INT >= 31) {
            object : ConnectivityManager.NetworkCallback(ConnectivityManager.NetworkCallback.FLAG_INCLUDE_LOCATION_INFO) {
                override fun onAvailable(network: Network) = scheduleCheck()
                override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) = capsChanged(network, caps)
                override fun onLinkPropertiesChanged(network: Network, lp: LinkProperties) = scheduleCheck()
                override fun onLost(network: Network) = networkLost(network)
            }
        } else {
            object : ConnectivityManager.NetworkCallback() {
                override fun onAvailable(network: Network) = scheduleCheck()
                override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) = capsChanged(network, caps)
                override fun onLinkPropertiesChanged(network: Network, lp: LinkProperties) = scheduleCheck()
                override fun onLost(network: Network) = networkLost(network)
            }
        }
        cm.registerNetworkCallback(req, cb)
        netCallback = cb
    }

    private fun capsChanged(network: Network, caps: NetworkCapabilities) {
        lastCaps[network.networkHandle] = caps
        scheduleCheck()
    }

    private fun networkLost(network: Network) {
        lastCaps.remove(network.networkHandle)
        scheduleCheck()
    }

    /** Networks change in bursts: look once things are quiet for a moment. */
    private fun scheduleCheck() {
        checkJob?.cancel()
        checkJob = scope.launch {
            delay(1500)
            // Once a check (and maybe a restart) has begun, a newer network event doesn't stop it
            // half way: that left Aspida off with "… was cancelled". The newer check runs after it.
            withContext(NonCancellable) { startLock.withLock { checkNetwork() } }
        }
    }

    private suspend fun checkNetwork() {
        if (!Store.enabled) return
        val net = mainNetwork()
        if (net == null) {
            if (_state.value is VpnState.On) {
                note("network: lost, everything stopped")
                pauseForNetwork("No network")
            }
            askForMobileLater()
            return
        }
        releaseMobileRequest()
        val changed = updateNetworkInfo(net)
        val type = typeOf(net)
        when {
            waitingForNetwork -> {
                note("network: $type, starting again")
                waitingForNetwork = false
                startVpn()
            }
            _state.value is VpnState.On && net.networkHandle != builtOn -> {
                debugNetworkRestarts++
                note("network: now $type, everything stopped and started again")
                pauseForNetwork("Switching to $type")
                waitingForNetwork = false
                startVpn()
            }
            _state.value is VpnState.On -> {
                if (changed) Control.applyOptions()
                checkTunnelChoice()
            }
        }
    }

    /** Stops the VPN (ad blocking, firewall, WireGuard) but keeps Aspida ready to start again. */
    private fun pauseForNetwork(why: String) {
        WgDrops.abandon("network changed")
        waitingForNetwork = true
        if (Native.available()) Native.stop()
        runCatching { setUnderlyingNetworks(null) }
        bindToNetwork(null)
        _state.value = VpnState.Starting
        getSystemService(NotificationManager::class.java).notify(NOTIF_ID, notification("Waiting for the network…", why))
    }

    private fun bindToNetwork(net: Network?) {
        runCatching { getSystemService(ConnectivityManager::class.java).bindProcessToNetwork(net) }
    }

    /** The real network Android uses now (never a VPN), or null. */
    private fun mainNetwork(): Network? {
        val cm = getSystemService(ConnectivityManager::class.java)
        fun usable(n: Network?): Boolean {
            val c = n?.let { cm.getNetworkCapabilities(it) } ?: return false
            return !c.hasTransport(NetworkCapabilities.TRANSPORT_VPN) && c.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
        }
        cm.activeNetwork?.let { if (usable(it)) return it }
        // Android named nothing (or a VPN): take a working real network, Wi-Fi first.
        @Suppress("DEPRECATION")
        val working = cm.allNetworks.filter {
            usable(it) && cm.getNetworkCapabilities(it)?.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) == true
        }
        return working.firstOrNull { isWifi(cm.getNetworkCapabilities(it)) } ?: working.firstOrNull()
    }

    private fun isWifi(c: NetworkCapabilities?) = c != null &&
        (c.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) || c.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET))

    private fun typeOf(net: Network): String {
        val c = lastCaps[net.networkHandle] ?: getSystemService(ConnectivityManager::class.java).getNetworkCapabilities(net)
        return when {
            isWifi(c) -> "Wi-Fi"
            c?.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) == true -> "mobile data"
            else -> "other network"
        }
    }

    /** Wi-Fi or mobile, Wi-Fi name, packet size, IPv6 of [net]. True if size or IPv6 changed. */
    private fun updateNetworkInfo(net: Network): Boolean {
        val cm = getSystemService(ConnectivityManager::class.java)
        val caps = lastCaps[net.networkHandle] ?: cm.getNetworkCapabilities(net)
        val wifi = isWifi(caps)
        Native.setWifi(wifi)
        Tunnel.onWifi = wifi
        // Some updates come without the Wi-Fi name: keep the one we know for this network,
        // or automatic mode would switch the tunnel on and off.
        val name = if (!wifi) null else Tunnel.cleanSsid((caps?.transportInfo as? WifiInfo)?.ssid) ?: legacySsid()
        Tunnel.ssid = if (wifi && name == null && net == followed) Tunnel.ssid else name
        val lp = cm.getLinkProperties(net)
        // Mobile data that doesn't tell its MTU: assume the smallest common one (1280), so tunnel
        // packets always fit ("message too long" otherwise). Wi-Fi is nearly always 1500.
        val reported = lp?.mtu ?: 0
        val mtu = if (reported <= 0 && !wifi) 1280 else reported
        Tunnel.pathMtuGuessed = reported <= 0 && !wifi
        val v6 = hasIpv6(lp)
        val changed = mtu != Tunnel.pathMtu || v6 != Tunnel.networkIpv6
        Tunnel.pathMtu = mtu
        Tunnel.networkIpv6 = v6
        networkIpv6 = v6
        debugNetworkIpv6 = v6
        followed = net
        debugCallbackNetwork = "$net (${typeOf(net)}, working: ${caps?.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)})"
        return changed
    }

    /** The network right now, before the VPN is built. */
    private fun readNetworkNow() {
        val net = mainNetwork()
        if (net == null) {
            followed = null
            return
        }
        updateNetworkInfo(net)
        builtOn = net.networkHandle
    }

    private var lostJob: Job? = null
    private var mobileRequest: ConnectivityManager.NetworkCallback? = null

    /** No network: if none comes back by itself in 3 s (Wi-Fi turned off and mobile data doesn't
     *  come up), ask Android for mobile data. */
    private fun askForMobileLater() {
        if (lostJob?.isActive == true || mobileRequest != null) return
        lostJob = scope.launch {
            delay(3000)
            if (mainNetwork() != null || mobileRequest != null || !Store.enabled) return@launch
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
            runCatching { getSystemService(ConnectivityManager::class.java).requestNetwork(req, cb) }
                .onSuccess { mobileRequest = cb }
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

    /** Automatic mode: the network changed so that the tunnel should go on or off. */
    private fun checkTunnelChoice() {
        val st = _state.value as? VpnState.On ?: return
        if ((st.tunnel != null) != Tunnel.wanted()) {
            note("rebuilt: tunnel ${if (Tunnel.wanted()) "on" else "off"} (automatic mode)")
            requestStart()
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
        bindToNetwork(null)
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
        val text = "Data saved: about ${formatBytes(t.dataSaved)}"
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
