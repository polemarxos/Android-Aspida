package com.polemarxos.aspida.engine

import android.net.ConnectivityManager
import android.os.Process
import java.net.InetAddress
import java.net.InetSocketAddress

/** The Go network engine (native/). */
object Native {
    @Volatile var cm: ConnectivityManager? = null

    private val loaded: Boolean by lazy {
        try {
            System.loadLibrary("aspida"); true
        } catch (_: Throwable) {
            false
        }
    }

    fun available() = loaded

    /** Starts filtering on the VPN interface [fd] (the engine owns it afterwards). Returns an error or "". */
    @JvmStatic external fun start(fd: Int, mtu: Int, wgUapi: String, ipv6: Boolean): String
    @JvmStatic external fun stop()
    @JvmStatic external fun setOptions(json: String): String
    @JvmStatic external fun setRules(json: String): String
    /** Which apps use the tunnel: {"mode":0|1|2,"uids":[…]} (all / only these / all but these). */
    @JvmStatic external fun setRoutes(json: String): String
    @JvmStatic external fun loadBlocklist(json: String): Int
    /** Servers one list file blocks (only rules usable for whole servers), or -1. */
    @JvmStatic external fun countList(path: String): Int
    @JvmStatic external fun setWifi(wifi: Boolean)
    @JvmStatic external fun events(since: Long): String
    @JvmStatic external fun stats(): String
    /** Empties the list of connections (the counters stay). */
    @JvmStatic external fun clearLog()
    @JvmStatic external fun resetStats()
    /** Adds saved counters (the JSON of [stats]) to the current ones. */
    @JvmStatic external fun restoreStats(json: String): Boolean
    @JvmStatic external fun wgStatus(): String
    /** Moves WireGuard to a new local port (a fresh connection) without restarting. */
    @JvmStatic external fun wgNewPort(): Boolean
    @JvmStatic external fun isBlocked(name: String): Boolean
    /** A new certificate authority for HTTPS filtering: {"cert":PEM,"key":PEM}, or "". */
    @JvmStatic external fun newCA(): String
    /** HTTPS filtering setup: {"cert","key","roots":[PEM…],"exclude":[…]}; "{}" switches it off. Returns an error or "". */
    @JvmStatic external fun setHTTPS(json: String): String
    /** {"untrusted":[app ids],"ready":bool,"pageRules":bool} */
    @JvmStatic external fun httpsStatus(): String
    /** Timings and counters for the debug log (JSON). */
    @JvmStatic external fun diagnostics(): String

    fun ensureLoaded(): Boolean = loaded

    /** Called by the engine for every new connection: which app (Linux UID) owns it. */
    @JvmStatic
    fun uidOf(proto: Int, src: ByteArray, srcPort: Int, dst: ByteArray, dstPort: Int): Int {
        val cm = cm ?: return -1
        return try {
            cm.getConnectionOwnerUid(
                proto,
                InetSocketAddress(InetAddress.getByAddress(src), srcPort),
                InetSocketAddress(InetAddress.getByAddress(dst), dstPort),
            ).takeIf { it != Process.INVALID_UID } ?: -1
        } catch (_: Exception) {
            -1
        }
    }
}
