package com.polemarxos.aspida.engine

import android.net.ConnectivityManager
import android.net.Network
import java.net.HttpURLConnection
import java.net.InetSocketAddress
import java.net.Socket
import java.net.SocketTimeoutException
import java.net.URL
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/**
 * What happened each time the WireGuard server stopped answering, for the debug log: whether the
 * server could still be reached other ways, whether the internet outside the VPN worked, and how
 * fast WireGuard came back after reconnecting. Kept in memory only (last 15).
 */
object WgDrops {
    private val list = ArrayDeque<StringBuilder>()
    @Volatile private var open: StringBuilder? = null
    @Volatile private var actionAt = 0L
    @Volatile private var action = ""

    fun lines(): List<String> = synchronized(list) { list.map { synchronized(it) { it.toString() } } } +
        listOfNotNull(open?.let { synchronized(it) { "$it (still waiting)" } })

    private fun time(ms: Long = System.currentTimeMillis()) = SimpleDateFormat("HH:mm:ss", Locale.US).format(Date(ms))

    /** The server stopped answering: start a record (quick, no network use). */
    fun begin(cm: ConnectivityManager, net: Network?, why: String, sentKb: Long, gotKb: Long): StringBuilder {
        val sb = StringBuilder(time()).append(" ").append(why)
        val type = net?.let { cm.getNetworkCapabilities(it) }?.let {
            when {
                it.hasTransport(android.net.NetworkCapabilities.TRANSPORT_WIFI) -> "Wi-Fi"
                it.hasTransport(android.net.NetworkCapabilities.TRANSPORT_CELLULAR) -> "mobile data"
                else -> "other"
            }
        } ?: "no network"
        val addrs = net?.let { cm.getLinkProperties(it) }?.linkAddresses?.joinToString(",") { it.address.hostAddress ?: "" } ?: "-"
        sb.append(" | on ").append(type).append(" (phone address ").append(addrs).append(")")
        sb.append(" | last 10 s through WireGuard: sent ").append(sentKb).append(" KB, got ").append(gotKb).append(" KB")
        open = sb
        return sb
    }

    /** Checks the ways around the server (ping, a TCP connection, the internet outside the VPN). */
    fun checks(sb: StringBuilder, net: Network?, endpoint: String) {
        val host = endpoint.substringBeforeLast(':').trim('[', ']')
        val parts = StringBuilder()
        if (host.isNotEmpty()) {
            parts.append(" | ping server: ").append(ping(host))
            parts.append(" | server TCP 443: ").append(tcp(net, host, 443))
        }
        parts.append(" | internet outside VPN: ").append(web(net))
        synchronized(sb) { sb.append(parts) }
    }

    /** Aspida moved WireGuard to a new local port (a fresh connection, nothing else restarted). */
    fun newPort() {
        actionAt = System.currentTimeMillis()
        action = "new port"
        open?.let { synchronized(it) { it.append(" → new port ").append(time(actionAt)) } }
    }

    /** Aspida is reconnecting WireGuard now. */
    fun reconnecting() {
        actionAt = System.currentTimeMillis()
        action = "reconnecting"
        open?.let { synchronized(it) { it.append(" → reconnect ").append(time(actionAt)) } }
    }

    /** A handshake came: close the open record with how long it took. */
    fun handshake(atMs: Long) {
        val sb = open ?: return
        if (actionAt == 0L) {
            synchronized(sb) { sb.append(" → came back by itself at ").append(time(atMs)) }
        } else {
            val s = (atMs - actionAt) / 1000.0
            synchronized(sb) { sb.append(" → back ").append(if (s <= 0) "at once" else String.format(Locale.US, "%.1f s", s)).append(" after ").append(action) }
        }
        finish(sb)
    }

    /** The network changed or protection stopped: the record ends there. */
    fun abandon(why: String) {
        val sb = open ?: return
        synchronized(sb) { sb.append(" → ").append(why) }
        finish(sb)
    }

    private fun finish(sb: StringBuilder) {
        open = null
        actionAt = 0L
        synchronized(list) {
            list.addLast(sb)
            while (list.size > 15) list.removeFirst()
        }
    }

    private fun ping(host: String): String = runCatching {
        val p = ProcessBuilder("/system/bin/ping", "-c", "3", "-W", "2", host).redirectErrorStream(true).start()
        val out = p.inputStream.bufferedReader().readText()
        p.waitFor()
        val loss = Regex("""(\d+)% packet loss""").find(out)?.groupValues?.get(1)
        val avg = Regex("""= [\d.]+/([\d.]+)/""").find(out)?.groupValues?.get(1)
        when {
            loss == null -> "no result"
            avg != null -> "$loss% lost, ${avg.substringBefore('.')} ms"
            else -> "$loss% lost"
        }
    }.getOrElse { "failed (${it.javaClass.simpleName})" }

    private fun tcp(net: Network?, host: String, port: Int): String {
        val t0 = System.currentTimeMillis()
        val s = Socket()
        return try {
            net?.bindSocket(s)
            s.connect(InetSocketAddress(host, port), 3000)
            "open (${System.currentTimeMillis() - t0} ms, server reachable)"
        } catch (e: SocketTimeoutException) {
            "no answer in 3 s"
        } catch (e: java.net.ConnectException) {
            if (e.message?.contains("ECONNREFUSED") == true || e.message?.contains("refused", true) == true)
                "refused (${System.currentTimeMillis() - t0} ms, server reachable)"
            else "failed: ${e.message?.take(60)}"
        } catch (e: Exception) {
            "failed: ${e.javaClass.simpleName} ${e.message?.take(60) ?: ""}"
        } finally {
            runCatching { s.close() }
        }
    }

    private fun web(net: Network?): String {
        val t0 = System.currentTimeMillis()
        return try {
            val url = URL("https://www.gstatic.com/generate_204")
            val c = (net?.openConnection(url) ?: url.openConnection()) as HttpURLConnection
            c.connectTimeout = 4000
            c.readTimeout = 4000
            c.useCaches = false
            val code = c.responseCode
            c.disconnect()
            "works (HTTP $code, ${System.currentTimeMillis() - t0} ms)"
        } catch (e: Exception) {
            "failed: ${e.javaClass.simpleName}"
        }
    }
}
