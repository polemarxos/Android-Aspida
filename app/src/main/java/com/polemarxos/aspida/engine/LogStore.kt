package com.polemarxos.aspida.engine

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import org.json.JSONArray
import org.json.JSONObject

/** One line of the connection log. [act] is one of the ACT_ constants. */
data class LogEntry(
    val seq: Long,
    val time: Long,
    val uid: Int,
    val kind: String,
    val host: String,
    val addr: String,
    val port: Int,
    val act: Int,
    val qtype: Int,
    val path: String = "",
) {
    /** Really blocked. QUIC isn't: the app just uses normal HTTPS instead. */
    val blocked get() = act != ACT_ALLOWED && act != ACT_QUIC
    val isDns get() = kind == "dns"

    companion object {
        const val ACT_ALLOWED = 0
        const val ACT_FIREWALL = 1
        const val ACT_AD = 2
        const val ACT_QUIC = 3
        const val ACT_SNI = 4
        const val ACT_PAGE = 6
        const val ACT_DOH = 7

        fun reason(act: Int) = when (act) {
            ACT_ALLOWED -> "Allowed"
            ACT_FIREWALL -> "App blocked"
            ACT_AD -> "Ad / tracker"
            ACT_QUIC -> "QUIC → HTTPS"
            ACT_SNI -> "HTTPS ad server"
            ACT_PAGE -> "Ad inside a page"
            ACT_DOH -> "App's own DNS stopped"
            else -> "Blocked"
        }

        fun qtypeName(q: Int) = when (q) {
            1 -> "A"; 28 -> "AAAA"; 5 -> "CNAME"; 65 -> "HTTPS"; 64 -> "SVCB"; 15 -> "MX"; 16 -> "TXT"; 12 -> "PTR"; 33 -> "SRV"
            0 -> ""; else -> "type $q"
        }
    }
}

data class AppStats(val allowed: Long, val blocked: Long, val up: Long, val down: Long, val last: Long)

data class Totals(
    val dns: Long = 0, val dnsBlocked: Long = 0, val conns: Long = 0, val fwBlocked: Long = 0,
    val sniBlocked: Long = 0, val quicBlocked: Long = 0, val up: Long = 0, val down: Long = 0,
    val pageBlocked: Long = 0,
) {
    val adsBlocked get() = dnsBlocked + sniBlocked + pageBlocked

    /**
     * Data the blocked ads would have downloaded: an estimate, since a blocked ad is never
     * downloaded. About 30 KB per ad (images, scripts and trackers together), and an app usually
     * looks up a blocked server twice (IPv4 and IPv6), so 15 KB per blocked lookup.
     */
    val dataSaved get() = dnsBlocked * SAVED_PER_LOOKUP + (sniBlocked + pageBlocked) * SAVED_PER_AD

    companion object {
        const val SAVED_PER_AD = 30L * 1024
        const val SAVED_PER_LOOKUP = 15L * 1024
    }
}

/** Keeps the newest log lines and counters, read from the engine. Parsing is plain org.json (unit tested). */
object LogStore {
    const val MAX = 3000

    private val _entries = MutableStateFlow<List<LogEntry>>(emptyList())
    /** Newest first. */
    val entries: StateFlow<List<LogEntry>> = _entries
    private val _totals = MutableStateFlow(Totals())
    val totals: StateFlow<Totals> = _totals
    private val _apps = MutableStateFlow<Map<Int, AppStats>>(emptyMap())
    val apps: StateFlow<Map<Int, AppStats>> = _apps

    private var lastSeq = 0L

    /** The app is on screen: the log is read every second, otherwise every few seconds. */
    @Volatile var uiVisible = false

    /** Reads what is new from the engine. */
    @Synchronized
    fun poll() {
        if (!Native.available()) return
        val fresh = parseEvents(Native.events(lastSeq))
        if (fresh.isNotEmpty()) {
            lastSeq = fresh.last().seq
            _entries.value = (fresh.asReversed() + _entries.value).take(MAX)
        }
        val (t, a) = parseStats(Native.stats())
        _totals.value = t
        _apps.value = a
    }

    /** For the store screenshots only. */
    internal fun showDemo(entries: List<LogEntry>, totals: Totals, apps: Map<Int, AppStats>) {
        _entries.value = entries
        _totals.value = totals
        _apps.value = apps
    }

    /** Empties the list of connections; the statistics stay (reset them in Settings). */
    @Synchronized
    fun clear() {
        if (Native.available()) Native.clearLog()
        _entries.value = emptyList()
    }

    fun parseEvents(json: String): List<LogEntry> {
        val arr = runCatching { JSONArray(json) }.getOrNull() ?: return emptyList()
        return (0 until arr.length()).map { i ->
            val o = arr.getJSONObject(i)
            LogEntry(
                seq = o.optLong("s"), time = o.optLong("t"), uid = o.optInt("u", -1), kind = o.optString("k"),
                host = o.optString("h"), addr = o.optString("a"), port = o.optInt("p"), act = o.optInt("x"), qtype = o.optInt("q"),
                path = o.optString("pa"),
            )
        }
    }

    fun parseStats(json: String): Pair<Totals, Map<Int, AppStats>> {
        val o = runCatching { JSONObject(json) }.getOrNull() ?: return Totals() to emptyMap()
        val t = o.optJSONObject("totals") ?: JSONObject()
        val totals = Totals(
            t.optLong("dns"), t.optLong("dnsBlocked"), t.optLong("conns"), t.optLong("fwBlocked"),
            t.optLong("sniBlocked"), t.optLong("quicBlocked"), t.optLong("up"), t.optLong("down"),
            t.optLong("pageBlocked"),
        )
        val apps = HashMap<Int, AppStats>()
        o.optJSONObject("apps")?.let { a ->
            for (k in a.keys()) {
                val s = a.getJSONObject(k)
                apps[k.toInt()] = AppStats(s.optLong("allowed"), s.optLong("blocked"), s.optLong("up"), s.optLong("down"), s.optLong("last"))
            }
        }
        return totals to apps
    }
}
