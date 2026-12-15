package com.polemarxos.aspida.engine

import android.content.Context
import android.content.SharedPreferences
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import org.json.JSONObject
import java.io.File

/** What the user chose for one app. */
data class AppRule(val wifi: Boolean = false, val mobile: Boolean = false, val bypass: Boolean = false) {
    val isDefault get() = !wifi && !mobile && !bypass
}

/** DNS servers the filtered queries are sent on to. */
enum class DnsChoice(val label: String, val servers: List<String>) {
    TUNNEL("WireGuard config's DNS", emptyList()),
    CLOUDFLARE("Cloudflare (1.1.1.1)", listOf("1.1.1.1", "1.0.0.1")),
    QUAD9("Quad9 (9.9.9.9)", listOf("9.9.9.9", "149.112.112.112")),
    GOOGLE("Google (8.8.8.8)", listOf("8.8.8.8", "8.8.4.4")),
    ADGUARD("AdGuard DNS (94.140.14.14)", listOf("94.140.14.14", "94.140.15.15")),
    CUSTOM("Custom", emptyList()),
}

/** Settings, kept in SharedPreferences. [changes] ticks after every change so the UI can redraw. */
object Store {
    private lateinit var p: SharedPreferences
    private lateinit var dir: File
    private val _changes = MutableStateFlow(0)
    val changes: StateFlow<Int> = _changes

    fun init(ctx: Context) {
        p = ctx.getSharedPreferences("aspida", Context.MODE_PRIVATE)
        dir = File(ctx.filesDir, "wireguard").apply { mkdirs() }
    }

    private fun changed() {
        _changes.value++
    }

    private fun bool(key: String, def: Boolean) = p.getBoolean(key, def)
    private fun setBool(key: String, v: Boolean) {
        p.edit().putBoolean(key, v).apply(); changed()
    }

    /** The user wants protection on (restored after reboot / app update). */
    var enabled: Boolean
        get() = bool("enabled", false)
        set(v) = setBool("enabled", v)

    var useTunnel: Boolean
        get() = bool("useTunnel", false)
        set(v) = setBool("useTunnel", v)

    var activeConfig: String
        get() = p.getString("activeConfig", "") ?: ""
        set(v) {
            p.edit().putString("activeConfig", v).apply(); changed()
        }

    var adBlock: Boolean
        get() = bool("adblock", true)
        set(v) = setBool("adblock", v)

    var sniBlock: Boolean
        get() = bool("sni", true)
        set(v) = setBool("sni", v)

    var blockQuic: Boolean
        get() = bool("blockQuic", true)
        set(v) = setBool("blockQuic", v)

    var dnsChoice: DnsChoice
        get() = runCatching { DnsChoice.valueOf(p.getString("dns", "") ?: "") }.getOrDefault(DnsChoice.TUNNEL)
        set(v) {
            p.edit().putString("dns", v.name).apply(); changed()
        }

    var customDns: String
        get() = p.getString("customDns", "") ?: ""
        set(v) {
            p.edit().putString("customDns", v.trim()).apply(); changed()
        }

    var startOnBoot: Boolean
        get() = bool("boot", true)
        set(v) = setBool("boot", v)

    var showSystemApps: Boolean
        get() = bool("showSystem", false)
        set(v) = setBool("showSystem", v)

    /** Newly installed apps start blocked. */
    var blockNewApps: Boolean
        get() = bool("blockNew", false)
        set(v) = setBool("blockNew", v)

    var theme: String
        get() = p.getString("theme", "system") ?: "system"
        set(v) {
            p.edit().putString("theme", v).apply(); changed()
        }

    var autoUpdateLists: Boolean
        get() = bool("autoLists", true)
        set(v) = setBool("autoLists", v)

    var checkUpdates: Boolean
        get() = bool("checkUpdates", true)
        set(v) = setBool("checkUpdates", v)

    // ---- app rules (by package name, since a reinstalled app gets a new UID) ----

    fun rules(): Map<String, AppRule> {
        val o = JSONObject(p.getString("rules", "{}") ?: "{}")
        return o.keys().asSequence().associateWith { k ->
            val r = o.getJSONObject(k)
            AppRule(r.optBoolean("w"), r.optBoolean("m"), r.optBoolean("b"))
        }
    }

    fun setRule(pkg: String, rule: AppRule) = setRules(mapOf(pkg to rule))

    fun setRules(changes: Map<String, AppRule>) {
        val o = JSONObject(p.getString("rules", "{}") ?: "{}")
        for ((pkg, rule) in changes) {
            if (rule.isDefault) o.remove(pkg)
            else o.put(pkg, JSONObject().put("w", rule.wifi).put("m", rule.mobile).put("b", rule.bypass))
        }
        p.edit().putString("rules", o.toString()).apply()
        changed()
    }

    // ---- block lists ----

    fun listEnabled(id: String, def: Boolean) = bool("list.$id", def)
    fun setListEnabled(id: String, v: Boolean) = setBool("list.$id", v)
    fun listInfo(id: String): Pair<Long, Int> = p.getLong("listTime.$id", 0) to p.getInt("listCount.$id", 0)
    fun setListInfo(id: String, time: Long, count: Int) {
        p.edit().putLong("listTime.$id", time).putInt("listCount.$id", count).apply(); changed()
    }

    private fun lines(key: String) = (p.getString(key, "") ?: "").lines().map { it.trim() }.filter { it.isNotEmpty() }
    private fun setLines(key: String, v: List<String>) {
        p.edit().putString(key, v.distinct().joinToString("\n")).apply(); changed()
    }

    var blockedDomains: List<String>
        get() = lines("myBlock")
        set(v) = setLines("myBlock", v)

    var allowedDomains: List<String>
        get() = lines("myAllow")
        set(v) = setLines("myAllow", v)

    // ---- WireGuard configurations (files) ----

    fun configNames(): List<String> = dir.listFiles { f -> f.name.endsWith(".conf") }
        ?.map { it.name.removeSuffix(".conf") }?.sortedBy { it.lowercase() } ?: emptyList()

    fun configText(name: String): String? = File(dir, "$name.conf").takeIf { it.exists() }?.readText()

    /** Saves a configuration (after checking it); returns the name used. */
    fun saveConfig(name: String, text: String): String {
        WgConfig.parse(text)
        val clean = name.replace(Regex("[^A-Za-z0-9 _.-]"), "_").trim().take(40).ifEmpty { "tunnel" }
        File(dir, "$clean.conf").writeText(text)
        if (activeConfig.isEmpty() || configText(activeConfig) == null) activeConfig = clean
        changed()
        return clean
    }

    fun deleteConfig(name: String) {
        File(dir, "$name.conf").delete()
        if (activeConfig == name) activeConfig = configNames().firstOrNull() ?: ""
        changed()
    }

    fun activeWg(): WgConfig? = configText(activeConfig)?.let { runCatching { WgConfig.parse(it) }.getOrNull() }

    /** The DNS servers to use upstream. */
    fun upstreamDns(tunnel: WgConfig?): List<String> {
        val choice = dnsChoice
        val fromTunnel = tunnel?.dnsServers?.filter { WgConfig.isIpv4(it) }.orEmpty()
        return when (choice) {
            DnsChoice.TUNNEL -> fromTunnel.ifEmpty { DnsChoice.CLOUDFLARE.servers }
            DnsChoice.CUSTOM -> customDns.split(',', ' ').map { it.trim() }.filter { WgConfig.isIpv4(it) }
                .ifEmpty { DnsChoice.CLOUDFLARE.servers }
            else -> choice.servers
        }
    }
}
