package com.polemarxos.aspida.engine

import android.content.Context
import android.content.SharedPreferences
import androidx.compose.runtime.mutableIntStateOf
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
    TUNNEL("From the VPN server", emptyList()),
    CLOUDFLARE("Cloudflare (1.1.1.1)", listOf("1.1.1.1", "1.0.0.1")),
    QUAD9("Quad9 (9.9.9.9)", listOf("9.9.9.9", "149.112.112.112")),
    GOOGLE("Google (8.8.8.8)", listOf("8.8.8.8", "8.8.4.4")),
    ADGUARD("AdGuard DNS (94.140.14.14)", listOf("94.140.14.14", "94.140.15.15")),
    CUSTOM("Custom", emptyList()),
}

/** When the WireGuard tunnel is used. */
enum class TunnelMode { OFF, ALWAYS, AUTO }

/** Which apps go through the tunnel (the engine's route modes 0, 1, 2). */
enum class SplitMode(val label: String) {
    ALL("All apps"),
    ONLY("Only the apps I choose"),
    EXCEPT("All apps except the ones I choose"),
}

/** Settings, kept in SharedPreferences. [changes] ticks after every change so the UI can redraw. */
object Store {
    private lateinit var p: SharedPreferences
    private lateinit var dir: File
    private val _changes = MutableStateFlow(0)
    val changes: StateFlow<Int> = _changes

    /**
     * Read by every getter: a screen that shows a setting is redrawn when any setting changes, also inside
     * cards and lists that Compose would otherwise skip.
     */
    private val version = mutableIntStateOf(0)
    private val sp: SharedPreferences
        get() {
            version.intValue
            return p
        }

    fun init(ctx: Context) {
        p = ctx.getSharedPreferences("aspida", Context.MODE_PRIVATE)
        dir = File(ctx.filesDir, "wireguard").apply { mkdirs() }
    }

    private fun changed() {
        version.intValue++
        _changes.value++
    }

    private fun bool(key: String, def: Boolean) = sp.getBoolean(key, def)
    private fun setBool(key: String, v: Boolean) {
        p.edit().putBoolean(key, v).apply(); changed()
    }

    /** The user wants protection on (restored after reboot / app update). */
    var enabled: Boolean
        get() = bool("enabled", false)
        set(v) = setBool("enabled", v)

    /** Off, always, or automatic (on untrusted Wi-Fi and, if chosen, on mobile data). */
    var tunnelMode: TunnelMode
        get() = sp.getString("tunnelMode", null)?.let { runCatching { TunnelMode.valueOf(it) }.getOrNull() }
            // Not chosen yet: Always once there is a WireGuard server (settings from 1.1 and older: useTunnel).
            ?: if (bool("useTunnel", false) || configNames().isNotEmpty()) TunnelMode.ALWAYS else TunnelMode.OFF
        set(v) {
            p.edit().putString("tunnelMode", v.name).apply(); changed()
        }

    /** Back to the default (Always once a server is added). */
    fun resetTunnelMode() {
        p.edit().remove("tunnelMode").apply(); changed()
    }

    /** The tunnel is wanted at all (always or automatically). */
    val tunnelEnabled get() = tunnelMode != TunnelMode.OFF

    /** Automatic mode: also use the tunnel on mobile data. */
    var autoOnMobile: Boolean
        get() = bool("autoMobile", true)
        set(v) = setBool("autoMobile", v)

    /** Trusted Wi-Fi (names): the automatic tunnel mode skips the tunnel there; Local Network Protection can open local devices there. */
    /** Local Network Protection: local devices go through the tunnel too. Off: reachable on trusted Wi-Fi. */
    var localProtection: Boolean
        get() = bool("localProtection", true)
        set(v) = setBool("localProtection", v)

    var trustedWifi: List<String>
        get() = lines("trustedWifi")
        set(v) = setLines("trustedWifi", v)

    var splitMode: SplitMode
        get() = runCatching { SplitMode.valueOf(sp.getString("splitMode", "") ?: "") }.getOrDefault(SplitMode.ALL)
        set(v) {
            p.edit().putString("splitMode", v.name).apply(); changed()
        }

    /** The apps (package names) chosen for split tunneling. */
    var splitApps: Set<String>
        get() = lines("splitApps").toSet()
        set(v) = setLines("splitApps", v.sorted())

    /** Record every connection in the log (on by default; in memory only, at most a few MB). */
    var logEnabled: Boolean
        get() = bool("log", true)
        set(v) = setBool("log", v)

    var activeConfig: String
        get() = sp.getString("activeConfig", "") ?: ""
        set(v) {
            p.edit().putString("activeConfig", v).apply(); changed()
        }

    var adBlock: Boolean
        get() = bool("adblock", true)
        set(v) = setBool("adblock", v)

    /** Ad servers in encrypted connections (by name, no certificate): always follows Ad Blocking. */
    val sniBlock: Boolean
        get() = adBlock

    var blockQuic: Boolean
        get() = bool("blockQuic", false)
        set(v) = setBool("blockQuic", v)

    /** HTTPS filtering in browsers (works once Aspida's certificate is installed). On unless turned off. */
    var httpsFilter: Boolean
        get() = bool("httpsWanted", true)
        set(v) = setBool("httpsWanted", v)

    /** Stop apps from using their own encrypted DNS, so every lookup is filtered. */
    var blockDoh: Boolean
        get() = bool("blockDoh", true)
        set(v) = setBool("blockDoh", v)

    /** "Not now" on Home's hint about page filtering. */
    /** Battery limits were off at least once (Xiaomi turns them on again after a restart). */
    var batteryAllowedOnce: Boolean
        get() = bool("batteryAllowedOnce", false)
        set(v) = setBool("batteryAllowedOnce", v)
    /** The user opened Xiaomi's Autostart list from the card (Aspida can't read it). */
    var autostartOpened: Boolean
        get() = bool("autostartOpened", false)
        set(v) = setBool("autostartOpened", v)
    var batteryHintHidden: Boolean
        get() = bool("batteryHintHidden", false)
        set(v) = setBool("batteryHintHidden", v)
    var httpsHintHidden: Boolean
        get() = bool("httpsHintHidden", false)
        set(v) = setBool("httpsHintHidden", v)

    /** The newest Aspida version a notification was shown for, and when updates were last checked. */
    var updateNotified: String
        get() = sp.getString("updateNotified", "") ?: ""
        set(v) = p.edit().putString("updateNotified", v).apply()

    var updateCheckedAt: Long
        get() = sp.getLong("updateCheckedAt", 0)
        set(v) = p.edit().putLong("updateCheckedAt", v).apply()

    /** The user saved the HTTPS filtering certificate to Downloads. */
    var httpsCertSaved: Boolean
        get() = bool("httpsCertSaved", false)
        set(v) = setBool("httpsCertSaved", v)

    /** Sites never filtered by HTTPS filtering (besides the built-in banks and payments). */
    var httpsExcluded: List<String>
        get() = lines("httpsExcluded")
        set(v) = setLines("httpsExcluded", v)

    var dnsChoice: DnsChoice
        get() = runCatching { DnsChoice.valueOf(sp.getString("dns", "") ?: "") }.getOrDefault(DnsChoice.TUNNEL)
        set(v) {
            p.edit().putString("dns", v.name).apply(); changed()
        }

    var customDns: String
        get() = sp.getString("customDns", "") ?: ""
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
        get() = sp.getString("theme", "system") ?: "system"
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
        val o = JSONObject(sp.getString("rules", "{}") ?: "{}")
        return o.keys().asSequence().associateWith { k ->
            val r = o.getJSONObject(k)
            AppRule(r.optBoolean("w"), r.optBoolean("m"), r.optBoolean("b"))
        }
    }

    /**
     * Apps that can't work inside any VPN skip it from the start (once: the user can change it in
     * Apps). Android Auto refuses to connect to the car while a VPN is on ("error 21").
     */
    val vpnIncompatible = listOf("com.google.android.projection.gearhead")

    fun addDefaultSkips() {
        val done = sp.getStringSet("defaultSkipsDone", emptySet()) ?: emptySet()
        val todo = vpnIncompatible.filter { it !in done }
        if (todo.isEmpty()) return
        val current = rules()
        setRules(todo.filter { current[it] == null }.associateWith { AppRule(bypass = true) })
        p.edit().putStringSet("defaultSkipsDone", done + todo).apply()
    }

    fun setRule(pkg: String, rule: AppRule) = setRules(mapOf(pkg to rule))

    fun setRules(changes: Map<String, AppRule>) {
        val o = JSONObject(sp.getString("rules", "{}") ?: "{}")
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
    fun listInfo(id: String): Pair<Long, Int> = sp.getLong("listTime.$id", 0) to sp.getInt("listCount.$id", 0)
    fun setListInfo(id: String, time: Long, count: Int) {
        p.edit().putLong("listTime.$id", time).putInt("listCount.$id", count).apply(); changed()
    }

    /** ETag and Last-Modified of a downloaded list, to fetch it again only when it changed. */
    fun listTag(id: String): Pair<String, String> =
        (sp.getString("listEtag.$id", "") ?: "") to (sp.getString("listModified.$id", "") ?: "")
    fun setListTag(id: String, etag: String, modified: String) {
        p.edit().putString("listEtag.$id", etag).putString("listModified.$id", modified).apply()
    }

    private fun lines(key: String) = (sp.getString(key, "") ?: "").lines().map { it.trim() }.filter { it.isNotEmpty() }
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

    fun configNames(): List<String> = sp.let { dir }.listFiles { f -> f.name.endsWith(".conf") }
        ?.map { it.name.removeSuffix(".conf") }?.sortedBy { it.lowercase() } ?: emptyList()

    fun configText(name: String): String? = sp.let { File(dir, "$name.conf") }.takeIf { it.exists() }?.readText()

    /** Saves a configuration (after checking it); returns the name used. */
    /** A server name that is safe as a file name: letters of any language, digits, space, _ . - */
    fun cleanName(name: String) =
        name.replace(Regex("[^\\p{L}\\p{N} _.-]"), "").replace(Regex("\\s+"), " ").trim().trim('.').trim().take(40)

    fun saveConfig(name: String, text: String): String {
        WgConfig.parse(text)
        val base = cleanName(name).ifEmpty { "tunnel" }
        // Never overwrite another configuration: "home", "home 2", "home 3", …
        var clean = base
        var n = 2
        while (File(dir, "$clean.conf").let { it.exists() && it.readText() != text }) clean = "$base ${n++}"
        File(dir, "$clean.conf").writeText(text)
        if (activeConfig.isEmpty() || configText(activeConfig) == null) activeConfig = clean
        changed()
        return clean
    }

    /** Renames a server; returns the new name. Throws [IllegalArgumentException] with a message for the user. */
    fun renameConfig(old: String, new: String): String {
        val clean = cleanName(new)
        if (clean.isEmpty()) throw IllegalArgumentException("Type a name")
        if (clean == old) return old
        if (!clean.equals(old, ignoreCase = true) && configNames().any { it.equals(clean, ignoreCase = true) }) {
            throw IllegalArgumentException("There is already a server called \"$clean\"")
        }
        if (!File(dir, "$old.conf").renameTo(File(dir, "$clean.conf"))) throw IllegalArgumentException("Could not rename it")
        if (activeConfig == old) activeConfig = clean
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
