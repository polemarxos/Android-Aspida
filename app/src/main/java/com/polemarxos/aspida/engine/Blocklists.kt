package com.polemarxos.aspida.engine

import android.content.Context
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.withContext
import okhttp3.OkHttpClient
import okhttp3.Request
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.util.concurrent.TimeUnit

/** Groups of lists, as uBlock Origin shows them. */
enum class ListCategory(val label: String, val description: String) {
    BUILTIN("Built-in", "uBlock Origin's own lists"),
    ADS("Ads", "Ads in apps, games and websites"),
    PRIVACY("Privacy", "Trackers and analytics"),
    MULTIPURPOSE("Multipurpose", "Ad and tracker servers"),
    COOKIES("Cookie notices", "Cookie pop-ups"),
    ANNOYANCES("Annoyances", "Pop-ups, newsletters, chat boxes and app banners"),
    REGIONS("Regions, languages", "Ads on sites in other languages"),
    APPS("Apps and phone", "Ads, trackers and phone-maker data in apps"),
}

/**
 * A block list: one switch, one or more files ([urls]). The same file in two lists is
 * downloaded and loaded once. [defaultOn]: on for a new installation.
 */
data class BlockList(
    val id: String,
    val name: String,
    val description: String,
    val category: ListCategory,
    val defaultOn: Boolean,
    val urls: List<String>,
    /** Only for apps (and browsers Aspida doesn't filter): filtered browsers keep uBlock's lists. */
    val appsOnly: Boolean = false,
)

private const val UA = "https://ublockorigin.github.io/uAssets/"
private const val AG = "https://filters.adtidy.org/extension/ublock/filters/"

object Blocklists {
    // The lists uBlock Origin uses, from the same addresses.
    val all = listOf(
        BlockList("ubo", "uBlock filters", "Ads, privacy, bad sites, quick fixes and fixes for broken pages",
            ListCategory.BUILTIN, true, listOf(UA + "filters/filters.txt", UA + "filters/badware.txt",
                UA + "filters/privacy.txt", UA + "filters/quick-fixes.txt", UA + "filters/unbreak.txt")),

        BlockList("easylist", "EasyList", "The main ad list",
            ListCategory.ADS, true, listOf(UA + "thirdparties/easylist.txt")),
        BlockList("ag-mobile", "AdGuard – Mobile Ads", "Ads in mobile sites and apps",
            ListCategory.ADS, true, listOf(AG + "11.txt")),

        BlockList("easyprivacy", "EasyPrivacy", "Trackers and analytics",
            ListCategory.PRIVACY, true, listOf(UA + "thirdparties/easyprivacy.txt")),

        BlockList("plowe", "Peter Lowe's list", "Ad and tracking servers",
            ListCategory.MULTIPURPOSE, true,
            listOf("https://pgl.yoyo.org/adservers/serverlist.php?hostformat=hosts&showintro=1&mimetype=plaintext")),

        BlockList("cookies-easylist", "EasyList/uBO – Cookie Notices", "Cookie pop-ups",
            ListCategory.COOKIES, true, listOf(UA + "thirdparties/easylist-cookies.txt", UA + "filters/annoyances-cookies.txt")),
        BlockList("cookies-adguard", "AdGuard/uBO – Cookie Notices", "Cookie pop-ups",
            ListCategory.COOKIES, true, listOf(AG + "18.txt", UA + "filters/annoyances-cookies.txt")),

        BlockList("annoy-easylist", "EasyList – Annoyances", "Chat boxes, newsletters, notifications, AI widgets and more",
            ListCategory.ANNOYANCES, true, listOf(UA + "thirdparties/easylist-annoyances.txt", UA + "thirdparties/easylist-chat.txt",
                UA + "thirdparties/easylist-ai.txt", UA + "thirdparties/easylist-newsletters.txt", UA + "thirdparties/easylist-notifications.txt")),
        BlockList("annoy-adguard", "AdGuard – Annoyances", "Pop-up overlays, app banners, widgets and more",
            ListCategory.ANNOYANCES, true, listOf(AG + "19.txt", AG + "20.txt", AG + "21.txt", AG + "22.txt")),
        BlockList("annoy-ubo", "uBlock filters – Annoyances", "Annoyances uBlock Origin blocks",
            ListCategory.ANNOYANCES, true, listOf(UA + "filters/annoyances.txt")),

        BlockList("greek", "Greek AdBlock Filter", "Ads on Greek and Cypriot sites",
            ListCategory.REGIONS, true, listOf("https://www.void.gr/kargig/void-gr-filters.txt")),

        BlockList("ag-dns", "AdGuard DNS filter", "Ad, tracker and phone-maker data servers used by apps",
            ListCategory.APPS, true, listOf("https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt"), appsOnly = true),
    )

    private val _total = MutableStateFlow(0)
    /** Entries in the active block list. */
    val total: StateFlow<Int> = _total

    /** For the store screenshots only. */
    internal fun showDemo(total: Int) {
        _total.value = total
    }

    private val _busy = MutableStateFlow(false)
    val busy: StateFlow<Boolean> = _busy

    val http: OkHttpClient by lazy {
        OkHttpClient.Builder().connectTimeout(20, TimeUnit.SECONDS).readTimeout(60, TimeUnit.SECONDS).build()
    }

    private fun dir(ctx: Context) = File(ctx.filesDir, "lists").apply { mkdirs() }
    /** The downloaded copy of one address (named after it, so lists can share it). */
    fun fileOf(ctx: Context, url: String) = File(dir(ctx), "u" + sha(url) + ".txt")
    fun files(ctx: Context, l: BlockList) = l.urls.map { fileOf(ctx, it) }
    fun downloaded(ctx: Context, l: BlockList) = files(ctx, l).all { it.exists() }
    private fun sha(s: String) = java.security.MessageDigest.getInstance("SHA-1").digest(s.toByteArray())
        .take(8).joinToString("") { "%02x".format(it) }

    fun enabled(list: BlockList) = Store.listEnabled(list.id, list.defaultOn)
    fun inCategory(c: ListCategory) = all.filter { it.category == c }
    fun categoryOn(c: ListCategory) = inCategory(c).any { enabled(it) }

    /** Turns a category on (its recommended lists, or all of them if none is) or off. */
    fun setCategory(c: ListCategory, on: Boolean) {
        val lists = inCategory(c)
        val pick = if (on) lists.filter { it.defaultOn }.ifEmpty { lists } else emptyList()
        for (l in lists) Store.setListEnabled(l.id, l in pick)
    }

    private fun copyAsset(ctx: Context, asset: String, target: File): File {
        val stamp = ctx.packageManager.getPackageInfo(ctx.packageName, 0).lastUpdateTime
        if (!target.exists() || target.lastModified() < stamp) {
            ctx.assets.open(asset).use { input -> target.outputStream().use { input.copyTo(it) } }
        }
        return target
    }

    /** Removes lists of older versions and leftovers. */
    private fun cleanUp(ctx: Context) {
        val keep = all.flatMap { files(ctx, it) }.map { it.name }.toSet() + "builtin.txt"
        dir(ctx).listFiles()?.forEach { if (it.name !in keep && !it.name.endsWith(".part")) it.delete() }
    }

    /** Loads the enabled lists, Aspida's own rules and the user's own entries into the engine. */
    suspend fun apply(ctx: Context) = withContext(Dispatchers.IO) {
        if (!Native.available()) return@withContext
        cleanUp(ctx)
        val paths = LinkedHashSet<String>()
        // Aspida's own rules: always (small; fixes the lists can't, like ad servers that change name).
        paths += copyAsset(ctx, "builtin-blocklist.txt", File(dir(ctx), "builtin.txt")).absolutePath
        val appPaths = LinkedHashSet<String>()
        for (l in all) {
            if (!enabled(l)) continue
            for (f in files(ctx, l)) if (f.exists()) (if (l.appsOnly) appPaths else paths) += f.absolutePath
        }
        val js = JSONObject()
            .put("files", JSONArray(paths.toList()))
            .put("appFiles", JSONArray(appPaths.toList()))
            .put("block", JSONArray(Store.blockedDomains))
            .put("allow", JSONArray(Store.allowedDomains))
            // The rules for inside pages only when page filtering can work (they take memory).
            .put("pages", Store.httpsFilter && HttpsFilter.certInstalled(ctx))
        _total.value = Native.loadBlocklist(js.toString()).coerceAtLeast(0)
    }

    /** Downloads one list (all its files). Returns an error message or null. */
    suspend fun download(ctx: Context, list: BlockList): String? = withContext(Dispatchers.IO) {
        for (url in list.urls) downloadFile(ctx, list.name, url)?.let { return@withContext it }
        // How many servers Aspida can block with it (rules for parts of pages don't count).
        val count = if (Native.available()) files(ctx, list).sumOf { Native.countList(it.absolutePath).coerceAtLeast(0) } else 0
        Store.setListInfo(list.id, System.currentTimeMillis(), count)
        null
    }

    private fun downloadFile(ctx: Context, name: String, url: String): String? {
        val target = fileOf(ctx, url)
        val key = target.nameWithoutExtension
        return try {
            val have = target.exists()
            val req = Request.Builder().url(url).header("User-Agent", "Aspida-Android").apply {
                // Ask only for a newer copy: an unchanged list is neither downloaded nor written again.
                if (have) {
                    Store.listTag(key).first.takeIf { it.isNotEmpty() }?.let { header("If-None-Match", it) }
                    Store.listTag(key).second.takeIf { it.isNotEmpty() }?.let { header("If-Modified-Since", it) }
                }
            }.build()
            http.newCall(req).execute().use { resp ->
                if (resp.code == 304 && have) return null
                if (!resp.isSuccessful) return "$name: server answered ${resp.code}"
                val part = File(dir(ctx), "$key.part")
                resp.body!!.byteStream().use { input -> part.outputStream().use { input.copyTo(it) } }
                if (part.length() < 100 || !looksLikeList(part)) {
                    part.delete()
                    return "$name: the download is not a block list"
                }
                includeParts(url, part)?.let { part.delete(); return "$name: $it" }
                part.renameTo(target)
                Store.setListTag(key, resp.header("ETag") ?: "", resp.header("Last-Modified") ?: "")
            }
            null
        } catch (e: Exception) {
            "$name: ${e.message ?: e.javaClass.simpleName}"
        }
    }

    /**
     * uBlock lists pull in more files ("!#include filters-2024.txt", next to the list). They are
     * downloaded and put in place of that line, as uBlock does. Returns an error or null.
     */
    private fun includeParts(url: String, file: File, depth: Int = 0): String? {
        val lines = file.readLines()
        if (lines.none { it.startsWith("!#include ") }) return null
        val base = url.substringBefore('?').substringBeforeLast('/') + "/"
        val tmp = File(file.path + ".inc")
        tmp.bufferedWriter().use { out ->
            for (line in lines) {
                val name = line.removePrefix("!#include ").trim()
                if (!line.startsWith("!#include ") || name.contains("..") || name.contains("://")) {
                    out.write(line); out.newLine(); continue
                }
                val sub = File(file.path + ".sub")
                http.newCall(Request.Builder().url(base + name).header("User-Agent", "Aspida-Android").build()).execute().use { resp ->
                    if (!resp.isSuccessful) return "$name: server answered ${resp.code}"
                    resp.body!!.byteStream().use { input -> sub.outputStream().use { input.copyTo(it) } }
                }
                if (depth < 2) includeParts(base + name, sub, depth + 1)?.let { return it }
                sub.bufferedReader().use { it.copyTo(out) }
                out.newLine()
                sub.delete()
            }
        }
        tmp.renameTo(file)
        return null
    }

    /** A filter list or hosts file (not an error page). */
    private fun looksLikeList(f: File): Boolean {
        val head = f.bufferedReader().use { r -> CharArray(4096).let { it.concatToString(0, r.read(it).coerceAtLeast(0)) } }
        return !head.trimStart().startsWith("<") || head.contains("[Adblock", ignoreCase = true)
    }

    /** Downloads the enabled lists ([onlyMissing]: only those never downloaded) and applies them. */
    suspend fun updateAll(ctx: Context, onlyMissing: Boolean = false): List<String> {
        _busy.value = true
        try {
            val errors = mutableListOf<String>()
            for (l in all) {
                if (!enabled(l)) continue
                if (onlyMissing && downloaded(ctx, l)) continue
                download(ctx, l)?.let { errors += it }
            }
            apply(ctx)
            return errors
        } finally {
            _busy.value = false
        }
    }

    /** Weekly refresh of the lists, when enabled; lists never downloaded are fetched at once. */
    suspend fun refreshIfOld(ctx: Context) {
        val week = 7L * 24 * 3600 * 1000
        val now = System.currentTimeMillis()
        val downloadable = all.filter { enabled(it) }
        val missing = downloadable.any { !downloaded(ctx, it) }
        val old = downloadable.any { now - Store.listInfo(it.id).first > week }
        if (old && Store.autoUpdateLists) updateAll(ctx) else if (missing) updateAll(ctx, onlyMissing = true)
    }
}
