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

/** What a group of lists blocks, as in AdGuard. */
enum class ListCategory(val label: String, val description: String) {
    ADS("Ads", "Ads in apps, games and websites"),
    TRACKERS("Trackers", "Services that follow what you do"),
    SOCIAL("Social widgets", "Like and share buttons"),
    ANNOYANCES("Annoyances", "Cookie pop-ups, pop-up ads and app banners"),
}

/**
 * A block list. [url] is downloaded; lists with [asset] come with the app.
 * [defaultOn]: on for a new installation.
 */
data class BlockList(
    val id: String,
    val name: String,
    val description: String,
    val category: ListCategory,
    val defaultOn: Boolean,
    val url: String? = null,
    val asset: String? = null,
)

object Blocklists {
    val all = listOf(
        BlockList("adguard-dns", "AdGuard DNS filter", "Ads and trackers (recommended)",
            ListCategory.ADS, true, url = "https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt"),
        BlockList("ag-mobile", "AdGuard Mobile Ads", "Ads in mobile apps and games",
            ListCategory.ADS, true, url = "https://filters.adtidy.org/extension/ublock/filters/11.txt"),
        BlockList("easylist", "EasyList", "Popular ad list",
            ListCategory.ADS, true, url = "https://easylist.to/easylist/easylist.txt"),
        BlockList("ubo-filters", "uBlock filters", "uBlock Origin's own ad list",
            ListCategory.ADS, true, url = "https://ublockorigin.github.io/uAssets/filters/filters.txt"),
        BlockList("ubo-unbreak", "uBlock Unbreak", "Fixes pages that other lists break",
            ListCategory.ADS, true, url = "https://ublockorigin.github.io/uAssets/filters/unbreak.txt"),
        BlockList("ubo-quick", "uBlock Quick fixes", "Fast fixes for new ads and broken pages",
            ListCategory.ADS, true, url = "https://ublockorigin.github.io/uAssets/filters/quick-fixes.txt"),
        BlockList("ubo-badware", "uBlock Badware risks", "Scam and fake download sites",
            ListCategory.ADS, true, url = "https://ublockorigin.github.io/uAssets/filters/badware.txt"),
        BlockList("ag-base", "AdGuard Base", "More ads",
            ListCategory.ADS, false, url = "https://filters.adtidy.org/extension/ublock/filters/2.txt"),

        BlockList("easyprivacy", "EasyPrivacy", "Trackers and analytics",
            ListCategory.TRACKERS, true, url = "https://easylist.to/easylist/easyprivacy.txt"),
        BlockList("ag-tracking", "AdGuard Tracking Protection", "More trackers (big list)",
            ListCategory.TRACKERS, true, url = "https://filters.adtidy.org/extension/ublock/filters/3.txt"),
        BlockList("ubo-privacy", "uBlock Privacy", "uBlock Origin's own tracker list",
            ListCategory.TRACKERS, true, url = "https://ublockorigin.github.io/uAssets/filters/privacy.txt"),

        BlockList("social-widgets", "Share buttons", "Share buttons and embedded posts. Also stops \"Log in with Facebook\" on websites.",
            ListCategory.SOCIAL, false, asset = "social-widgets.txt"),
        BlockList("ag-social", "AdGuard Social Media", "Social media buttons",
            ListCategory.SOCIAL, false, url = "https://filters.adtidy.org/extension/ublock/filters/4.txt"),
        BlockList("fanboy-social", "EasyList Fanboy's Social", "Social media buttons",
            ListCategory.SOCIAL, false, url = "https://easylist.to/easylist/fanboy-social.txt"),

        BlockList("ag-cookies", "AdGuard Cookie Notices", "Cookie pop-ups",
            ListCategory.ANNOYANCES, true, url = "https://filters.adtidy.org/extension/ublock/filters/18.txt"),
        BlockList("fanboy-cookie", "EasyList Cookie List", "Cookie pop-ups",
            ListCategory.ANNOYANCES, true, url = "https://secure.fanboy.co.nz/fanboy-cookiemonster.txt"),
        BlockList("ubo-cookies", "uBlock Cookie Notices", "More cookie pop-ups",
            ListCategory.ANNOYANCES, true, url = "https://ublockorigin.github.io/uAssets/filters/annoyances-cookies.txt"),
        BlockList("ag-popups", "AdGuard Popups", "Pop-up ads",
            ListCategory.ANNOYANCES, false, url = "https://filters.adtidy.org/extension/ublock/filters/19.txt"),
        BlockList("ag-appbanners", "AdGuard Mobile App Banners", "\"Get our app\" banners",
            ListCategory.ANNOYANCES, false, url = "https://filters.adtidy.org/extension/ublock/filters/20.txt"),
        BlockList("fanboy-annoy", "EasyList Fanboy's Annoyance", "Pop-ups, newsletters and chat boxes",
            ListCategory.ANNOYANCES, false, url = "https://secure.fanboy.co.nz/fanboy-annoyance.txt"),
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
    fun file(ctx: Context, id: String) = File(dir(ctx), "$id.txt")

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

    /** Removes lists of older versions (StevenBlack, HaGeZi, OISD) and leftovers. */
    private fun cleanUp(ctx: Context) {
        val keep = all.map { "${it.id}.txt" }.toSet() + "builtin.txt"
        dir(ctx).listFiles()?.forEach { if (it.name !in keep) it.delete() }
    }

    /** Loads the enabled lists and the user's own entries into the engine. */
    suspend fun apply(ctx: Context) = withContext(Dispatchers.IO) {
        if (!Native.available()) return@withContext
        cleanUp(ctx)
        val files = JSONArray()
        for (l in all) {
            if (!enabled(l)) continue
            val f = if (l.asset != null) copyAsset(ctx, l.asset, file(ctx, l.id)) else file(ctx, l.id)
            if (f.exists()) files.put(f.absolutePath)
        }
        // Until the first lists are downloaded, a small list that comes with the app blocks the worst.
        if (all.none { enabled(it) && it.url != null && file(ctx, it.id).exists() }) {
            files.put(copyAsset(ctx, "builtin-blocklist.txt", File(dir(ctx), "builtin.txt")).absolutePath)
        }
        val js = JSONObject()
            .put("files", files)
            .put("block", JSONArray(Store.blockedDomains))
            .put("allow", JSONArray(Store.allowedDomains))
            // The rules for inside pages only when page filtering can work (they take memory).
            .put("pages", Store.httpsFilter && HttpsFilter.certInstalled(ctx))
        _total.value = Native.loadBlocklist(js.toString()).coerceAtLeast(0)
        // Counts for the lists that come with the app.
        for (l in all) if (l.asset != null && Store.listInfo(l.id).second == 0 && file(ctx, l.id).exists()) {
            Store.setListInfo(l.id, file(ctx, l.id).lastModified(), Native.countList(file(ctx, l.id).absolutePath).coerceAtLeast(0))
        }
    }

    /** Downloads one list. Returns an error message or null. */
    suspend fun download(ctx: Context, list: BlockList): String? = withContext(Dispatchers.IO) {
        val url = list.url ?: return@withContext null
        try {
            val have = file(ctx, list.id).exists()
            val req = Request.Builder().url(url).header("User-Agent", "Aspida-Android").apply {
                // Ask only for a newer copy: an unchanged list is neither downloaded nor written again.
                // Only for a copy from the same address (a list that moved is downloaded again).
                if (have && Store.listUrl(list.id) == url) {
                    Store.listTag(list.id).first.takeIf { it.isNotEmpty() }?.let { header("If-None-Match", it) }
                    Store.listTag(list.id).second.takeIf { it.isNotEmpty() }?.let { header("If-Modified-Since", it) }
                }
            }.build()
            http.newCall(req).execute().use { resp ->
                if (resp.code == 304 && have) {
                    Store.setListInfo(list.id, System.currentTimeMillis(), Store.listInfo(list.id).second)
                    return@withContext null
                }
                if (!resp.isSuccessful) return@withContext "${list.name}: server answered ${resp.code}"
                val part = File(dir(ctx), "${list.id}.part")
                resp.body!!.byteStream().use { input -> part.outputStream().use { input.copyTo(it) } }
                // How many servers Aspida can block with it (rules for parts of pages don't count).
                val count = if (Native.available()) Native.countList(part.absolutePath) else -1
                if (count == 0 || part.length() < 100) {
                    part.delete()
                    return@withContext "${list.name}: the download is not a block list"
                }
                part.renameTo(file(ctx, list.id))
                Store.setListInfo(list.id, System.currentTimeMillis(), count.coerceAtLeast(0))
                Store.setListTag(list.id, resp.header("ETag") ?: "", resp.header("Last-Modified") ?: "")
                Store.setListUrl(list.id, url)
            }
            null
        } catch (e: Exception) {
            "${list.name}: ${e.message ?: e.javaClass.simpleName}"
        }
    }

    /** Never downloaded, or downloaded from an address the list no longer uses. */
    private fun missing(ctx: Context, l: BlockList) = !file(ctx, l.id).exists() || Store.listUrl(l.id) != l.url

    /** Downloads the enabled lists ([onlyMissing]: only those never downloaded) and applies them. */
    suspend fun updateAll(ctx: Context, onlyMissing: Boolean = false): List<String> {
        _busy.value = true
        try {
            val errors = mutableListOf<String>()
            for (l in all) {
                if (!enabled(l) || l.url == null) continue
                if (onlyMissing && !missing(ctx, l)) continue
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
        val downloadable = all.filter { enabled(it) && it.url != null }
        val missing = downloadable.any { missing(ctx, it) }
        val old = downloadable.any { now - Store.listInfo(it.id).first > week }
        if (old && Store.autoUpdateLists) updateAll(ctx) else if (missing) updateAll(ctx, onlyMissing = true)
    }
}
