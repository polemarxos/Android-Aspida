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

/** An ad / tracker block list that can be downloaded. */
data class BlockList(val id: String, val name: String, val description: String, val url: String, val defaultOn: Boolean)

object Blocklists {
    val all = listOf(
        BlockList(
            "adguard", "AdGuard DNS filter", "Ads and trackers, made for DNS blocking (recommended)",
            "https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt", true,
        ),
        BlockList(
            "stevenblack", "StevenBlack hosts", "Ads and malware, a widely used hosts file",
            "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts", true,
        ),
        BlockList(
            "hagezi-pro", "HaGeZi Pro", "Ads, tracking, metrics, phishing; stronger (may break a few sites)",
            "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/pro.txt", false,
        ),
        BlockList(
            "hagezi-tif", "HaGeZi Threat Intelligence", "Malware, phishing, scam and crypto-mining servers",
            "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/tif.mini.txt", false,
        ),
        BlockList(
            "oisd", "OISD small", "Ads and trackers, tuned to break nothing",
            "https://small.oisd.nl/", false,
        ),
        BlockList(
            "hagezi-xiaomi", "HaGeZi Xiaomi trackers", "Xiaomi / HyperOS telemetry (for Xiaomi phones)",
            "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/native.xiaomi.txt", false,
        ),
    )

    private val _total = MutableStateFlow(0)
    /** Entries in the active block list. */
    val total: StateFlow<Int> = _total

    private val _busy = MutableStateFlow(false)
    val busy: StateFlow<Boolean> = _busy

    val http: OkHttpClient by lazy {
        OkHttpClient.Builder().connectTimeout(20, TimeUnit.SECONDS).readTimeout(60, TimeUnit.SECONDS).build()
    }

    private fun dir(ctx: Context) = File(ctx.filesDir, "lists").apply { mkdirs() }
    fun file(ctx: Context, id: String) = File(dir(ctx), "$id.txt")

    fun enabled(list: BlockList) = Store.listEnabled(list.id, list.defaultOn)

    private fun builtin(ctx: Context): File {
        val f = File(dir(ctx), "builtin.txt")
        if (!f.exists() || f.lastModified() < ctx.packageManager.getPackageInfo(ctx.packageName, 0).lastUpdateTime) {
            ctx.assets.open("builtin-blocklist.txt").use { input -> f.outputStream().use { input.copyTo(it) } }
        }
        return f
    }

    /** Loads the enabled lists and the user's own entries into the engine. */
    suspend fun apply(ctx: Context) = withContext(Dispatchers.IO) {
        if (!Native.available()) return@withContext
        val files = JSONArray().put(builtin(ctx).absolutePath)
        for (l in all) if (enabled(l)) file(ctx, l.id).takeIf { it.exists() }?.let { files.put(it.absolutePath) }
        val js = JSONObject()
            .put("files", files)
            .put("block", JSONArray(Store.blockedDomains))
            .put("allow", JSONArray(Store.allowedDomains))
        _total.value = Native.loadBlocklist(js.toString()).coerceAtLeast(0)
    }

    /** Downloads one list. Returns an error message or null. */
    suspend fun download(ctx: Context, list: BlockList): String? = withContext(Dispatchers.IO) {
        try {
            val req = Request.Builder().url(list.url).header("User-Agent", "Aspida-Android").build()
            http.newCall(req).execute().use { resp ->
                if (!resp.isSuccessful) return@withContext "${list.name}: server answered ${resp.code}"
                val part = File(dir(ctx), "${list.id}.part")
                resp.body!!.byteStream().use { input -> part.outputStream().use { input.copyTo(it) } }
                val count = part.useLines { lines ->
                    lines.count { l -> val t = l.trim(); t.isNotEmpty() && t[0] != '#' && t[0] != '!' && t[0] != '[' }
                }
                if (count < 10) {
                    part.delete()
                    return@withContext "${list.name}: the download is not a block list"
                }
                part.renameTo(file(ctx, list.id))
                Store.setListInfo(list.id, System.currentTimeMillis(), count)
            }
            null
        } catch (e: Exception) {
            "${list.name}: ${e.message ?: e.javaClass.simpleName}"
        }
    }

    /** Downloads the enabled lists ([onlyMissing]: only those never downloaded) and applies them. */
    suspend fun updateAll(ctx: Context, onlyMissing: Boolean = false): List<String> {
        _busy.value = true
        try {
            val errors = mutableListOf<String>()
            for (l in all) {
                if (!enabled(l)) continue
                if (onlyMissing && file(ctx, l.id).exists()) continue
                download(ctx, l)?.let { errors += it }
            }
            apply(ctx)
            return errors
        } finally {
            _busy.value = false
        }
    }

    /** Weekly refresh of the lists, when enabled. */
    suspend fun refreshIfOld(ctx: Context) {
        val week = 7L * 24 * 3600 * 1000
        val now = System.currentTimeMillis()
        val old = all.any { enabled(it) && (now - Store.listInfo(it.id).first > week || !file(ctx, it.id).exists()) }
        if (old && Store.autoUpdateLists) updateAll(ctx) else if (all.any { enabled(it) && !file(ctx, it.id).exists() }) updateAll(ctx, onlyMissing = true)
    }
}
