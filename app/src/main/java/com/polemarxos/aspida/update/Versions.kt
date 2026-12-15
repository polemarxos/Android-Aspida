package com.polemarxos.aspida.update

import org.json.JSONObject

/** Version and release helpers for the self-updater. Pure Kotlin + org.json (unit tested). */
object Versions {
    /** "v1.2.3" / "1.2.3" → [1, 2, 3]. Non-numeric parts are dropped ("1.2.3-beta" → [1, 2, 3]). */
    fun parse(version: String): List<Int> =
        version.trim().removePrefix("v").removePrefix("V")
            .split('.', '-', '+')
            .mapNotNull { it.toIntOrNull() }

    /** Numeric compare, so 1.10.0 > 1.9.9. */
    fun compare(a: String, b: String): Int {
        val x = parse(a)
        val y = parse(b)
        for (i in 0 until maxOf(x.size, y.size)) {
            val c = (x.getOrElse(i) { 0 }).compareTo(y.getOrElse(i) { 0 })
            if (c != 0) return c
        }
        return 0
    }

    fun isNewer(candidate: String, current: String) = compare(candidate, current) > 0

    data class Asset(val name: String, val url: String, val size: Long)

    data class Release(val version: String, val notes: String, val pageUrl: String, val assets: List<Asset>)

    /** GitHub "releases/latest" JSON → [Release]. */
    fun parseRelease(json: String): Release {
        val o = JSONObject(json)
        val arr = o.optJSONArray("assets")
        val assets = (0 until (arr?.length() ?: 0)).mapNotNull { i ->
            val a = arr!!.optJSONObject(i) ?: return@mapNotNull null
            Asset(a.optString("name"), a.optString("browser_download_url"), a.optLong("size"))
        }
        return Release(
            version = o.optString("tag_name").removePrefix("v"),
            notes = o.optString("body"),
            pageUrl = o.optString("html_url"),
            assets = assets,
        )
    }

    /**
     * The APK that fits this phone: Aspida-<abi>.apk for the first supported ABI that has one,
     * otherwise the universal Aspida.apk.
     */
    fun pickApk(assets: List<Asset>, supportedAbis: List<String>): Asset? {
        val apks = assets.filter { it.name.endsWith(".apk", ignoreCase = true) }
        for (prefix in listOf("Aspida")) {
            for (abi in supportedAbis) {
                apks.firstOrNull { it.name.equals("$prefix-$abi.apk", ignoreCase = true) }?.let { return it }
            }
            apks.firstOrNull { it.name.equals("$prefix.apk", ignoreCase = true) }?.let { return it }
        }
        return apks.firstOrNull()
    }

    /** Release text without the "Which file?" footer, for the update dialog. */
    fun shortNotes(notes: String): String =
        notes.substringBefore("### Which file").trim().ifEmpty { "Bug fixes and improvements." }
}
