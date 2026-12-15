package com.polemarxos.aspida.engine

import android.content.Context
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import org.json.JSONObject
import java.io.File

/**
 * Keeps the statistics (counters per app and in total) across app updates and restarts.
 * One small file (a few KB), written at most every 15 minutes and only when something changed,
 * plus when protection stops — so the phone's storage isn't worn. The log itself is never written.
 */
object StatsStore {
    private const val SAVE_EVERY = 15 * 60 * 1000L

    private var restored = false
    private var lastSave = 0L
    private var lastSaved: String? = null

    private val _since = MutableStateFlow(0L)
    /** When counting started (ms), 0 if unknown. */
    val since: StateFlow<Long> = _since

    private fun file(ctx: Context) = File(ctx.filesDir, "stats.json")

    /** Loads the saved counters into the engine, once per app start. */
    @Synchronized
    fun restore(ctx: Context) {
        if (restored || !Native.available()) return
        restored = true
        val f = file(ctx)
        var since = 0L
        if (f.exists()) {
            runCatching {
                val o = JSONObject(f.readText())
                o.optJSONObject("stats")?.let { Native.restoreStats(it.toString()) }
                since = o.optLong("since")
            }
        }
        _since.value = if (since > 0) since else System.currentTimeMillis()
        lastSaved = Native.stats()
        lastSave = System.currentTimeMillis()
    }

    /** Saves the counters if they changed and [minGapMs] passed since the last save. */
    @Synchronized
    fun save(ctx: Context, minGapMs: Long = SAVE_EVERY) {
        if (!restored || !Native.available()) return
        val now = System.currentTimeMillis()
        if (now - lastSave < minGapMs) return
        val stats = Native.stats()
        lastSave = now
        if (stats == lastSaved) return
        runCatching {
            val o = JSONObject().put("since", _since.value).put("stats", JSONObject(stats))
            val tmp = File(ctx.filesDir, "stats.json.tmp")
            tmp.writeText(o.toString())
            tmp.renameTo(file(ctx))
            lastSaved = stats
        }
    }

    /** For the store screenshots only. */
    internal fun showDemo(since: Long) {
        _since.value = since
    }

    /** Sets every counter back to zero. */
    @Synchronized
    fun reset(ctx: Context) {
        if (!Native.available()) return
        Native.resetStats()
        _since.value = System.currentTimeMillis()
        lastSaved = null
        lastSave = 0
        restored = true
        save(ctx, 0)
        LogStore.poll()
    }
}
