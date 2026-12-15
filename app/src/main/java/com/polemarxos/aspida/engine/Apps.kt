package com.polemarxos.aspida.engine

import android.Manifest
import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.graphics.Bitmap
import android.util.LruCache
import androidx.core.graphics.drawable.toBitmap
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.withContext

data class AppInfo(
    val pkg: String,
    val label: String,
    val uid: Int,
    val system: Boolean,
    val internet: Boolean,
)

/** The installed apps, and names for the UIDs that show up in the log. */
object Apps {
    private val _apps = MutableStateFlow<List<AppInfo>>(emptyList())
    val apps: StateFlow<List<AppInfo>> = _apps
    @Volatile private var byUid: Map<Int, List<AppInfo>> = emptyMap()
    private val icons = LruCache<String, Bitmap>(300)

    suspend fun load(ctx: Context) = withContext(Dispatchers.IO) {
        val pm = ctx.packageManager
        val list = pm.getInstalledPackages(PackageManager.GET_PERMISSIONS).mapNotNull { pi ->
            val ai = pi.applicationInfo ?: return@mapNotNull null
            if (pi.packageName == ctx.packageName) return@mapNotNull null
            AppInfo(
                pkg = pi.packageName,
                label = ai.loadLabel(pm).toString(),
                uid = ai.uid,
                system = ai.flags and (ApplicationInfo.FLAG_SYSTEM or ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) != 0,
                internet = pi.requestedPermissions?.contains(Manifest.permission.INTERNET) == true,
            )
        }.sortedBy { it.label.lowercase() }
        byUid = list.groupBy { it.uid }
        _apps.value = list
    }

    fun forUid(uid: Int): List<AppInfo> = byUid[uid].orEmpty()

    /** A readable name for a UID. */
    fun name(uid: Int): String = when (uid) {
        -1 -> "Unknown"
        0 -> "Root"
        1000 -> "Android system"
        1001 -> "Phone"
        1013 -> "Media server"
        1020 -> "Multicast DNS"
        1021 -> "GPS"
        1051 -> "DNS resolver"
        1052 -> "Network stack"
        1073 -> "Network stack"
        9999 -> "Nobody"
        else -> byUid[uid]?.let { apps ->
            if (apps.size == 1) apps[0].label else apps.minBy { it.label.length }.label + " (+${apps.size - 1})"
        } ?: "App $uid"
    }

    fun icon(ctx: Context, pkg: String): Bitmap? {
        icons.get(pkg)?.let { return it }
        return try {
            val px = (40 * ctx.resources.displayMetrics.density).toInt()
            ctx.packageManager.getApplicationIcon(pkg).toBitmap(px, px).also { icons.put(pkg, it) }
        } catch (_: Exception) {
            null
        }
    }

    /** UID → rule, for the engine. Apps that share a UID are blocked if any of them is. */
    fun uidRules(rules: Map<String, AppRule>): Map<Int, AppRule> {
        val out = HashMap<Int, AppRule>()
        for (app in _apps.value) {
            val r = rules[app.pkg] ?: continue
            val prev = out[app.uid] ?: AppRule()
            out[app.uid] = AppRule(prev.wifi || r.wifi, prev.mobile || r.mobile, prev.bypass || r.bypass)
        }
        return out
    }
}
