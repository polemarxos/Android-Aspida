package com.polemarxos.aspida.engine

import android.Manifest
import android.app.AppOpsManager
import android.content.Context
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.content.pm.PermissionInfo
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.sync.withPermit
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.util.zip.ZipFile

/** Finds tracker libraries in .dex files by the package names of their classes. Pure Kotlin (unit tested). */
object DexScanner {
    private fun u32(b: ByteArray, o: Int) =
        (b[o].toInt() and 0xff) or ((b[o + 1].toInt() and 0xff) shl 8) or
            ((b[o + 2].toInt() and 0xff) shl 16) or ((b[o + 3].toInt() and 0xff) shl 24)

    /** The trackers whose classes are in this .dex file. */
    fun trackers(dex: ByteArray): Set<Tracker> {
        if (dex.size < 0x70 || dex[0] != 'd'.code.toByte() || dex[1] != 'e'.code.toByte() || dex[2] != 'x'.code.toByte()) return emptySet()
        val stringIdsSize = u32(dex, 0x38)
        val stringIdsOff = u32(dex, 0x3C)
        val typeIdsSize = u32(dex, 0x40)
        val typeIdsOff = u32(dex, 0x44)
        if (typeIdsOff < 0 || typeIdsSize < 0 || typeIdsOff.toLong() + typeIdsSize * 4L > dex.size) return emptySet()
        val found = HashSet<Tracker>()
        var lastPkgStart = -1
        var lastPkgLen = -1
        for (i in 0 until typeIdsSize) {
            val strIdx = u32(dex, typeIdsOff + i * 4)
            if (strIdx < 0 || strIdx >= stringIdsSize) continue
            val dataOff = u32(dex, stringIdsOff + strIdx * 4)
            if (dataOff <= 0 || dataOff >= dex.size) continue
            // uleb128 length (in UTF-16 units), then the (modified) UTF-8 bytes ending with 0
            var p = dataOff
            while (p < dex.size && dex[p].toInt() and 0x80 != 0) p++
            p++
            if (p >= dex.size || dex[p] != 'L'.code.toByte()) continue
            var end = p
            var lastSlash = -1
            while (end < dex.size && dex[end].toInt() != 0) {
                if (dex[end] == '/'.code.toByte()) lastSlash = end
                end++
            }
            if (lastSlash < 0) continue
            // Types are sorted, so classes of one package come together: check each package once.
            val len = lastSlash + 1 - p
            if (len == lastPkgLen && lastPkgStart >= 0 && regionEquals(dex, p, dex, lastPkgStart, len)) continue
            lastPkgStart = p
            lastPkgLen = len
            for ((prefix, tracker) in Trackers.prefixes) {
                if (prefix.size <= len && regionEquals(dex, p, prefix, 0, prefix.size)) found += tracker
            }
        }
        return found
    }

    private fun regionEquals(a: ByteArray, ao: Int, b: ByteArray, bo: Int, len: Int): Boolean {
        for (k in 0 until len) if (a[ao + k] != b[bo + k]) return false
        return true
    }

    /** All trackers in an installed app (its APK and split APKs). */
    fun scanApk(paths: List<String>): Set<Tracker> {
        val found = HashSet<Tracker>()
        for (path in paths) {
            ZipFile(path).use { zip ->
                for (e in zip.entries()) {
                    if (e.isDirectory || !Regex("""classes\d*\.dex""").matches(e.name)) continue
                    val bytes = zip.getInputStream(e).use { it.readBytes() }
                    found += trackers(bytes)
                }
            }
        }
        return found
    }
}

/** A permission of an app, as shown by the auditor. */
data class PermUse(val name: String, val label: String, val granted: Boolean, val sensitive: Sensitive?)

enum class Sensitive(val label: String) {
    CAMERA("Camera"), MIC("Microphone"), LOCATION("Location"), BACKGROUND_LOCATION("Location in the background"),
    CONTACTS("Contacts"), SMS("SMS"), PHONE("Phone & call log"), CALENDAR("Calendar"), STORAGE("Photos, videos, files"),
    ALL_FILES("All files"), SENSORS("Body sensors & activity"), NEARBY("Nearby devices"), NOTIFICATIONS("Notifications"),
    OVERLAY("Draw over other apps"), USAGE("App usage data"), INSTALL("Install other apps"), ACCOUNTS("Accounts"),
}

/** When an app last used the camera, the microphone or location (milliseconds; 0 = not seen). */
data class LastUse(val camera: Long = 0, val mic: Long = 0, val location: Long = 0, val activeNow: Set<String> = emptySet())

data class AppAudit(
    val app: AppInfo,
    val perms: List<PermUse>,
    /** null while the app has not been scanned yet. */
    val trackers: List<Tracker>?,
    val scanError: String? = null,
) {
    val granted get() = perms.filter { it.granted && it.sensitive != null }.mapNotNull { it.sensitive }.toSet()
}

/** App Auditor: permissions, tracker libraries and recent use of camera, microphone and location for every app. */
object Auditor {
    const val OPS_PERMISSION = "android.permission.GET_APP_OPS_STATS"

    private val _audits = MutableStateFlow<Map<String, AppAudit>>(emptyMap())
    val audits: StateFlow<Map<String, AppAudit>> = _audits
    private val _progress = MutableStateFlow<Pair<Int, Int>?>(null)
    /** (scanned, total) while scanning, else null. */
    val progress: StateFlow<Pair<Int, Int>?> = _progress
    private val _lastUse = MutableStateFlow<Map<String, LastUse>>(emptyMap())
    val lastUse: StateFlow<Map<String, LastUse>> = _lastUse
    private val _opsError = MutableStateFlow<String?>(null)
    val opsError: StateFlow<String?> = _opsError
    private val scanLock = Mutex()

    private val sensitiveOf = mapOf(
        Manifest.permission.CAMERA to Sensitive.CAMERA,
        Manifest.permission.RECORD_AUDIO to Sensitive.MIC,
        Manifest.permission.ACCESS_FINE_LOCATION to Sensitive.LOCATION,
        Manifest.permission.ACCESS_COARSE_LOCATION to Sensitive.LOCATION,
        Manifest.permission.ACCESS_BACKGROUND_LOCATION to Sensitive.BACKGROUND_LOCATION,
        Manifest.permission.READ_CONTACTS to Sensitive.CONTACTS,
        Manifest.permission.WRITE_CONTACTS to Sensitive.CONTACTS,
        Manifest.permission.GET_ACCOUNTS to Sensitive.ACCOUNTS,
        Manifest.permission.READ_SMS to Sensitive.SMS,
        Manifest.permission.SEND_SMS to Sensitive.SMS,
        Manifest.permission.RECEIVE_SMS to Sensitive.SMS,
        Manifest.permission.READ_PHONE_STATE to Sensitive.PHONE,
        Manifest.permission.READ_PHONE_NUMBERS to Sensitive.PHONE,
        Manifest.permission.CALL_PHONE to Sensitive.PHONE,
        Manifest.permission.READ_CALL_LOG to Sensitive.PHONE,
        Manifest.permission.WRITE_CALL_LOG to Sensitive.PHONE,
        Manifest.permission.READ_CALENDAR to Sensitive.CALENDAR,
        Manifest.permission.WRITE_CALENDAR to Sensitive.CALENDAR,
        Manifest.permission.READ_EXTERNAL_STORAGE to Sensitive.STORAGE,
        Manifest.permission.WRITE_EXTERNAL_STORAGE to Sensitive.STORAGE,
        "android.permission.READ_MEDIA_IMAGES" to Sensitive.STORAGE,
        "android.permission.READ_MEDIA_VIDEO" to Sensitive.STORAGE,
        "android.permission.READ_MEDIA_AUDIO" to Sensitive.STORAGE,
        "android.permission.READ_MEDIA_VISUAL_USER_SELECTED" to Sensitive.STORAGE,
        "android.permission.MANAGE_EXTERNAL_STORAGE" to Sensitive.ALL_FILES,
        Manifest.permission.BODY_SENSORS to Sensitive.SENSORS,
        Manifest.permission.ACTIVITY_RECOGNITION to Sensitive.SENSORS,
        "android.permission.BLUETOOTH_SCAN" to Sensitive.NEARBY,
        "android.permission.BLUETOOTH_CONNECT" to Sensitive.NEARBY,
        "android.permission.NEARBY_WIFI_DEVICES" to Sensitive.NEARBY,
        "android.permission.UWB_RANGING" to Sensitive.NEARBY,
        "android.permission.POST_NOTIFICATIONS" to Sensitive.NOTIFICATIONS,
        Manifest.permission.SYSTEM_ALERT_WINDOW to Sensitive.OVERLAY,
        Manifest.permission.PACKAGE_USAGE_STATS to Sensitive.USAGE,
        Manifest.permission.REQUEST_INSTALL_PACKAGES to Sensitive.INSTALL,
    )

    /** Permissions that are switched on with an app operation (special access) rather than granted. */
    private val opOf = mapOf(
        Manifest.permission.SYSTEM_ALERT_WINDOW to "android:system_alert_window",
        Manifest.permission.PACKAGE_USAGE_STATS to "android:get_usage_stats",
        "android.permission.MANAGE_EXTERNAL_STORAGE" to "android:manage_external_storage",
        Manifest.permission.REQUEST_INSTALL_PACKAGES to "android:request_install_packages",
    )

    private fun cacheFile(ctx: Context) = File(ctx.filesDir, "tracker-cache.json")

    private fun cacheKey(pi: PackageInfo) = "${pi.longVersionCode}:${pi.lastUpdateTime}"

    /** Permissions of every app (fast), then a scan of every app's code for trackers (slow, cached). */
    suspend fun refresh(ctx: Context) = withContext(Dispatchers.IO) {
        if (demo) return@withContext
        if (Apps.apps.value.isEmpty()) Apps.load(ctx)
        val pm = ctx.packageManager
        val ops = ctx.getSystemService(AppOpsManager::class.java)
        val cache = runCatching { JSONObject(cacheFile(ctx).readText()) }.getOrDefault(JSONObject())
        val byName = Trackers.all.associateBy { it.name }
        val infos = HashMap<String, PackageInfo>()
        val result = LinkedHashMap<String, AppAudit>()
        for (app in Apps.apps.value) {
            val pi = runCatching { pm.getPackageInfo(app.pkg, PackageManager.GET_PERMISSIONS) }.getOrNull() ?: continue
            infos[app.pkg] = pi
            val cached = cache.optJSONObject(app.pkg)?.takeIf { it.optString("key") == cacheKey(pi) }
            val trackers = cached?.optJSONArray("t")?.let { a -> (0 until a.length()).mapNotNull { byName[a.getString(it)] } }
            result[app.pkg] = AppAudit(app, permissions(pm, ops, pi), trackers)
        }
        _audits.value = result
        refreshLastUse(ctx)

        scanLock.withLock {
            val todo = result.values.filter { it.trackers == null }
            if (todo.isEmpty()) return@withLock
            var done = 0
            _progress.value = 0 to todo.size
            val gate = Semaphore(2)
            coroutineScope {
                todo.map { audit ->
                    async {
                        gate.withPermit {
                            val pi = infos[audit.app.pkg]!!
                            val ai = pi.applicationInfo
                            val paths = listOfNotNull(ai?.sourceDir) + (ai?.splitSourceDirs?.toList() ?: emptyList())
                            val (found, err) = try {
                                DexScanner.scanApk(paths).sortedBy { it.name } to null
                            } catch (e: Throwable) {
                                emptyList<Tracker>() to (e.message ?: e.javaClass.simpleName)
                            }
                            synchronized(this@Auditor) {
                                if (err == null) {
                                    cache.put(audit.app.pkg, JSONObject().put("key", cacheKey(pi)).put("t", JSONArray(found.map { it.name })))
                                }
                                _audits.value = _audits.value + (audit.app.pkg to audit.copy(trackers = found, scanError = err))
                                done++
                                _progress.value = done to todo.size
                            }
                        }
                    }
                }.awaitAll()
            }
            // Forget apps that are gone.
            val keep = result.keys
            for (k in cache.keys().asSequence().toList()) if (k !in keep) cache.remove(k)
            runCatching { cacheFile(ctx).writeText(cache.toString()) }
            _progress.value = null
        }
    }

    private fun permissions(pm: PackageManager, ops: AppOpsManager, pi: PackageInfo): List<PermUse> {
        val names = pi.requestedPermissions ?: return emptyList()
        val flags = pi.requestedPermissionsFlags
        val uid = pi.applicationInfo?.uid ?: -1
        return names.indices.mapNotNull { i ->
            val name = names[i]
            val info = runCatching { pm.getPermissionInfo(name, 0) }.getOrNull()
            val sensitive = sensitiveOf[name]
            val dangerous = info != null && info.protection == PermissionInfo.PROTECTION_DANGEROUS
            if (sensitive == null && !dangerous) return@mapNotNull null
            var granted = flags != null && flags[i] and PackageInfo.REQUESTED_PERMISSION_GRANTED != 0
            opOf[name]?.let { op ->
                val mode = runCatching { ops.unsafeCheckOpNoThrow(op, uid, pi.packageName) }.getOrDefault(AppOpsManager.MODE_DEFAULT)
                if (mode == AppOpsManager.MODE_ALLOWED) granted = true
                else if (mode == AppOpsManager.MODE_IGNORED || mode == AppOpsManager.MODE_ERRORED) granted = false
            }
            val label = info?.loadLabel(pm)?.toString()?.replaceFirstChar { it.uppercase() }?.takeIf { it != name }
                ?: name.substringAfterLast('.').replace('_', ' ').lowercase().replaceFirstChar { it.uppercase() }
            PermUse(name, label, granted, sensitive)
        }.sortedWith(compareBy({ !it.granted }, { it.sensitive?.ordinal ?: 99 }, { it.label }))
    }

    fun canReadOps(ctx: Context) = demo || ctx.checkSelfPermission(OPS_PERMISSION) == PackageManager.PERMISSION_GRANTED

    /**
     * When each app last used the camera, microphone and location. Android keeps this in "app operations",
     * which only apps with GET_APP_OPS_STATS may read: it can be given once from a computer with adb.
     */
    fun refreshLastUse(ctx: Context) {
        if (demo) return
        if (!canReadOps(ctx)) {
            _opsError.value = null
            return
        }
        try {
            val ops = ctx.getSystemService(AppOpsManager::class.java)
            val names = arrayOf(
                AppOpsManager.OPSTR_CAMERA, AppOpsManager.OPSTR_RECORD_AUDIO,
                AppOpsManager.OPSTR_FINE_LOCATION, AppOpsManager.OPSTR_COARSE_LOCATION,
            )
            val get = AppOpsManager::class.java.getMethod("getPackagesForOps", Array<String>::class.java)
            val list = get.invoke(ops, names) as List<*>
            val out = HashMap<String, LastUse>()
            for (po in list) {
                po ?: continue
                val pkg = po.javaClass.getMethod("getPackageName").invoke(po) as String
                val entries = po.javaClass.getMethod("getOps").invoke(po) as List<*>
                var use = out[pkg] ?: LastUse()
                for (entry in entries) {
                    entry ?: continue
                    val c = entry.javaClass
                    val op = c.getMethod("getOpStr").invoke(entry) as String
                    // OP_FLAGS_ALL = 0x1f: uses by the app itself, by others on its behalf, trusted or not
                    val time = runCatching { c.getMethod("getLastAccessTime", Int::class.javaPrimitiveType).invoke(entry, 0x1f) as Long }
                        .getOrElse { runCatching { c.getMethod("getTime").invoke(entry) as Long }.getOrDefault(0L) }
                    val running = runCatching { c.getMethod("isRunning").invoke(entry) as Boolean }.getOrDefault(false)
                    use = when (op) {
                        AppOpsManager.OPSTR_CAMERA -> use.copy(camera = maxOf(use.camera, time))
                        AppOpsManager.OPSTR_RECORD_AUDIO -> use.copy(mic = maxOf(use.mic, time))
                        else -> use.copy(location = maxOf(use.location, time))
                    }
                    if (running) use = use.copy(activeNow = use.activeNow + op)
                }
                out[pkg] = use
            }
            _lastUse.value = out
            _opsError.value = null
        } catch (e: Throwable) {
            val cause = (e as? java.lang.reflect.InvocationTargetException)?.targetException ?: e
            _opsError.value = "Android did not hand out the usage history (${cause.javaClass.simpleName}: ${cause.message ?: ""})."
        }
    }

    @Volatile private var demo = false

    /** For the store screenshots only. */
    internal fun showDemo(audits: Map<String, AppAudit>, lastUse: Map<String, LastUse>) {
        demo = true
        _audits.value = audits
        _lastUse.value = lastUse
    }
}
