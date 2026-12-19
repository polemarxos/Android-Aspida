package com.polemarxos.aspida.engine

import android.content.ContentValues
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.provider.MediaStore
import android.util.Base64
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.launch
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.security.KeyStore
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate

/**
 * HTTPS filtering in browsers: Aspida's own certificate authority (made once, kept private in
 * the app's files), the browsers it applies to, and the check that the user installed the
 * certificate in Android's settings.
 */
object HttpsFilter {
    const val CERT_FILE_NAME = "Aspida-HTTPS-filter.crt"
    private const val CA_FILE = "https-ca.json"

    /** Browsers that are filtered when installed. Firefox-based ones need one extra setting. */
    val knownBrowsers = listOf(
        "com.android.chrome", "com.chrome.beta", "com.chrome.dev", "com.chrome.canary", "org.chromium.chrome",
        "com.brave.browser", "com.brave.browser_beta", "com.brave.browser_nightly", "com.microsoft.emmx",
        "com.opera.browser", "com.opera.browser.beta", "com.opera.gx", "com.opera.mini.native", "com.vivaldi.browser",
        "com.kiwibrowser.browser", "com.sec.android.app.sbrowser", "com.mi.globalbrowser", "com.android.browser",
        "org.mozilla.firefox", "org.mozilla.firefox_beta", "org.mozilla.fenix", "org.mozilla.focus", "org.mozilla.klar",
        "com.duckduckgo.mobile.android", "org.bromite.bromite", "org.cromite.cromite", "com.ecosia.android",
        "com.yandex.browser", "com.UCMobile.intl", "mark.via.gp", "app.vanadium.browser", "us.spotco.mulch",
        "io.github.forkmaintainers.iceraven", "org.ironfoxoss.ironfox", "com.cloudmosa.puffinFree",
    )

    fun isFirefoxBased(pkg: String) = pkg.startsWith("org.mozilla.") || pkg == "io.github.forkmaintainers.iceraven" ||
        pkg == "org.ironfoxoss.ironfox" || pkg == "us.spotco.mulch"

    data class Browser(val pkg: String, val label: String, val appId: Int)

    data class State(
        val certSaved: Boolean = false,
        val installed: Boolean = false,
        val browsers: List<Browser> = emptyList(),
        /** Browsers that rejected the certificate (filtering paused for them a while). */
        val untrusted: List<String> = emptyList(),
        /** An Aspida certificate is installed, but not the current one (an older copy). */
        val olderInstalled: Boolean = false,
    )

    private val _state = MutableStateFlow(State())
    val state: StateFlow<State> = _state

    /** Filtering may run: switched on and the certificate is installed. */
    @Volatile var ready = false
        private set

    /** App ids (uid % 100000) of the filtered browsers. */
    @Volatile var browserIds: List<Int> = emptyList()
        private set

    // ---- certificate authority ----

    private fun caFile(ctx: Context) = File(ctx.filesDir, CA_FILE)

    /** Aspida's authority (certificate and key, PEM), made the first time. */
    @Synchronized
    fun ca(ctx: Context): Pair<String, String>? {
        val f = caFile(ctx)
        runCatching {
            if (f.exists()) {
                val o = JSONObject(f.readText())
                return o.getString("cert") to o.getString("key")
            }
        }
        if (!Native.available()) return null
        val js = Native.newCA().ifEmpty { return null }
        val o = JSONObject(js)
        f.writeText(js)
        f.setReadable(false, false)
        f.setReadable(true, true)
        return o.getString("cert") to o.getString("key")
    }

    private fun certificate(pem: String): X509Certificate? = runCatching {
        CertificateFactory.getInstance("X.509").generateCertificate(pem.byteInputStream()) as X509Certificate
    }.getOrNull()

    /** Whether Aspida's certificate is among the user's trusted certificates in Android. */
    fun certInstalled(ctx: Context): Boolean {
        if (!caFile(ctx).exists()) return false
        val ours = certificate(ca(ctx)?.first ?: return false) ?: return false
        return runCatching {
            val ks = KeyStore.getInstance("AndroidCAStore").apply { load(null) }
            ks.aliases().toList().any { it.startsWith("user:") && ks.getCertificate(it)?.encoded?.contentEquals(ours.encoded) == true }
        }.getOrDefault(false)
    }

    /** Names of the Aspida certificates the user installed (current or older). */
    private fun installedAspidaCerts(): List<String> = runCatching {
        val ks = KeyStore.getInstance("AndroidCAStore").apply { load(null) }
        ks.aliases().toList().filter { it.startsWith("user:") }.mapNotNull { a ->
            (ks.getCertificate(a) as? X509Certificate)?.subjectX500Principal?.name
                ?.takeIf { it.contains("Aspida", ignoreCase = true) }
                ?.substringAfter("CN=")?.substringBefore(",")
        }
    }.getOrDefault(emptyList())

    /** For the debug log: Aspida's certificate and the ones installed on the phone. */
    fun certReport(ctx: Context): String {
        val ours = ca(ctx)?.first?.let { certificate(it) }?.subjectX500Principal?.name?.substringAfter("CN=")?.substringBefore(",")
        val userCount = runCatching {
            val ks = KeyStore.getInstance("AndroidCAStore").apply { load(null) }
            ks.aliases().toList().count { it.startsWith("user:") }
        }.getOrDefault(-1)
        return "Aspida's certificate: ${ours ?: "none"}; installed by you: $userCount, of them Aspida's: " +
            installedAspidaCerts().ifEmpty { listOf("none") }.joinToString()
    }

    /** The authorities Android itself trusts (not the user's), to check real sites with. */
    private fun systemRoots(): List<String> = runCatching {
        val ks = KeyStore.getInstance("AndroidCAStore").apply { load(null) }
        ks.aliases().toList().filter { it.startsWith("system:") }.mapNotNull { a ->
            ks.getCertificate(a)?.encoded?.let {
                "-----BEGIN CERTIFICATE-----\n" + Base64.encodeToString(it, Base64.DEFAULT) + "-----END CERTIFICATE-----\n"
            }
        }
    }.getOrDefault(emptyList())

    /** Saves the certificate in Downloads, ready to install. Returns null if it worked, else an error. */
    fun saveCertificate(ctx: Context): String? {
        val pem = ca(ctx)?.first ?: return "The certificate could not be made"
        val der = certificate(pem)?.encoded ?: return "The certificate could not be made"
        return try {
            val cr = ctx.contentResolver
            // An older copy is replaced, so the name stays the same.
            cr.delete(
                MediaStore.Downloads.EXTERNAL_CONTENT_URI,
                "${MediaStore.MediaColumns.DISPLAY_NAME} = ?", arrayOf(CERT_FILE_NAME),
            )
            val values = ContentValues().apply {
                put(MediaStore.MediaColumns.DISPLAY_NAME, CERT_FILE_NAME)
                put(MediaStore.MediaColumns.MIME_TYPE, "application/x-x509-ca-cert")
            }
            val uri: Uri = cr.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, values) ?: return "Downloads is not available"
            cr.openOutputStream(uri)?.use { it.write(der) } ?: return "Downloads is not available"
            Store.httpsCertSaved = true
            refresh(ctx)
            null
        } catch (e: Exception) {
            e.message ?: "Could not save"
        }
    }

    /** The word to search for in Settings, in the phone's language. */
    fun searchWord(): String = when (java.util.Locale.getDefault().language) {
        "el" -> "πιστοποιητικό CA"
        "de" -> "CA-Zertifikat"
        "fr" -> "certificat CA"
        "es" -> "certificado de CA"
        "it" -> "certificato CA"
        "pt" -> "certificado CA"
        "nl" -> "CA-certificaat"
        "pl" -> "certyfikat CA"
        "ru" -> "сертификат ЦС"
        "uk" -> "сертифікат ЦС"
        "tr" -> "CA sertifikası"
        "ro" -> "certificat CA"
        "cs" -> "certifikát CA"
        "hu" -> "CA-tanúsítvány"
        "sv", "da" -> "CA-certifikat"
        "nb", "no" -> "CA-sertifikat"
        "fi" -> "CA-varmenne"
        "id", "in" -> "sertifikat CA"
        "vi" -> "chứng chỉ CA"
        "zh" -> "CA 证书"
        "ja" -> "CA 証明書"
        "ko" -> "CA 인증서"
        else -> "CA certificate"
    }

    /** The names on the way to the certificate screen, in the phone's language where known. */
    fun installPath(): String = when (java.util.Locale.getDefault().language) {
        "el" -> "\"Κρυπτογράφηση και διαπιστευτήρια\" → \"Εγκαταστήστε ένα πιστοποιητικό\""
        else -> "\"Encryption & credentials\" → \"Install a certificate\""
    }

    // Screens that lead to "CA certificate", deepest first. Phones differ: some screens don't
    // exist, and some open and close again at once. When Aspida is back within a moment, the
    // next one is tried (see onResumed).
    private fun installScreens(ctx: Context): List<Pair<String, Intent>> {
        fun comp(cls: String) = Intent().setClassName("com.android.settings", "com.android.settings.$cls")
        // Android lets apps open the certificate screen itself only on some phones. Where it
        // can't (Xiaomi/HyperOS among them: the screen isn't open to apps), the security
        // settings open and the card shows the way from there.
        return listOf(
            "install certificate" to comp("Settings\$InstallCertificateFromStorageActivity"),
            "encryption & credentials" to Intent("android.settings.ENCRYPTION_AND_CREDENTIAL_SETTINGS"),
            "encryption & credentials" to comp("Settings\$EncryptionAndCredentialActivity"),
            "security" to Intent(android.provider.Settings.ACTION_SECURITY_SETTINGS),
            "settings" to Intent(android.provider.Settings.ACTION_SETTINGS),
        )
    }


    private var pending: List<Pair<String, Intent>> = emptyList()
    private var openedAt = 0L

    /** The settings screen that last stayed open (for the debug log). */
    @Volatile var lastScreen: String? = null
        private set

    fun openInstallScreen(ctx: Context) {
        val pm = ctx.packageManager
        pending = installScreens(ctx).filter { (_, i) ->
            val ai = runCatching { i.resolveActivityInfo(pm, 0) }.getOrNull()
            ai != null && (ai.exported || ai.packageName == ctx.packageName)
        }.distinctBy { (_, i) -> i.resolveActivity(pm) }
        openNext(ctx)
    }

    private fun openNext(ctx: Context) {
        while (pending.isNotEmpty()) {
            val (name, i) = pending.first()
            pending = pending.drop(1)
            if (runCatching { ctx.startActivity(Intent(i).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)) }.isSuccess) {
                lastScreen = name
                openedAt = android.os.SystemClock.elapsedRealtime()
                return
            }
        }
        openedAt = 0
    }

    /** Aspida's screen is back: if the settings screen closed at once, open the next one. */
    fun onResumed(ctx: Context) {
        if (openedAt == 0L) return
        val quick = android.os.SystemClock.elapsedRealtime() - openedAt < 2000
        if (quick && pending.isNotEmpty()) openNext(ctx) else { pending = emptyList(); openedAt = 0 }
    }

    // ---- browsers ----

    fun installedBrowsers(ctx: Context): List<Browser> {
        val pm = ctx.packageManager
        val pkgs = LinkedHashSet<String>()
        for (p in knownBrowsers) {
            if (runCatching { pm.getApplicationInfo(p, 0) }.isSuccess) pkgs += p
        }
        // Any other browser (apps that call themselves one; not download managers and the like).
        val browser = Intent.makeMainSelectorActivity(Intent.ACTION_MAIN, Intent.CATEGORY_APP_BROWSER)
        runCatching { pm.queryIntentActivities(browser, PackageManager.MATCH_ALL) }.getOrDefault(emptyList())
            .forEach { pkgs += it.activityInfo.packageName }
        pkgs -= ctx.packageName
        return pkgs.mapNotNull { p ->
            runCatching {
                val ai = pm.getApplicationInfo(p, 0)
                Browser(p, pm.getApplicationLabel(ai).toString(), ai.uid % 100000)
            }.getOrNull()
        }.filter { b -> Store.rules()[b.pkg]?.bypass != true }
    }

    /** Re-reads everything: certificate installed, browsers, rejections. */
    fun refresh(ctx: Context) {
        if (demo) return
        val installed = certInstalled(ctx)
        val browsers = installedBrowsers(ctx)
        browserIds = browsers.map { it.appId }
        ready = Store.httpsFilter && installed
        val before = lastReady
        lastReady = ready
        val untrusted = if (Native.available()) runCatching {
            val arr = JSONObject(Native.httpsStatus()).optJSONArray("untrusted") ?: JSONArray()
            (0 until arr.length()).mapNotNull { i -> browsers.firstOrNull { it.appId == arr.getInt(i) % 100000 }?.label }
        }.getOrDefault(emptyList()) else emptyList()
        _state.value = State(Store.httpsCertSaved, installed, browsers, untrusted, !installed && installedAspidaCerts().isNotEmpty())
        // The certificate was just installed (or removed): start (or stop) filtering by itself.
        if (before != null && before != ready && !applying) {
            val app = ctx.applicationContext
            com.polemarxos.aspida.App.scope.launch(kotlinx.coroutines.Dispatchers.IO) {
                Blocklists.apply(app)
                push(app)
            }
        }
    }

    @Volatile private var lastReady: Boolean? = null
    @Volatile private var applying = false

    /** Gives the engine the current setup. */
    fun apply(ctx: Context) {
        applying = true
        try {
            refresh(ctx)
            push(ctx)
        } finally {
            applying = false
        }
    }

    private fun push(ctx: Context) {
        if (!Native.available()) return
        val js = JSONObject().put("exclude", JSONArray(Store.httpsExcluded))
        if (ready) {
            val (cert, key) = ca(ctx) ?: return
            js.put("cert", cert).put("key", key).put("roots", JSONArray(systemRoots()))
        }
        Native.setHTTPS(js.toString())
        Control.applyOptions()
    }

    /** For screenshots. */
    internal fun showDemo(s: State) {
        demo = true
        _state.value = s
    }

    @Volatile internal var demo = false
}
