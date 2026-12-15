package com.polemarxos.aspida

import android.app.Application
import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.Paint
import android.graphics.RectF
import android.graphics.Typeface
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.material3.Icon
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onRoot
import androidx.test.core.app.ApplicationProvider
import com.github.takahirom.roborazzi.captureRoboImage
import com.polemarxos.aspida.engine.AppAudit
import com.polemarxos.aspida.engine.AppInfo
import com.polemarxos.aspida.engine.Auditor
import com.polemarxos.aspida.engine.LastUse
import com.polemarxos.aspida.engine.PermUse
import com.polemarxos.aspida.engine.Sensitive
import com.polemarxos.aspida.engine.Trackers
import com.polemarxos.aspida.engine.AppRule
import com.polemarxos.aspida.engine.AppStats
import com.polemarxos.aspida.engine.Apps
import com.polemarxos.aspida.engine.AspidaVpnService
import com.polemarxos.aspida.engine.LogEntry
import com.polemarxos.aspida.engine.LogStore
import com.polemarxos.aspida.engine.Store
import com.polemarxos.aspida.engine.Totals
import com.polemarxos.aspida.engine.VpnState
import com.polemarxos.aspida.ui.AppsTab
import com.polemarxos.aspida.ui.AspidaTheme
import com.polemarxos.aspida.ui.HomeScreen
import com.polemarxos.aspida.ui.LogScreen
import com.polemarxos.aspida.ui.Tab
import org.junit.Before
import org.junit.FixMethodOrder
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.junit.runners.MethodSorters
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

/**
 * Renders the real screens with sample data for the store listing:
 * `./gradlew testDebugUnitTest -Pscreenshots --tests '*StoreScreenshots*'` → store/screenshots/1-3.png.
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(sdk = [34], qualifiers = "w360dp-h800dp-night-xxhdpi", application = Application::class)
@FixMethodOrder(MethodSorters.NAME_ASCENDING)
class StoreScreenshots {
    @get:Rule val compose = createComposeRule()
    private val dir = System.getProperty("screenshots.dir") ?: "build/screenshots"

    private val apps = listOf(
        AppInfo("com.example.browser", "Browser", 10101, false, true),
        AppInfo("com.example.chat", "Chat", 10102, false, true),
        AppInfo("com.example.game", "Puzzle Game", 10103, false, true),
        AppInfo("com.example.mail", "Mail", 10104, false, true),
        AppInfo("com.example.maps", "Maps", 10105, false, true),
        AppInfo("com.example.music", "Music", 10106, false, true),
        AppInfo("com.example.news", "News", 10107, false, true),
        AppInfo("com.example.photos", "Photos", 10108, false, true),
        AppInfo("com.example.shop", "Shopping", 10109, false, true),
        AppInfo("com.example.video", "Video", 10110, false, true),
        AppInfo("com.example.weather", "Weather", 10111, false, true),
    )

    private fun icon(pkg: String): Bitmap {
        val i = apps.indexOfFirst { it.pkg == pkg }
        val hues = listOf(210f, 140f, 320f, 20f, 100f, 280f, 0f, 45f, 175f, 350f, 195f)
        val b = Bitmap.createBitmap(120, 120, Bitmap.Config.ARGB_8888)
        val c = Canvas(b)
        val p = Paint(Paint.ANTI_ALIAS_FLAG)
        p.color = android.graphics.Color.HSVToColor(floatArrayOf(hues[i % hues.size], 0.6f, 0.85f))
        c.drawRoundRect(RectF(0f, 0f, 120f, 120f), 30f, 30f, p)
        p.color = android.graphics.Color.WHITE
        p.textSize = 64f
        p.typeface = Typeface.DEFAULT_BOLD
        p.textAlign = Paint.Align.CENTER
        c.drawText(apps[i].label.take(1), 60f, 82f, p)
        return b
    }

    @Before
    fun setup() {
        val ctx = ApplicationProvider.getApplicationContext<Application>()
        Store.init(ctx)
        Store.saveConfig("home server", """
            [Interface]
            PrivateKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=
            Address = 10.66.66.2/32
            DNS = 10.66.66.1
            [Peer]
            PublicKey = xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=
            Endpoint = vpn.example.org:51820
            AllowedIPs = 0.0.0.0/0, ::/0
        """.trimIndent())
        Store.useTunnel = true
        Store.setRules(
            mapOf(
                "com.example.game" to AppRule(wifi = true, mobile = true),
                "com.example.shop" to AppRule(mobile = true),
                "com.example.weather" to AppRule(wifi = true, mobile = true),
            ),
        )
        Apps.showDemo(apps) { icon(it) }
        val now = System.currentTimeMillis()
        val log = listOf(
            LogEntry(20, now - 2_000, 10101, "dns", "pagead2.googlesyndication.com", "", 0, LogEntry.ACT_AD, 1),
            LogEntry(19, now - 3_000, 10103, "tcp", "api.gameanalytics.com", "34.120.8.1", 443, LogEntry.ACT_FIREWALL, 0),
            LogEntry(18, now - 4_000, 10101, "tcp", "www.example.org", "93.184.216.34", 443, LogEntry.ACT_ALLOWED, 0),
            LogEntry(17, now - 5_000, 10107, "dns", "securepubads.g.doubleclick.net", "", 0, LogEntry.ACT_AD, 1),
            LogEntry(16, now - 6_000, 10102, "tcp", "chat.example.net", "198.51.100.20", 443, LogEntry.ACT_ALLOWED, 0),
            LogEntry(15, now - 7_000, 10107, "tcp", "ads.adnxs.com", "203.0.113.9", 443, LogEntry.ACT_SNI, 0),
            LogEntry(14, now - 8_000, 10106, "dns", "music.example.com", "", 0, LogEntry.ACT_ALLOWED, 28),
            LogEntry(13, now - 9_000, 10111, "udp", "", "203.0.113.50", 443, LogEntry.ACT_FIREWALL, 0),
            LogEntry(12, now - 11_000, 10105, "tcp", "tiles.example.com", "198.51.100.7", 443, LogEntry.ACT_ALLOWED, 0),
            LogEntry(11, now - 12_000, 10101, "dns", "app-measurement.com", "", 0, LogEntry.ACT_AD, 1),
            LogEntry(10, now - 14_000, 10104, "tcp", "imap.example.com", "192.0.2.25", 993, LogEntry.ACT_ALLOWED, 0),
            LogEntry(9, now - 15_000, 10110, "udp", "video.example.com", "192.0.2.80", 443, LogEntry.ACT_QUIC, 0),
            LogEntry(8, now - 17_000, 10108, "dns", "upload.example.com", "", 0, LogEntry.ACT_ALLOWED, 1),
        )
        val stats = mapOf(
            10101 to AppStats(412, 96, 18_000_000, 240_000_000, now),
            10102 to AppStats(130, 4, 9_000_000, 61_000_000, now),
            10103 to AppStats(0, 57, 0, 0, now),
            10104 to AppStats(48, 0, 2_000_000, 15_000_000, now),
            10105 to AppStats(88, 6, 3_000_000, 52_000_000, now),
            10106 to AppStats(64, 2, 1_000_000, 310_000_000, now),
            10107 to AppStats(220, 140, 6_000_000, 88_000_000, now),
        )
        LogStore.showDemo(log, Totals(dns = 4_812, dnsBlocked = 1_294, conns = 2_105, fwBlocked = 318, sniBlocked = 87, quicBlocked = 41, up = 41_000_000, down = 820_000_000), stats)
        AspidaVpnService.showDemo(VpnState.On("home server"))

        fun t(vararg names: String) = names.map { n -> Trackers.all.first { it.name == n } }
        fun p(vararg s: Sensitive) = s.map { PermUse(it.name, it.label, true, it) }
        val audit = mapOf(
            "com.example.game" to AppAudit(apps[2], p(Sensitive.LOCATION), t("AppLovin", "Google AdMob", "Unity Ads", "AppsFlyer", "Google Firebase Analytics", "Facebook Analytics (App Events)")),
            "com.example.news" to AppAudit(apps[6], p(Sensitive.LOCATION, Sensitive.NOTIFICATIONS), t("Google AdMob", "Google Firebase Analytics", "Chartboost", "Adjust")),
            "com.example.shop" to AppAudit(apps[8], p(Sensitive.CAMERA, Sensitive.LOCATION), t("Braze", "Adjust", "Google Firebase Crashlytics")),
            "com.example.weather" to AppAudit(apps[10], p(Sensitive.LOCATION, Sensitive.BACKGROUND_LOCATION), t("Google AdMob", "Huq")),
            "com.example.chat" to AppAudit(apps[1], p(Sensitive.CAMERA, Sensitive.MIC, Sensitive.CONTACTS), t("Sentry")),
            "com.example.maps" to AppAudit(apps[4], p(Sensitive.LOCATION, Sensitive.BACKGROUND_LOCATION), t("Google Firebase Crashlytics")),
            "com.example.photos" to AppAudit(apps[7], p(Sensitive.CAMERA, Sensitive.STORAGE), emptyList()),
            "com.example.mail" to AppAudit(apps[3], p(Sensitive.CONTACTS), emptyList()),
            "com.example.music" to AppAudit(apps[5], p(Sensitive.MIC), emptyList()),
        )
        Auditor.showDemo(
            audit,
            mapOf(
                "com.example.chat" to LastUse(camera = now - 3_600_000, mic = now - 300_000),
                "com.example.weather" to LastUse(location = now - 120_000),
                "com.example.maps" to LastUse(location = now - 1_800_000),
                "com.example.shop" to LastUse(camera = now - 86_400_000 * 2),
                "com.example.game" to LastUse(location = now - 600_000),
            ),
        )
    }

    @Composable
    private fun Framed(tab: Tab, content: @Composable () -> Unit) {
        AspidaTheme("dark") {
            Surface {
                Column(Modifier.fillMaxSize()) {
                    Box(Modifier.weight(1f)) { content() }
                    NavigationBar {
                        for (t in Tab.entries) {
                            NavigationBarItem(selected = t == tab, onClick = {}, icon = { Icon(t.icon, null) }, label = { Text(t.label) })
                        }
                    }
                }
            }
        }
    }

    private fun shoot(name: String, tab: Tab, content: @Composable () -> Unit) {
        compose.setContent { Framed(tab, content) }
        compose.waitForIdle()
        compose.onRoot().captureRoboImage("$dir/$name.png")
    }

    @Test fun a1_home() = shoot("1", Tab.HOME) { HomeScreen(onStart = {}, onSettings = {}, onTab = {}) }
    @Test fun a2_apps() = shoot("2", Tab.APPS) { AppsTab(onShowLog = {}) }
    @Test fun a3_auditor() = shoot("3", Tab.APPS) { AppsTab(onShowLog = {}, auditFirst = true) }
    @Test fun a4_log() = shoot("4", Tab.LOG) { LogScreen(remember { mutableStateOf<Int?>(null) }) }
}
