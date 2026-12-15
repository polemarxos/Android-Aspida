package com.polemarxos.aspida

import android.app.Application
import android.graphics.BitmapFactory
import android.net.Uri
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
import androidx.compose.runtime.MutableState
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
import com.polemarxos.aspida.engine.TunnelMode
import com.polemarxos.aspida.engine.VpnState
import com.polemarxos.aspida.ui.AdBlockScreen
import com.polemarxos.aspida.ui.AppsTab
import com.polemarxos.aspida.ui.VpnHost
import com.polemarxos.aspida.ui.VpnScreen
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

    @Before
    fun setup() = Demo.load()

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

    // Agora shows 3 pictures: 1 is the cover (Home); 2 and 3 each show two screens side by side.
    @Test fun a1_home() = shoot("1", Tab.HOME) { HomeScreen(onStart = {}, onSettings = {}, onTab = {}) }
    @Test fun a2_vpn() = shoot("parts/vpn", Tab.VPN) { VpnScreen(host) }
    @Test fun a3_adblock() = shoot("parts/adblock", Tab.ADS) { AdBlockScreen() }
    @Test fun a4_firewall() = shoot("parts/firewall", Tab.APPS) { AppsTab(onShowLog = {}) }
    @Test fun a5_auditor() = shoot("parts/auditor", Tab.APPS) { AppsTab(onShowLog = {}, auditFirst = true) }

    @Test fun a6_combine() {
        sideBySide("2", "vpn", "adblock")
        sideBySide("3", "firewall", "auditor")
    }

    private val host = object : VpnHost {
        override val pendingImport: MutableState<String?> = mutableStateOf(null)
        override fun readUri(uri: Uri): String? = null
        override fun displayName(uri: Uri) = "tunnel"
        override fun requestStart() {}
    }

    /** Two screens next to each other in one picture, on the app's background colour. */
    private fun sideBySide(name: String, left: String, right: String) {
        val a = BitmapFactory.decodeFile("$dir/parts/$left.png") ?: error("missing $left (run the whole class)")
        val b = BitmapFactory.decodeFile("$dir/parts/$right.png") ?: error("missing $right")
        val gap = 48
        val out = Bitmap.createBitmap(a.width + b.width + gap * 3, maxOf(a.height, b.height) + gap * 2, Bitmap.Config.ARGB_8888)
        val c = Canvas(out)
        c.drawColor(android.graphics.Color.rgb(0x0A, 0x11, 0x1B))
        c.drawBitmap(a, gap.toFloat(), gap.toFloat(), null)
        c.drawBitmap(b, (a.width + gap * 2).toFloat(), gap.toFloat(), null)
        java.io.File("$dir/$name.png").outputStream().use { out.compress(Bitmap.CompressFormat.PNG, 100, it) }
    }
}
