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
import com.polemarxos.aspida.engine.TunnelMode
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

    @Test fun a1_home() = shoot("1", Tab.HOME) { HomeScreen(onStart = {}, onSettings = {}, onTab = {}) }
    @Test fun a2_apps() = shoot("2", Tab.APPS) { AppsTab(onShowLog = {}) }
    @Test fun a3_auditor() = shoot("3", Tab.APPS) { AppsTab(onShowLog = {}, auditFirst = true) }
    @Test fun a4_log() = shoot("4", Tab.LOG) { LogScreen(remember { mutableStateOf<Int?>(null) }) }
}
