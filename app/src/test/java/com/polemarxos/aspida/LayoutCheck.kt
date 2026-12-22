package com.polemarxos.aspida

import android.app.Application
import android.net.Uri
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.material3.Surface
import androidx.compose.runtime.Composable
import androidx.compose.runtime.MutableState
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onAllNodesWithContentDescription
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.assertCountEquals
import androidx.compose.ui.test.onFirst
import androidx.compose.ui.test.performClick
import com.github.takahirom.roborazzi.ExperimentalRoborazziApi
import com.github.takahirom.roborazzi.captureScreenRoboImage
import com.polemarxos.aspida.engine.LogStore
import com.polemarxos.aspida.engine.SplitMode
import com.polemarxos.aspida.engine.Store
import com.polemarxos.aspida.engine.Totals
import com.polemarxos.aspida.engine.TunnelMode
import com.polemarxos.aspida.ui.AdBlockScreen
import com.polemarxos.aspida.ui.AppsTab
import com.polemarxos.aspida.ui.AspidaTheme
import com.polemarxos.aspida.ui.HomeScreen
import com.polemarxos.aspida.ui.LogScreen
import com.polemarxos.aspida.ui.SettingsScreen
import com.polemarxos.aspida.ui.VpnHost
import com.polemarxos.aspida.ui.VpnScreen
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

/**
 * Every screen on a small phone (320 dp) with large text (130 %), to find cut-off or overlapping text:
 * `./gradlew testDebugUnitTest -Pscreenshots --tests '*LayoutCheck*'` → PNG files in app/build/layout.
 */
@OptIn(ExperimentalRoborazziApi::class)
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(sdk = [34], qualifiers = "w320dp-h1900dp-night-xhdpi", application = Application::class, fontScale = 1.3f)
class LayoutCheck {
    @get:Rule val compose = createComposeRule()
    private val dir = System.getProperty("layout.dir") ?: "build/layout"

    private val host = object : VpnHost {
        override val pendingImport: MutableState<String?> = mutableStateOf(null)
        override fun readUri(uri: Uri): String? = null
        override fun displayName(uri: Uri) = "tunnel"
        override fun requestStart() {}
    }

    @Before
    fun setup() {
        Demo.load()
        Store.logEnabled = true
    }

    private fun shot(name: String, content: @Composable () -> Unit, then: () -> Unit = {}) {
        compose.setContent {
            AspidaTheme("dark") { Surface { Column(Modifier.fillMaxSize()) { Box(Modifier.weight(1f)) { content() } } } }
        }
        compose.waitForIdle()
        then()
        compose.waitForIdle()
        compose.mainClock.advanceTimeBy(1500) // let menus and dialogs finish appearing
        compose.waitForIdle()
        captureScreenRoboImage("$dir/$name.png")
    }

    private fun click(text: String) {
        compose.onAllNodesWithText(text, substring = true).onFirst().performClick()
        compose.waitForIdle()
    }

    @Test fun home() = shot("home", { HomeScreen({}, {}, {}) })

    @Test fun updateAll() {
        com.polemarxos.aspida.ui.UpdateCheck.showDemo = true
        com.polemarxos.aspida.ui.UpdateCheck.app.value = com.polemarxos.aspida.ui.CheckLine.Found("Aspida 1.5.0 is available")
        com.polemarxos.aspida.ui.UpdateCheck.lists.value = com.polemarxos.aspida.ui.CheckLine.Failed("Some block lists could not be updated:\nEasyList: timeout")
        com.polemarxos.aspida.ui.UpdateCheck.update.value = null
        shot("update-all", { com.polemarxos.aspida.ui.UpdateAllDialog {} })
    }
    @Test fun firewall() {
        Store.setRule("com.example.game", com.polemarxos.aspida.engine.AppRule(bypass = true))
        shot("firewall", { AppsTab({}) })
    }
    @Test fun firewallDetail() = shot("firewall-detail", { AppsTab({}) }) { click("Chat") }
    @Test fun auditor() = shot("auditor", { AppsTab({}, auditFirst = true) })
    @Test fun auditorDetail() = shot("auditor-detail", { AppsTab({}, auditFirst = true) }) { click("Puzzle Game") }
    @Test fun logOn() = shot("log-on", { LogScreen(remember { mutableStateOf<Int?>(null) }) })

    @Test fun logOff() {
        Store.logEnabled = false
        LogStore.showDemo(emptyList(), Totals(), emptyMap())
        shot("log-off", { LogScreen(remember { mutableStateOf<Int?>(null) }) })
    }

    @Test fun adBlock() = shot("adblock", { AdBlockScreen() }) {
        for (c in listOf("Built-in", "Ads", "Privacy", "Cookie notices", "Annoyances", "Regions, languages", "Apps and phone")) click(c)
    }

    @Test fun homeHint() {
        com.polemarxos.aspida.engine.HttpsFilter.showDemo(
            com.polemarxos.aspida.engine.HttpsFilter.State(
                browsers = listOf(com.polemarxos.aspida.engine.HttpsFilter.Browser("com.android.chrome", "Chrome", 10100)),
            ),
        )
        shot("home-hint", { HomeScreen({}, {}, {}) })
        com.polemarxos.aspida.engine.HttpsFilter.demo = false
    }

    @Test fun homeBattery() {
        com.polemarxos.aspida.engine.Store.enabled = true
        shot("home-battery", { HomeScreen({}, {}, {}) })
        com.polemarxos.aspida.engine.Store.enabled = false
    }

    @Test fun homeBatteryXiaomi() {
        com.polemarxos.aspida.engine.Store.enabled = true
        org.robolectric.shadows.ShadowBuild.setManufacturer("Xiaomi")
        shot("home-battery-xiaomi", { HomeScreen({}, {}, {}) })
        org.robolectric.shadows.ShadowBuild.setManufacturer("unknown")
        com.polemarxos.aspida.engine.Store.enabled = false
    }

    @Test fun httpsSteps() = shot("https-steps", { Column { com.polemarxos.aspida.ui.HttpsFilterCard(true) } })

    @Test fun httpsOn() {
        Store.httpsFilter = true
        com.polemarxos.aspida.engine.HttpsFilter.showDemo(
            com.polemarxos.aspida.engine.HttpsFilter.State(
                certSaved = true, installed = true,
                browsers = listOf(
                    com.polemarxos.aspida.engine.HttpsFilter.Browser("com.android.chrome", "Chrome", 10100),
                    com.polemarxos.aspida.engine.HttpsFilter.Browser("org.mozilla.firefox", "Firefox", 10101),
                ),
                untrusted = listOf("Firefox"),
            ),
        )
        shot("https-on", { Column { com.polemarxos.aspida.ui.HttpsFilterCard(true) } })
        com.polemarxos.aspida.engine.HttpsFilter.demo = false
    }

    @Test fun vpnAlways() = shot("vpn-always", { VpnScreen(host) })

    @Test fun vpnAuto() {
        Store.tunnelMode = TunnelMode.AUTO
        Store.trustedWifi = listOf("Home network 5G", "Office")
        Store.splitMode = SplitMode.ONLY
        Store.splitApps = setOf("com.example.browser", "com.example.chat")
        shot("vpn-auto", { VpnScreen(host) })
    }

    @Test fun vpnPicker() {
        Store.splitMode = SplitMode.EXCEPT
        // An app that skips Aspida completely isn't offered for split tunneling.
        Store.setRule("com.example.game", com.polemarxos.aspida.engine.AppRule(bypass = true))
        shot("vpn-picker", { VpnScreen(host) }) { click("Choose apps") }
        compose.onAllNodesWithText("Puzzle Game").assertCountEquals(0)
        compose.onAllNodesWithText("Browser").assertCountEquals(1)
    }

    @Test fun settings() = shot("settings", { SettingsScreen {} })

    @Test fun homeServers() {
        Store.saveConfig("Mullvad Αθήνα", Store.configText("home server")!!.replace("vpn.example.org", "gr1.example.net"))
        shot("home-servers", { HomeScreen({}, {}, {}) }) { click("Server:") }
    }

    @Test fun vpnRename() {
        Store.saveConfig("Mullvad Αθήνα", Store.configText("home server")!!.replace("vpn.example.org", "gr1.example.net"))
        shot("vpn-rename", { VpnScreen(host) }) {
            compose.onAllNodesWithContentDescription("Options for home server").onFirst().performClick()
            compose.waitForIdle()
            click("Rename")
        }
    }
}
