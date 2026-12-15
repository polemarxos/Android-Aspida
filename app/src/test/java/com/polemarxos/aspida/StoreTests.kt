package com.polemarxos.aspida

import android.app.Application
import androidx.test.core.app.ApplicationProvider
import com.polemarxos.aspida.engine.AppRule
import com.polemarxos.aspida.engine.Store
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/** Several WireGuard servers: save, rename, switch, delete. */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34], application = Application::class)
class StoreTests {
    private fun conf(endpoint: String) = """
        [Interface]
        PrivateKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=
        Address = 10.66.66.2/32
        [Peer]
        PublicKey = xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=
        Endpoint = $endpoint
        AllowedIPs = 0.0.0.0/0
    """.trimIndent()

    @Before
    fun setup() {
        Store.init(ApplicationProvider.getApplicationContext())
        for (n in Store.configNames()) Store.deleteConfig(n)
    }

    @Test
    fun severalServers() {
        val a = Store.saveConfig("Home", conf("home.example.org:51820"))
        val b = Store.saveConfig("Mullvad Αθήνα", conf("gr1.example.net:51820"))
        assertEquals("Mullvad Αθήνα", b) // names in any language
        assertEquals(a, Store.activeConfig) // the first one becomes active
        // Same name, other content: never overwritten
        assertEquals("Home 2", Store.saveConfig("Home", conf("other.example.org:51820")))
        assertEquals(listOf("Home", "Home 2", "Mullvad Αθήνα"), Store.configNames())

        // Switch, rename the active one: still active under its new name
        Store.activeConfig = b
        assertEquals("Athens", Store.renameConfig(b, "Athens"))
        assertEquals("Athens", Store.activeConfig)
        assertTrue(Store.configText("Athens")!!.contains("gr1.example.net"))
        assertNull(Store.configText(b))
        // Case-only rename is fine; a taken name or an empty one is not
        assertEquals("home", Store.renameConfig("Home", "home"))
        for (bad in listOf("Home 2", "HOME 2", "  ", "///")) {
            try {
                Store.renameConfig("home", bad)
                fail("renamed to \"$bad\"")
            } catch (e: IllegalArgumentException) {
                assertTrue(e.message!!.isNotEmpty())
            }
        }
        // Deleting the active one picks another
        Store.deleteConfig("Athens")
        assertTrue(Store.activeConfig in listOf("home", "Home 2"))
    }

    @Test
    fun debugLogHasNoSecrets() {
        Store.saveConfig("Home", conf("home.example.org:51820"))
        val log = com.polemarxos.aspida.engine.DebugInfo.collect(ApplicationProvider.getApplicationContext())
        assertTrue(log, log.contains("[Tunnel]") && log.contains("endpoint home.example.org") && log.contains("[Engine]"))
        for (secret in listOf("yAnz5TF", "xTIBA5r", "PrivateKey", "PublicKey")) {
            assertTrue("debug log shows $secret", !log.contains(secret))
        }
    }

    @Test
    fun androidAutoSkipsTheVpnOnce() {
        val aa = "com.google.android.projection.gearhead"
        Store.addDefaultSkips()
        assertTrue(Store.rules()[aa]?.bypass == true)
        // The user puts it back in the VPN: it stays there.
        Store.setRule(aa, AppRule())
        Store.addDefaultSkips()
        assertTrue(Store.rules()[aa] == null)
    }
}
