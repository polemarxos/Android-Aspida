package com.polemarxos.aspida

import com.polemarxos.aspida.engine.DexScanner
import com.polemarxos.aspida.engine.LogStore
import com.polemarxos.aspida.engine.Trackers
import com.polemarxos.aspida.engine.WgConfig
import com.polemarxos.aspida.update.Versions
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

class CoreTests {
    private val conf = """
        # From the VPN provider
        [Interface]
        PrivateKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=
        Address = 10.66.66.2/32, fd42:42:42::2/128
        DNS = 10.66.66.1, 1.1.1.1, home.lan
        MTU = 1420

        [Peer]
        PublicKey = xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=
        PresharedKey = /UwcSPg38hW/D9Y3tcS1FOV0K1wuURMbS0sesJEP5ak=
        Endpoint = vpn.example.com:51820
        AllowedIPs = 0.0.0.0/0
        AllowedIPs = ::/0
        PersistentKeepalive = 25
    """.trimIndent()

    @Test
    fun parsesWgQuickConfig() {
        val c = WgConfig.parse(conf)
        assertEquals(listOf("10.66.66.2/32", "fd42:42:42::2/128"), c.addresses)
        assertEquals(listOf("10.66.66.1", "1.1.1.1"), c.dnsServers)
        assertEquals(1420, c.mtu)
        assertTrue(c.hasIpv4 && c.hasIpv6)
        val p = c.peers.single()
        assertEquals("vpn.example.com:51820", p.endpoint)
        assertEquals(listOf("0.0.0.0/0", "::/0"), p.allowedIps)
        assertEquals(25, p.keepalive)
    }

    @Test
    fun makesUapi() {
        val uapi = WgConfig.parse(conf).toUapi { host -> assertEquals("vpn.example.com", host); "203.0.113.7" }
        assertTrue(uapi.startsWith("private_key=c809f3e531"))
        assertTrue(uapi.contains("\nendpoint=203.0.113.7:51820\n"))
        assertTrue(uapi.contains("\nallowed_ip=0.0.0.0/0\nallowed_ip=::/0\n"))
        assertTrue(uapi.contains("\npersistent_keepalive_interval=25\n"))
        assertTrue(uapi.contains("\npreshared_key="))
        val v6 = WgConfig.parse(conf.replace("vpn.example.com:51820", "[2001:db8::1]:51820")).toUapi { fail(); "" }
        assertTrue(v6.contains("endpoint=[2001:db8::1]:51820"))
    }

    @Test
    fun rejectsBadConfigs() {
        for (bad in listOf(
            "[Interface]\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=",
            conf.replace("PrivateKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=", "PrivateKey = short"),
            conf.replace("Endpoint = vpn.example.com:51820", "Endpoint = vpn.example.com"),
            conf.replace("10.66.66.2/32", "10.66.666.2/32"),
            conf.substringBefore("[Peer]"),
        )) {
            try {
                WgConfig.parse(bad)
                fail("accepted: $bad")
            } catch (e: IllegalArgumentException) {
                assertTrue(e.message!!.isNotEmpty())
            }
        }
    }

    @Test
    fun cidr() {
        assertEquals("10.0.0.2" to 32, WgConfig.parseCidr("10.0.0.2"))
        assertEquals("fd00::1" to 64, WgConfig.parseCidr("fd00::1/64"))
        assertNull(WgConfig.parseCidr("10.0.0.2/33"))
        assertNull(WgConfig.parseCidr("example.com/32"))
        assertTrue(WgConfig.isIpv4("192.168.1.1"))
        assertFalse(WgConfig.isIpv4("192.168.1"))
    }

    @Test
    fun parsesEngineLog() {
        val ev = LogStore.parseEvents(
            """[{"s":1,"t":1700000000000,"u":10123,"k":"dns","h":"ads.example.com","x":2,"q":1},
               {"s":2,"t":1700000000001,"u":10123,"k":"tcp","h":"example.com","a":"93.184.216.34","p":443,"x":0}]""",
        )
        assertEquals(2, ev.size)
        assertTrue(ev[0].blocked && ev[0].isDns)
        assertEquals(443, ev[1].port)
        assertFalse(ev[1].blocked)
        val (t, apps) = LogStore.parseStats(
            """{"totals":{"dns":5,"dnsBlocked":2,"conns":3,"fwBlocked":1,"sniBlocked":1,"quicBlocked":0,"up":100,"down":200},
                "apps":{"10123":{"allowed":3,"blocked":2,"up":100,"down":200,"last":5}}}""",
        )
        assertEquals(3L, t.adsBlocked)
        assertEquals(2 * 15 * 1024L + 30 * 1024L, t.dataSaved) // 2 blocked lookups + 1 blocked HTTPS ad
        assertEquals(200L, apps[10123]!!.down)
        assertTrue(LogStore.parseEvents("garbage").isEmpty())
    }

    private fun resource(name: String) = javaClass.classLoader!!.getResourceAsStream(name)!!.readBytes()

    @Test
    fun findsTrackersInDex() {
        // A tiny app with AppsFlyer and Sentry classes (made with javac + d8), and one without.
        val found = DexScanner.trackers(resource("trackers.dex")).map { it.name }.toSet()
        assertEquals(setOf("AppsFlyer", "Sentry", "Google AdMob"), found)
        assertTrue(DexScanner.trackers(resource("clean.dex")).isEmpty())
        assertTrue(DexScanner.trackers(ByteArray(10)).isEmpty())
        assertTrue(DexScanner.trackers("not a dex file at all, just some text that is long enough to have a header....".repeat(3).toByteArray()).isEmpty())
    }

    @Test
    fun scansApkFiles() {
        val apk = java.io.File.createTempFile("app", ".apk")
        java.util.zip.ZipOutputStream(apk.outputStream()).use { z ->
            z.putNextEntry(java.util.zip.ZipEntry("classes.dex")); z.write(resource("clean.dex")); z.closeEntry()
            z.putNextEntry(java.util.zip.ZipEntry("classes2.dex")); z.write(resource("trackers.dex")); z.closeEntry()
            z.putNextEntry(java.util.zip.ZipEntry("assets/classes3.dex")); z.write(resource("trackers.dex")); z.closeEntry()
        }
        assertEquals(3, DexScanner.scanApk(listOf(apk.path)).size)
        apk.delete()
    }

    @Test
    fun trackerPrefixesAreValid() {
        for (t in Trackers.all) for (p in t.packages) assertTrue("${t.name}: $p", Regex("""[a-z0-9_]+(\.[A-Za-z0-9_]+)+""").matches(p))
        assertEquals(Trackers.all.size, Trackers.all.map { it.name }.toSet().size)
    }

    @Test
    fun networkSwitch() {
        val w = com.polemarxos.aspida.engine.NetworkSwitch()
        assertFalse(w.update(100)) // first news after starting without a known network
        w.start(100) // the VPN was built on network 100 (Wi-Fi)
        assertFalse(w.update(100)) // signal or speed changed: same network
        assertTrue(w.update(200)) // moved to mobile data
        assertFalse(w.update(200))
        assertTrue(w.update(100)) // and back
    }

    @Test
    fun versions() {
        assertTrue(Versions.isNewer("1.0.10", "1.0.9"))
        assertFalse(Versions.isNewer("v1.0.0", "1.0.0"))
        val assets = listOf(
            Versions.Asset("Aspida.apk", "u", 1),
            Versions.Asset("Aspida-arm64-v8a.apk", "a", 1),
            Versions.Asset("SHA256SUMS.txt", "s", 1),
        )
        assertEquals("Aspida-arm64-v8a.apk", Versions.pickApk(assets, listOf("arm64-v8a"))!!.name)
        assertEquals("Aspida.apk", Versions.pickApk(assets, listOf("x86"))!!.name)
    }
}

class LocalRoutesTest {
    private fun inside(routes: List<com.polemarxos.aspida.engine.LocalRoutes.Prefix>, ip: String): Boolean {
        val a = java.math.BigInteger(1, java.net.InetAddress.getByName(ip).address)
        val bits = java.net.InetAddress.getByName(ip).address.size * 8
        return routes.any { p ->
            p.address.address.size * 8 == bits &&
                java.math.BigInteger(1, p.address.address).shiftRight(bits - p.length) == a.shiftRight(bits - p.length)
        }
    }

    @org.junit.Test
    fun privateRangesLeftOutEverythingElseIn() {
        val v4 = com.polemarxos.aspida.engine.LocalRoutes.allExcept(false, com.polemarxos.aspida.engine.LocalRoutes.localV4)
        for (ip in listOf("192.168.1.50", "10.252.0.1", "172.20.1.1", "169.254.3.3", "224.0.0.251", "239.255.255.250")) {
            org.junit.Assert.assertFalse(ip, inside(v4, ip))
        }
        for (ip in listOf("8.8.8.8", "1.1.1.1", "172.32.0.1", "11.0.0.1", "192.169.0.1", "149.102.246.210", "100.64.0.1")) {
            org.junit.Assert.assertTrue(ip, inside(v4, ip))
        }
        val v6 = com.polemarxos.aspida.engine.LocalRoutes.allExcept(true, com.polemarxos.aspida.engine.LocalRoutes.localV6)
        org.junit.Assert.assertFalse(inside(v6, "fd00:6968::1"))
        org.junit.Assert.assertFalse(inside(v6, "fe80::1"))
        org.junit.Assert.assertFalse(inside(v6, "ff02::fb"))
        org.junit.Assert.assertTrue(inside(v6, "2a00:1450:4025::5f"))
        println("routes: v4 ${v4.size}, v6 ${v6.size}")
        org.junit.Assert.assertTrue(v4.size < 60 && v6.size < 60)
    }

    @org.junit.Test
    fun tunnelOwnAddressesStayInside() {
        val wg = com.polemarxos.aspida.engine.WgConfig(
            ByteArray(32), listOf("10.252.29.157/32", "fd00:6968:6564:abba::afc:1d9d/128"),
            listOf("10.252.0.1", "fd00:6968:6564:abba::1"), null, null,
            listOf(com.polemarxos.aspida.engine.WgConfig.Peer(ByteArray(32), null, "x:1", listOf("0.0.0.0/0", "::/0", "192.168.50.0/24"), null)),
        )
        val keep = com.polemarxos.aspida.engine.LocalRoutes.keepInTunnel(wg).map { it.toString() }
        org.junit.Assert.assertTrue(keep.toString(), "10.252.0.1/32" in keep && "192.168.50.0/24" in keep && "10.252.29.157/32" in keep)
        org.junit.Assert.assertFalse(keep.toString(), keep.any { it.endsWith("/0") })
    }
}
