package com.polemarxos.aspida.engine

import java.math.BigInteger
import java.net.InetAddress

/**
 * Local Network Protection off (on trusted Wi-Fi): the private address ranges of home networks
 * are left out of the VPN, so the TV, printer or NAS can be reached. Always the fixed private
 * ranges, never what the Wi-Fi says is "local" (that trick leaks real traffic: TunnelCrack).
 */
object LocalRoutes {
    data class Prefix(val address: InetAddress, val length: Int) {
        override fun toString() = "${address.hostAddress}/$length"
    }

    /** Home networks, link-local, multicast (device discovery) and broadcast. */
    val localV4 = listOf("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "224.0.0.0/3") // multicast (device discovery), reserved and broadcast
    val localV6 = listOf("fc00::/7", "fe80::/10", "ff00::/8")

    fun parse(cidr: String): Prefix? = runCatching {
        val (ip, len) = cidr.trim().split('/').let { it[0] to (it.getOrNull(1)?.toInt()) }
        val a = InetAddress.getByName(ip)
        Prefix(a, len ?: a.address.size * 8)
    }.getOrNull()

    /** Every address except [excluded], as a list of routes (one family). */
    fun allExcept(v6: Boolean, excluded: List<String>): List<Prefix> {
        val bits = if (v6) 128 else 32
        var out = listOf(Prefix(InetAddress.getByAddress(ByteArray(bits / 8)), 0))
        for (e in excluded.mapNotNull { parse(it) }.filter { (it.address.address.size * 8) == bits }) {
            out = out.flatMap { subtract(it, e, bits) }
        }
        return out
    }

    private fun num(p: Prefix) = BigInteger(1, p.address.address)
    private fun make(n: BigInteger, len: Int, bits: Int): Prefix {
        val raw = n.toByteArray().takeLast(bits / 8).toByteArray()
        val bytes = ByteArray(bits / 8 - raw.size) + raw
        return Prefix(InetAddress.getByAddress(bytes), len)
    }

    private fun contains(outer: Prefix, inner: Prefix, bits: Int): Boolean {
        if (inner.length < outer.length) return false
        val shift = bits - outer.length
        return num(outer).shiftRight(shift) == num(inner).shiftRight(shift)
    }

    /** [p] without [e]. */
    private fun subtract(p: Prefix, e: Prefix, bits: Int): List<Prefix> = when {
        contains(e, p, bits) -> emptyList()
        !contains(p, e, bits) -> listOf(p)
        else -> {
            val len = p.length + 1
            val low = make(num(p), len, bits)
            val high = make(num(p).setBit(bits - len), len, bits)
            subtract(low, e, bits) + subtract(high, e, bits)
        }
    }

    /**
     * The tunnel's own addresses that must stay inside it although they are private: its DNS
     * servers, its own address and networks reached only through it (narrower AllowedIPs, like a
     * home network at 192.168.1.0/24).
     */
    fun keepInTunnel(wg: WgConfig): List<Prefix> {
        val keep = mutableListOf<Prefix>()
        for (d in wg.dnsServers) parse(d)?.let { keep += Prefix(it.address, it.address.address.size * 8) }
        for (a in wg.addresses) parse(a)?.let { keep += Prefix(it.address, it.address.address.size * 8) }
        val local = (localV4 + localV6).mapNotNull { parse(it) }
        for (peer in wg.peers) for (ip in peer.allowedIps) {
            val p = parse(ip) ?: continue
            val bits = p.address.address.size * 8
            if (local.any { l -> l.address.address.size * 8 == bits && contains(l, p, bits) }) keep += p
        }
        return keep
    }
}
