package com.polemarxos.aspida.engine

import java.util.Base64

/** A WireGuard configuration in the usual wg-quick format (the .conf files VPN providers hand out). */
data class WgConfig(
    val privateKey: ByteArray,
    val addresses: List<String>,
    val dns: List<String>,
    val mtu: Int?,
    val listenPort: Int?,
    val peers: List<Peer>,
) {
    data class Peer(
        val publicKey: ByteArray,
        val presharedKey: ByteArray?,
        val endpoint: String?,
        val allowedIps: List<String>,
        val keepalive: Int?,
    )

    val hasIpv4 get() = addresses.any { !it.contains(':') }
    val hasIpv6 get() = addresses.any { it.contains(':') }

    /** The DNS servers that are IP addresses (wg-quick also allows search domains there). */
    val dnsServers get() = dns.filter { isIp(it) }

    /**
     * The configuration in WireGuard's UAPI form. [resolve] turns an endpoint host name into an IP address
     * (it is called only for names, not for addresses).
     */
    fun toUapi(resolve: (String) -> String): String = buildString {
        append("private_key=").append(hex(privateKey)).append('\n')
        listenPort?.let { append("listen_port=").append(it).append('\n') }
        append("replace_peers=true\n")
        for (p in peers) {
            append("public_key=").append(hex(p.publicKey)).append('\n')
            p.presharedKey?.let { append("preshared_key=").append(hex(it)).append('\n') }
            p.endpoint?.let { ep ->
                val (host, port) = splitEndpoint(ep)
                val ip = if (isIp(host)) host else resolve(host)
                val shown = if (ip.contains(':')) "[$ip]" else ip
                append("endpoint=").append(shown).append(':').append(port).append('\n')
            }
            p.keepalive?.let { append("persistent_keepalive_interval=").append(it).append('\n') }
            append("replace_allowed_ips=true\n")
            for (a in p.allowedIps) append("allowed_ip=").append(a).append('\n')
        }
    }

    companion object {
        /** Reads a .conf file; throws [IllegalArgumentException] with a readable message when it is not valid. */
        fun parse(text: String): WgConfig {
            var section = ""
            var privateKey: ByteArray? = null
            val addresses = mutableListOf<String>()
            val dns = mutableListOf<String>()
            var mtu: Int? = null
            var listenPort: Int? = null
            val peers = mutableListOf<Peer>()
            var peer: MutableMap<String, String>? = null

            fun finishPeer() {
                val p = peer ?: return
                val pub = p["publickey"] ?: throw IllegalArgumentException("A [Peer] has no PublicKey")
                peers += Peer(
                    publicKey = key(pub, "PublicKey"),
                    presharedKey = p["presharedkey"]?.let { key(it, "PresharedKey") },
                    endpoint = p["endpoint"]?.also { splitEndpoint(it) },
                    allowedIps = list(p["allowedips"] ?: "").ifEmpty { listOf("0.0.0.0/0", "::/0") },
                    keepalive = p["persistentkeepalive"]?.let {
                        if (it.equals("off", true)) null else it.toIntOrNull()
                            ?: throw IllegalArgumentException("PersistentKeepalive is not a number")
                    },
                )
                peer = null
            }

            for (raw in text.lines()) {
                val line = raw.substringBefore('#').trim()
                if (line.isEmpty()) continue
                if (line.startsWith("[") && line.endsWith("]")) {
                    finishPeer()
                    section = line.substring(1, line.length - 1).trim().lowercase()
                    if (section == "peer") peer = mutableMapOf()
                    continue
                }
                val eq = line.indexOf('=')
                if (eq < 0) continue
                val k = line.substring(0, eq).trim().lowercase()
                val v = line.substring(eq + 1).trim()
                when (section) {
                    "interface" -> when (k) {
                        "privatekey" -> privateKey = key(v, "PrivateKey")
                        "address" -> addresses += list(v)
                        "dns" -> dns += list(v)
                        "mtu" -> mtu = v.toIntOrNull()?.takeIf { it in 576..9000 }
                            ?: throw IllegalArgumentException("MTU must be a number between 576 and 9000")
                        "listenport" -> listenPort = v.toIntOrNull()?.takeIf { it in 0..65535 }
                            ?: throw IllegalArgumentException("ListenPort is not a valid port")
                    }
                    "peer" -> {
                        val p = peer!!
                        if (k == "allowedips" && p.containsKey(k)) p[k] = p[k] + "," + v else p[k] = v
                    }
                }
            }
            finishPeer()
            val pk = privateKey ?: throw IllegalArgumentException("The [Interface] has no PrivateKey")
            if (addresses.isEmpty()) throw IllegalArgumentException("The [Interface] has no Address")
            for (a in addresses) parseCidr(a) ?: throw IllegalArgumentException("Address \"$a\" is not valid")
            if (peers.isEmpty()) throw IllegalArgumentException("There is no [Peer]")
            for (p in peers) for (a in p.allowedIps) parseCidr(a) ?: throw IllegalArgumentException("AllowedIPs \"$a\" is not valid")
            return WgConfig(pk, addresses, dns, mtu, listenPort, peers)
        }

        private fun list(v: String) = v.split(',').map { it.trim() }.filter { it.isNotEmpty() }

        private fun key(b64: String, what: String): ByteArray {
            val k = try {
                Base64.getDecoder().decode(b64.trim())
            } catch (_: IllegalArgumentException) {
                null
            }
            if (k == null || k.size != 32) throw IllegalArgumentException("$what is not a valid WireGuard key")
            return k
        }

        fun hex(b: ByteArray) = b.joinToString("") { "%02x".format(it.toInt() and 0xff) }

        /** "host:port" or "[v6]:port" → host and port. */
        fun splitEndpoint(ep: String): Pair<String, Int> {
            val e = ep.trim()
            val (host, port) = if (e.startsWith("[")) {
                val close = e.indexOf(']')
                if (close < 0 || close + 1 >= e.length || e[close + 1] != ':') throw IllegalArgumentException("Endpoint \"$ep\" is not valid")
                e.substring(1, close) to e.substring(close + 2)
            } else {
                val i = e.lastIndexOf(':')
                if (i <= 0) throw IllegalArgumentException("Endpoint \"$ep\" has no port")
                e.substring(0, i) to e.substring(i + 1)
            }
            val p = port.toIntOrNull()?.takeIf { it in 1..65535 } ?: throw IllegalArgumentException("Endpoint \"$ep\" has no valid port")
            return host to p
        }

        fun isIp(s: String): Boolean = isIpv4(s) || (s.contains(':') && s.all { it.isLetterOrDigit() || it == ':' || it == '.' } && s.count { it == ':' } >= 2)

        fun isIpv4(s: String): Boolean {
            val parts = s.split('.')
            return parts.size == 4 && parts.all { p -> p.isNotEmpty() && p.length <= 3 && p.all { it.isDigit() } && p.toInt() <= 255 }
        }

        /** "10.0.0.2/32" → address and prefix length (a missing prefix means a single address). */
        fun parseCidr(s: String): Pair<String, Int>? {
            val addr = s.substringBefore('/').trim()
            val v6 = addr.contains(':')
            if (!isIp(addr)) return null
            val max = if (v6) 128 else 32
            val prefix = if (s.contains('/')) s.substringAfter('/').trim().toIntOrNull() ?: return null else max
            if (prefix !in 0..max) return null
            return addr to prefix
        }
    }
}
