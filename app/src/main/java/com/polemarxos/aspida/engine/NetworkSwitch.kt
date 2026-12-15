package com.polemarxos.aspida.engine

/**
 * Tells when the phone moved to another network (Wi-Fi ↔ mobile data, or another Wi-Fi).
 * Updates about the same network (signal, speed) don't count. Pure Kotlin (unit tested).
 */
class NetworkSwitch {
    private var current: Long? = null

    /** The network the VPN was built on. */
    fun start(handle: Long?) {
        current = handle
    }

    /** A network update: true when it is a different network than before. */
    fun update(handle: Long): Boolean {
        val before = current
        current = handle
        return before != null && before != handle
    }
}
