package com.pcr532.tool

import android.hardware.usb.UsbDevice
import java.util.concurrent.atomic.AtomicBoolean

/** 全域共享狀態：連線、卡片、金鑰、Dump、日誌 */
object Hub {

    /** ATTACHED intent 冷啟動時暫存的裝置，等 ReadWriteFragment 消費後清空 */
    var pendingUsbDevice: UsbDevice? = null

    var link: SerialLink? = null
    var pn532: Pn532? = null
    var rev: Rev? = null
    var card: MifareCard? = null
    var ultra: UltralightCard? = null

    var keysFound: SectorKeys = emptyMap()
    var dump: ByteArray? = null
    var dumpLabel: String? = null

    val stopFlag = AtomicBoolean(false)

    private val lock = Any()
    private val listeners = ArrayList<(String) -> Unit>()
    val logLines = ArrayList<String>()

    fun addListener(f: (String) -> Unit) {
        synchronized(lock) { listeners.add(f) }
    }

    fun removeListener(f: (String) -> Unit) {
        synchronized(lock) { listeners.remove(f) }
    }

    fun log(msg: String) {
        synchronized(lock) {
            logLines.add(msg)
            if (logLines.size > 1000) logLines.removeAt(0)
            for (f in listeners.toList()) {
                try { f(msg) } catch (_: Exception) {}
            }
        }
    }

    fun clearLog() {
        synchronized(lock) { logLines.clear() }
    }

    fun resetStop() {
        stopFlag.set(false)
    }

    fun disconnect() {
        try { pn532?.close() } catch (_: Exception) {}
        pn532 = null
        rev = null
        card = null
        ultra = null
        link = null
    }
}
