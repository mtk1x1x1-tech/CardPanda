package com.pcr532.tool

import com.hoho.android.usbserial.driver.UsbSerialPort
import kotlin.concurrent.thread

/**
 * USB 序列埠封裝：背景執行緒持續把 port.read() 收到的位元組塞進緩衝區，
 * 讓上層（Pn532）可以用「收集 wait 毫秒、靜默即提前返回」的方式讀回應，
 * 與桌面版 pyserial 的 in_waiting/read 行為等價。
 */
class SerialLink(private val port: UsbSerialPort) {

    private val lock = Any()
    private var buf = ByteArray(0)

    /**
     * 獨佔門：Pn532 二進位幀操作與 Rev（REVG 文字協議）操作不可交錯。
     * 官方 APK 註明「COM 同時只允許一個執行緒操作」；背景 Reader 只負責
     * 塞緩衝區（走 lock），不持卡門，故不受影響。
     */
    private val gate = java.util.concurrent.locks.ReentrantLock()

    fun <T> gated(block: () -> T): T {
        gate.lock()
        try {
            return block()
        } finally {
            gate.unlock()
        }
    }

    @Volatile
    private var running = false
    private var reader: Thread? = null

    val isOpen: Boolean get() = port.isOpen

    fun start() {
        running = true
        reader = thread(name = "pn532-reader") {
            val tmp = ByteArray(4096)
            while (running) {
                try {
                    val n = port.read(tmp, 150)
                    if (n > 0) {
                        synchronized(lock) { buf += tmp.copyOf(n) }
                    }
                } catch (e: Exception) {
                    if (!running || !port.isOpen) break
                    try { Thread.sleep(20) } catch (_: InterruptedException) { break }
                }
            }
        }
    }

    fun available(): Int = synchronized(lock) { buf.size }

    /** 從緩衝區讀出最多 len 位元組到 dst，回傳實際讀取筆數 */
    fun readInto(dst: ByteArray, len: Int): Int = synchronized(lock) {
        val n = minOf(len, buf.size)
        if (n > 0) {
            System.arraycopy(buf, 0, dst, 0, n)
            buf = buf.copyOfRange(n, buf.size)
        }
        n
    }

    fun flush() {
        synchronized(lock) { buf = ByteArray(0) }
    }

    fun write(data: ByteArray) {
        port.write(data, 1000)
    }

    /**
     * Raw TX：XModem 大量上傳用，直接寫 port.write()。
     * TX 方向獨立於 Reader 的 lock，安全。
     */
    fun rawWrite(data: ByteArray) {
        port.write(data, 1000)
    }

    fun rawWrite(b: Int) {
        port.write(byteArrayOf(b.toByte()), 1000)
    }

    fun close() {
        running = false
        reader?.join(600)
        reader = null
        try { port.close() } catch (_: Exception) {}
    }
}
