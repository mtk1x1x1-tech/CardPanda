package com.pcr532.tool

import java.io.ByteArrayInputStream
import java.io.EOFException
import java.io.InputStream
import java.io.OutputStream

/**
 * XModem-128 大量傳輸——自官方 APK cn.rrg.chameleon.xmodem.XModem128
 * （AbstractXModem + XModem128，jadx 反編譯）移植。
 *
 * 線格式：SOH(0x01) + seq + ~seq + 128 資料 + checksum（8-bit 加總），
 * EOT=0x04 / ACK=0x06 / NAK=0x15 / CAN=0x18，錯誤額度 mErrorMax=20，
 * receive 緩衝 dataall 固定 4096 bytes（官方只有 XModem128 有完整實作，
 * XModem1024 是回傳 false 的 stub、XModem128E 是 Chameleon-E 變體）。
 *
 * 官方直接用 com.getInput()/getOutput() 的 raw 串流；本機版改為
 * RX 走 SerialLink 持續 Reader 的緩衝（[SerialLink.rxStream]）、TX 直接
 * 寫 port（[SerialLink.rawOutput]）。TX 方向獨立、不經 lock，安全；
 * RX 方向唯一的消費者就是 XModem（transfer 期間持 gate，別的 Pn532/Rev
 * 操作進不來），語意與官方 raw 讀取等價，且天然有 timeout 可控。
 *
 * 忠實移植的官方 quirks（皆保留）：
 * - recv：seq 比對成功後「先」遞增 expected，再驗補碼／chksum。
 * - send：ACK 等待迴圈只認 ACK 會 break；20 輪重試耗盡後照樣 advance
 *   seq（官方 bug，保留）。
 * - send 短塊補 0xFF；seq 由 1 起跳、(seq+1) % 256 回繞。
 *
 * 官方沒有的防死守（外掛，不改協議語意）：
 * - 每次 read 有 rxTimeoutMs；超過 → TimeoutEx，不算 protocol error。
 * - 每次迴圈iteration檢查 deadlineMs；超過 → CAN 收場。
 * - recv 的 IOException catch：官方只送 NAK 續圈；此處加 deadline 檢查
 *   避免 timeout 風暴（每 N 次檢查一次 deadline）。
 */

/** 從 SerialLink 的 Reader 緩衝區拉位元組，附 per-read timeout。 */
class LinkInputStream(private val link: SerialLink) : InputStream() {

    @Volatile
    var timeoutMs: Long = 5000

    override fun read(): Int {
        val t0 = System.currentTimeMillis()
        while (System.currentTimeMillis() - t0 < timeoutMs) {
            val b = ByteArray(1)
            if (link.readInto(b, 1) > 0) return b[0].toInt() and 0xFF
            Thread.sleep(2)
        }
        throw TimeoutEx("RX timeout after ${timeoutMs}ms")
    }
}

class TimeoutEx(msg: String) : Exception(msg)

class XModem128(
    private val input: InputStream,
    private val link: SerialLink,
) {

    /** 整體 deadline（epoch ms）；0 = 不設限 */
    @Volatile
    var deadlineMs: Long = 0

    private val sector = ByteArray(BLOCK)
    private val dataall = ByteArray(BUFFER)

    private fun checkDeadline() {
        if (deadlineMs > 0 && System.currentTimeMillis() > deadlineMs) {
            throw TimeoutEx("XModem deadline exceeded")
        }
    }

    private fun read(): Byte {
        val v = input.read()
        if (v < 0) throw EOFException("stream EOF")
        return (v and 0xFF).toByte()
    }

    private fun write(b: Int) { link.rawWrite(b) }
    private fun write(data: ByteArray) { link.rawWrite(data) }
    private fun flush() {}

    /** 官方 cancel()：單一 CAN。 */
    fun cancel() {
        write(CAN)
        flush()
    }

    private fun calcChecksum(data: ByteArray, len: Int): Byte {
        var sum = 0
        for (i in 0 until len) sum += data[i]
        return sum.toByte()
    }

    /**
     * 接收（下載方向）：資料 accum 在 dataall，EOT 且 errors==0 時整包寫出。
     * errors > 20 → CAN 收場回 false。成功時 out 收到完整 4096 bytes。
     */
    fun recv(out: OutputStream): Boolean {
        write(NAK)
        var expected: Byte = 1
        var errors = 0
        var iter = 0
        while (errors <= ERROR_MAX) {
            checkDeadline()
            iter++
            try {
                val b2 = read()
                if (b2.toInt() == EOT) {
                    if (errors != 0) {
                        write(CAN)
                        write(CAN)
                        return false
                    }
                    out.write(dataall)
                    write(CAN)
                    write(ACK)
                    return true
                }
                if (b2.toInt() != SOH) {
                    errors++
                    write(NAK)
                    write(NAK)
                    continue
                }
                val seq = read()
                val inv = read()
                for (i in sector.indices) sector[i] = read()
                val chk = read()
                if (seq != expected) {
                    errors++
                    write(NAK)
                    write(NAK)
                } else {
                    expected = (expected + 1).toByte()
                    if (seq.toInt() + inv.toInt() != -1) {
                        errors++
                        write(NAK)
                        write(NAK)
                    } else if (calcChecksum(sector, BLOCK) != chk) {
                        errors++
                        write(NAK)
                        write(NAK)
                    } else {
                        write(ACK)
                        System.arraycopy(sector, 0, dataall, (expected - 2) * BLOCK, BLOCK)
                    }
                }
            } catch (e: TimeoutEx) {
                // RX timeout：每 10 次 iteration 檢查一次 deadline，避免 timeout 風暴
                if (iter % 10 == 0) checkDeadline()
                write(NAK)
            }
        }
        write(CAN)
        return false
    }

    /**
     * 上傳方向：逐塊 128 bytes 送資料，EOF 後 EOT 迴圈等 ACK。
     * 回傳 false = 收到 CAN 或其他非 ACK 非 NAK 的怪 byte。
     * RX timeout 或 overall deadline → throw（由呼叫端 catch）。
     */
    fun send(data: InputStream): Boolean {
        val buf = ByteArray(BLOCK)
        var seq: Byte = 1
        while (true) {
            checkDeadline()
            var n = data.read(buf)
            if (n <= 0) {
                // EOF：官方 EOT 迴圈——寫 EOT、讀到 ACK 為止
                while (true) {
                    checkDeadline()
                    write(EOT)
                    if (read().toInt() == ACK) break
                }
                return true
            }
            if (n < BLOCK) {
                while (n < BLOCK) {
                    buf[n] = 0xFF.toByte()
                    n++
                }
            }
            var tries = 0
            while (tries < ERROR_MAX) {
                checkDeadline()
                val frame = ByteArray(BLOCK + 4)
                frame[0] = SOH.toByte()
                frame[1] = seq
                frame[2] = (255 - (seq.toInt() and 0xFF)).toByte()
                System.arraycopy(buf, 0, frame, 3, BLOCK)
                frame[BLOCK + 3] = calcChecksum(buf, BLOCK)
                write(frame)
                flush()
                // 官方：spin 迴圈每 1ms 讀一次、>20 次才認；此處用 ackTimeout 取代
                val b = read()
                if (b.toInt() == ACK) break
                if (b.toInt() == NAK) {
                    tries++
                    continue
                }
                // CAN 或其他怪 byte → 失敗
                return false
            }
            seq = ((seq.toInt() + 1) and 0xFF).toByte()
        }
    }

    companion object {
        const val SOH = 0x01
        const val EOT = 0x04
        const val ACK = 0x06
        const val NAK = 0x15
        const val CAN = 0x18
        const val BLOCK = 128
        const val ERROR_MAX = 20
        const val BUFFER = 4096
    }
}