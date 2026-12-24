package com.pcr532.tool

import java.io.ByteArrayOutputStream

data class FwInfo(val ic: Int, val ver: String, val support: Int)

data class Target(val tg: Int, val uid: ByteArray, val atqa: ByteArray, val sak: Int)

data class LfResult(
    val ok: Boolean,
    val freqCode: Int,
    val freqLabel: String,
    val uid: ByteArray,
    val cardNo: Long,
    val raw: ByteArray,
    val reason: String? = null,
)

/**
 * PN532 序列埠通訊層（自桌面版 pn532.py 逐行移植）。
 * 幀格式: 00 00 FF LEN LCS DATA... DCS 00
 */
class Pn532(private val link: SerialLink) {

    enum class Mode { HF, LF }

    var mode: Mode? = null
        private set
    var fw: FwInfo? = null
        private set

    val isOpen: Boolean get() = link.isOpen

    /** 成功回傳 null；失敗回傳錯誤訊息（並已關閉連線） */
    fun open(): String? {
        link.flush()
        link.write(WAKE)
        Thread.sleep(200)
        val r = send(byteArrayOf(0xD4.toByte(), 0x14, 0x01), waitMs = 500)
        if (find(r, 0xD5, 0x15) != null) {
            mode = Mode.HF
            fw = firmwareVersion()
            return null
        }
        // HF 未回應：偵測是否處於 LF/ID 模式（送 A5，看是否有 >=14 bytes 回應）
        val r2 = link.gated {
            link.flush()
            link.write(ID_A5)
            collect(800)
        }
        if (r2.size >= 14) {
            mode = Mode.LF
            return null
        }
        link.close()
        return "裝置無回應（HF SAM 與 LF A5 皆無回應）——請確認這是 PCR532 裝置"
    }

    fun close() {
        link.close()
        mode = null
    }

    // ---------- 幀處理 ----------

    private fun send(data: ByteArray, waitMs: Int = 800, retries: Int = 2): ByteArray =
        link.gated {
            repeat(retries + 1) {
                link.flush()
                link.write(build(data))
                val raw = collect(waitMs.toLong())
                if (raw.isNotEmpty()) return@gated raw
            }
            ByteArray(0)
        }

    /** 收集回應：收到資料且序列線靜默 idleMs 毫秒後提前返回（大幅加速失敗認證） */
    private fun collect(waitMs: Long, idleMs: Long = 15): ByteArray {
        val out = ByteArrayOutputStream()
        val t0 = System.currentTimeMillis()
        var last = -1L
        val tmp = ByteArray(1024)
        while (System.currentTimeMillis() - t0 < waitMs) {
            val n = link.available()
            if (n > 0) {
                val take = minOf(n, tmp.size)
                link.readInto(tmp, take)
                out.write(tmp, 0, take)
                last = System.currentTimeMillis()
            } else if (out.size() > 0 && last >= 0 && System.currentTimeMillis() - last >= idleMs) {
                break
            } else if (out.size() == 0) {
                Thread.sleep(10)
            }
        }
        return out.toByteArray()
    }

    private fun find(raw: ByteArray, tfi: Int, cmd: Int): ByteArray? {
        for (d in parseFrames(raw)) {
            if (d.size >= 2 && (d[0].toInt() and 0xFF) == tfi && (d[1].toInt() and 0xFF) == cmd) return d
        }
        return null
    }

    // ---------- 高階操作 ----------

    fun firmwareVersion(): FwInfo? {
        val r = send(byteArrayOf(0xD4.toByte(), 0x02), waitMs = 400)
        val d = find(r, 0xD5, 0x03) ?: return null
        if (d.size < 6) return null
        return FwInfo(
            d[2].toInt() and 0xFF,
            "${d[3].toInt() and 0xFF}.${d[4].toInt() and 0xFF}",
            d[5].toInt() and 0xFF,
        )
    }

    /** 偵測 14443A 卡片 */
    fun listTarget(waitMs: Int = 1000, attempts: Int = 3): Target? {
        repeat(attempts) {
            val r = send(byteArrayOf(0xD4.toByte(), 0x4A, 0x01, 0x00), waitMs = waitMs)
            val d = find(r, 0xD5, 0x4B)
            if (d != null && d.size > 4 && (d[2].toInt() and 0xFF) >= 1) {
                val body = d.copyOfRange(3, d.size)
                if (body.size >= 5) {
                    val tg = body[0].toInt() and 0xFF
                    val atqa = body.copyOfRange(1, 3)
                    val sak = body[3].toInt() and 0xFF
                    val ul = body[4].toInt() and 0xFF
                    if (ul > 0 && body.size >= 5 + ul) {
                        return Target(tg, body.copyOfRange(5, 5 + ul), atqa, sak)
                    }
                }
            }
            Thread.sleep(250)
        }
        return null
    }

    /** InDataExchange（payload 不含 Tg），回傳原始回應串流 */
    fun dataExchange(payload: ByteArray, waitMs: Int = 600): ByteArray {
        return send(byteArrayOf(0xD4.toByte(), 0x40) + payload, waitMs = waitMs)
    }

    /** 回傳 (status, data)；找不到回應幀時 status = -1 */
    fun exchangeStatus(payload: ByteArray, waitMs: Int = 600): Pair<Int, ByteArray> {
        val r = dataExchange(payload, waitMs)
        val d = find(r, 0xD5, 0x41)
        if (d != null && d.size >= 3) return Pair(d[2].toInt() and 0xFF, d.copyOfRange(3, d.size))
        return Pair(-1, ByteArray(0))
    }

    // ---------- 低頻 ID 卡（125 kHz）自訂 D4/D5 協定 ----------
    // 幀取自官方 PN532CardReader 反解，原樣送出、不經 build()。

    fun readIdCard(waitMs: Int = 1200): LfResult? {
        if (!isOpen) return null
        // Phase 1：送 A5 進入 ID 讀取模式
        link.flush()
        link.write(ID_A5)
        collect(waitMs.toLong())
        // Phase 2：送 D4 AC 讀卡
        link.flush()
        link.write(ID_D4AC)
        val resp = collect(waitMs.toLong() + 600)
        if (resp.size < 14) {
            return LfResult(false, 0, "?", ByteArray(0), 0, resp, "no_response")
        }
        val freq = resp[13].toInt() and 0xFF
        val uid = if (resp.size >= 18) resp.copyOfRange(14, 18) else ByteArray(0)
        var cardNo = 0L
        if (uid.size == 4) {
            for (bb in uid) cardNo = (cardNo shl 8) or (bb.toLong() and 0xFF)
        }
        val detected = freq != 0 || cardNo != 0L
        return LfResult(detected, freq, FREQ_LABEL[freq] ?: "?", uid, cardNo, resp)
    }

    companion object {
        val WAKE = byteArrayOf(0x55, 0x55) + ByteArray(12)

        // 14 bytes，原樣送出
        val ID_A5 = byteArrayOf(
            0x00, 0x00, 0xFF.toByte(), 0x06, 0xFA.toByte(),
            0xD4.toByte(), 0xA5.toByte(),
            0x5A.toByte(), 0xA5.toByte(), 0x5A.toByte(), 0xA5.toByte(), 0x5A.toByte(),
            0x00, 0x00,
        )
        // 11 bytes，原樣送出
        val ID_D4AC = byteArrayOf(
            0x00, 0x00, 0xFF.toByte(), 0x03, 0xFD.toByte(),
            0xD4.toByte(), 0xAC.toByte(), 0x00, 0x00, 0x00, 0x00,
        )

        val FREQ_LABEL = mapOf(
            0xAA to "125K", 0xAB to "250K", 0xAC to "375K", 0xAD to "500K", 0xAE to "750K",
        )

        fun build(data: ByteArray): ByteArray {
            val ln = data.size
            val lcs = (0x100 - ln) and 0xFF
            var sum = 0
            for (bb in data) sum += bb.toInt() and 0xFF
            val dcs = (0x100 - (sum and 0xFF)) and 0xFF
            return byteArrayOf(0, 0, 0xFF.toByte(), ln.toByte(), lcs.toByte()) +
                    data +
                    byteArrayOf(dcs.toByte(), 0)
        }

        /** 解析回應串流中的 PN532 資料幀（跳過 ACK），回傳含 TFI 的資料內容 */
        fun parseFrames(raw: ByteArray): List<ByteArray> {
            val out = ArrayList<ByteArray>()
            var i = 0
            while (i < raw.size - 5) {
                if (raw[i] == 0.toByte() && raw[i + 1] == 0.toByte() && raw[i + 2] == 0xFF.toByte()) {
                    // ACK 幀
                    if (raw[i + 3] == 0.toByte() && raw[i + 4] == 0xFF.toByte() &&
                        i + 5 < raw.size && raw[i + 5] == 0.toByte()
                    ) {
                        i += 6
                        continue
                    }
                    val ln = raw[i + 3].toInt() and 0xFF
                    val lcs = raw[i + 4].toInt() and 0xFF
                    if ((ln + lcs) and 0xFF == 0 && ln in 1..250 && i + 6 + ln <= raw.size) {
                        val data = raw.copyOfRange(i + 5, i + 5 + ln)
                        val dcs = raw[i + 5 + ln].toInt() and 0xFF
                        var s = 0
                        for (bb in data) s += bb.toInt() and 0xFF
                        if ((s + dcs) and 0xFF == 0) {
                            out.add(data)
                            i += 7 + ln
                            continue
                        }
                    }
                }
                i++
            }
            return out
        }
    }
}
