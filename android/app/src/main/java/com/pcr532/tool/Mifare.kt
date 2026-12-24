package com.pcr532.tool

import java.io.ByteArrayOutputStream

// ---------------- 工具 ----------------

fun hexToBytes(hex: String): ByteArray {
    val h = hex.replace(" ", "").replace("-", "").uppercase()
    require(h.length % 2 == 0 && h.all { it in "0123456789ABCDEF" }) { "非十六進位字串: $hex" }
    val out = ByteArray(h.length / 2)
    for (i in out.indices) {
        out[i] = ((Character.digit(h[2 * i], 16) shl 4) + Character.digit(h[2 * i + 1], 16)).toByte()
    }
    return out
}

fun bytesToHex(bb: ByteArray): String {
    val sb = StringBuilder(bb.size * 2)
    for (x in bb) sb.append(String.format("%02X", x))
    return sb.toString()
}

/** 位址 + hex 傾印（每行 16 bytes） */
fun formatHex(data: ByteArray): String {
    val sb = StringBuilder()
    var i = 0
    while (i < data.size) {
        sb.append(String.format("%04X: ", i))
        val end = minOf(i + 16, data.size)
        for (j in i until end) sb.append(String.format("%02X ", data[j]))
        i = end
        sb.append('\n')
    }
    return sb.toString()
}

// ---------------- 金鑰庫 ----------------

object Keysets {
    // Fudan 後門金鑰（Teuwen 2024 研究公開）
    val BACKDOOR = listOf("A31667A8CEC1", "518B3354E760")

    val COMMON = listOf(
        "FFFFFFFFFFFF", "A0A1A2A3A4A5", "B0B1B2B3B4B5", "4D3A99C351DD",
        "1A982C7E459A", "AABBCCDDEEFF", "123456789ABC", "010203040506",
        "000000000000", "D3F7D3F7D3F7", "7144A4390000",
    )

    /** 組合完整金鑰庫（去重、保持順序；UID 衍生 patterns 優先於長字典） */
    fun build(uid: ByteArray? = null, extra: List<String> = emptyList()): List<ByteArray> {
        val ordered = ArrayList<ByteArray>()
        val seen = HashSet<String>()
        fun add(k: String) {
            val kk = k.replace(" ", "").replace("-", "").uppercase()
            if (kk.length == 12 && kk.all { it in "0123456789ABCDEF" } && seen.add(kk)) {
                ordered.add(hexToBytes(kk))
            }
        }
        COMMON.forEach { add(it) }
        BACKDOOR.forEach { add(it) }
        if (uid != null && uid.isNotEmpty()) {
            val u = bytesToHex(uid)
            listOf(u + "0000", "0000" + u, u + u.take(4), (u + u + u).take(12)).forEach { add(it) }
        }
        extra.forEach { add(it) }
        return ordered
    }
}

// ---------------- 卡片幾何 ----------------

object Geometry {
    /** (扇區數, 區塊數)；無法辨識時預設 1K */
    fun of(sak: Int): Pair<Int, Int> = when (sak) {
        0x18 -> Pair(40, 256)   // 4K
        0x09 -> Pair(5, 20)     // Mini
        else -> Pair(16, 64)    // 1K
    }

    fun firstBlock(sector: Int): Int =
        if (sector < 32) sector * 4 else 128 + (sector - 32) * 16

    fun blockCount(sector: Int): Int = if (sector < 32) 4 else 16
}

// ---------------- MIFARE Classic ----------------

/** 扇區金鑰結果：sector -> (KeyA, KeyB) */
typealias SectorKeys = Map<Int, Pair<ByteArray?, ByteArray?>>

class MifareCard(private val p: Pn532) {

    var tg = 0
    var uid = ByteArray(0)
    var atqa = ByteArray(0)
    var sak = 0

    val geometry: Pair<Int, Int> get() = Geometry.of(sak)

    val typeName: String
        get() = when (sak) {
            0x08 -> "MIFARE Classic 1K"
            0x18 -> "MIFARE Classic 4K"
            0x09 -> "MIFARE Mini"
            0x00 -> "Ultralight/NTAG"
            else -> String.format("SAK=0x%02X", sak)
        }

    fun detect(attempts: Int = 4): Boolean {
        val r = p.listTarget(waitMs = 1000, attempts = attempts) ?: return false
        tg = r.tg; uid = r.uid; atqa = r.atqa; sak = r.sak
        return true
    }

    fun auth(block: Int, keyType: Char, key: ByteArray): Boolean {
        val cmd = byteArrayOf(if (keyType == 'A') 0x60 else 0x61, block.toByte()) + key + uid
        val (st, _) = p.exchangeStatus(cmd, waitMs = 450)
        return st == 0x00
    }

    fun readBlock(block: Int): ByteArray? {
        val (st, data) = p.exchangeStatus(byteArrayOf(0x30, block.toByte()), waitMs = 450)
        return if (st == 0x00 && data.size >= 16) data.copyOfRange(0, 16) else null
    }

    fun writeBlock(block: Int, data16: ByteArray): Boolean {
        require(data16.size == 16) { "寫入資料必須 16 bytes" }
        val (st, _) = p.exchangeStatus(byteArrayOf(0xA0.toByte(), block.toByte()) + data16, waitMs = 500)
        return st == 0x00
    }

    /** 對所有扇區測試金鑰。回傳 sector -> (KeyA, KeyB) */
    fun checkKeys(
        keys: List<ByteArray>,
        progress: ((done: Int, total: Int) -> Unit)? = null,
        stopped: () -> Boolean = { false },
    ): SectorKeys {
        val (sc, _) = geometry
        val foundA = HashMap<Int, ByteArray>()
        val foundB = HashMap<Int, ByteArray>()
        for (s in 0 until sc) {
            if (stopped()) break
            val fb = Geometry.firstBlock(s)
            for (kt in charArrayOf('A', 'B')) {
                for (k in keys) {
                    if (stopped()) return toMap(foundA, foundB, sc)
                    if (auth(fb, kt, k)) {
                        if (kt == 'A') foundA[s] = k else foundB[s] = k
                        break
                    }
                }
            }
            progress?.invoke(s + 1, sc)
        }
        return toMap(foundA, foundB, sc)
    }

    private fun toMap(a: Map<Int, ByteArray>, bb: Map<Int, ByteArray>, sc: Int): SectorKeys {
        val m = LinkedHashMap<Int, Pair<ByteArray?, ByteArray?>>()
        for (s in 0 until sc) m[s] = Pair(a[s], bb[s])
        return m
    }

    /** 依已知金鑰讀取全部區塊 -> (dump, 失敗區塊清單) */
    fun readCard(
        keys: SectorKeys,
        progress: ((done: Int, total: Int, block: Int, ok: Boolean) -> Unit)? = null,
        stopped: () -> Boolean = { false },
    ): Pair<ByteArray, List<Int>> {
        val (sc, bc) = geometry
        val dump = ByteArray(bc)
        val failed = ArrayList<Int>()
        var done = 0
        for (s in 0 until sc) {
            val fb = Geometry.firstBlock(s)
            val n = Geometry.blockCount(s)
            val (ka, kb) = keys[s] ?: Pair(null, null)
            val kt: Char? = when {
                ka != null -> 'A'
                kb != null -> 'B'
                else -> null
            }
            for (i in 0 until n) {
                val b = fb + i
                if (stopped()) return Pair(dump, failed)
                if (kt == null) {
                    failed.add(b); done++
                    progress?.invoke(done, bc, b, false)
                    continue
                }
                // 只在扇區首塊重新認證（同扇區內認證狀態延續）
                if (b == fb) {
                    val key = if (kt == 'A') ka!! else kb!!
                    if (!auth(fb, kt, key)) {
                        failed.add(b); done++
                        progress?.invoke(done, bc, b, false)
                        continue
                    }
                }
                val data = readBlock(b)
                if (data != null) {
                    System.arraycopy(data, 0, dump, b * 16, 16)
                } else {
                    failed.add(b)
                }
                done++
                progress?.invoke(done, bc, b, data != null)
            }
        }
        return Pair(dump, failed)
    }

    /**
     * 將 dump 寫入卡片。
     * 策略：每扇區先認證（dump 內金鑰 → 出廠預設）→ 寫資料塊 → 最後寫尾塊。
     * includeBlock0: 嘗試寫 UID 塊（僅魔術卡可成功）
     * 回傳 (錯誤清單 (區塊, 原因), 驗證不一致區塊)
     */
    fun writeCard(
        dump: ByteArray,
        keys: SectorKeys,
        includeBlock0: Boolean = false,
        progress: ((done: Int, total: Int, block: Int, ok: Boolean) -> Unit)? = null,
        stopped: () -> Boolean = { false },
        verify: Boolean = true,
    ): Pair<List<Pair<Int, String>>, List<Int>> {
        val (sc, bc) = geometry
        val errors = ArrayList<Pair<Int, String>>()
        val defaultKey = hexToBytes("FFFFFFFFFFFF")
        var done = 0
        val total = bc + (if (includeBlock0) 1 else 0)

        if (includeBlock0) {
            val blk0 = dump.copyOfRange(0, 16)
            if (auth(0, 'A', defaultKey) || auth(0, 'B', defaultKey)) {
                if (!writeBlock(0, blk0)) errors.add(Pair(0, "UID 塊寫入失敗（可能非魔術卡）"))
            } else {
                errors.add(Pair(0, "UID 塊認證失敗（可能非魔術卡）"))
            }
            done++
            progress?.invoke(done, total, 0, true)
        }

        for (s in 0 until sc) {
            if (stopped()) break
            val fb = Geometry.firstBlock(s)
            val n = Geometry.blockCount(s)
            val (ka, kb) = keys[s] ?: Pair(null, null)
            var opened = false
            for (kt in charArrayOf('A', 'B')) {
                val k = (if (kt == 'A') ka else kb) ?: defaultKey
                if (auth(fb, kt, k)) { opened = true; break }
                if (!k.contentEquals(defaultKey) && auth(fb, kt, defaultKey)) { opened = true; break }
            }
            if (!opened) {
                for (i in 0 until n) {
                    errors.add(Pair(fb + i, "扇區認證失敗"))
                    done++
                    progress?.invoke(done, total, fb + i, false)
                }
                continue
            }
            for (i in 0 until n - 1) {
                val bb = fb + i
                if (!writeBlock(bb, dump.copyOfRange(bb * 16, bb * 16 + 16))) errors.add(Pair(bb, "寫入失敗"))
                done++
                progress?.invoke(done, total, bb, true)
            }
            val tb = fb + n - 1
            if (!writeBlock(tb, dump.copyOfRange(tb * 16, tb * 16 + 16))) errors.add(Pair(tb, "尾塊寫入失敗"))
            done++
            progress?.invoke(done, total, tb, true)
        }

        val mism = ArrayList<Int>()
        if (verify && errors.isEmpty()) {
            for (s in 0 until sc) {
                val fb = Geometry.firstBlock(s)
                val n = Geometry.blockCount(s)
                for (i in 0 until n) {
                    if (stopped()) break
                    val blk = fb + i
                    val data = readback(blk, keys)
                    if (data == null || !data.contentEquals(dump.copyOfRange(blk * 16, blk * 16 + 16))) {
                        mism.add(blk)
                    }
                }
            }
        }
        return Pair(errors, mism)
    }

    private fun readback(block: Int, keys: SectorKeys): ByteArray? {
        val (sc, _) = geometry
        for (s in 0 until sc) {
            val fb = Geometry.firstBlock(s)
            if (block >= fb && block < fb + Geometry.blockCount(s)) {
                val (ka, kb) = keys[s] ?: Pair(null, null)
                for (kt in charArrayOf('A', 'B')) {
                    val k = if (kt == 'A') ka else kb
                    if (k != null && auth(fb, kt, k)) return readBlock(block)
                }
                if (auth(fb, 'A', hexToBytes("FFFFFFFFFFFF"))) return readBlock(block)
                return null
            }
        }
        return null
    }

    /**
     * UID 複製：只把來源 UID 寫到空白魔術卡（不需來源卡金鑰/資料）。
     * 成功回傳 null；失敗回傳錯誤訊息。
     */
    fun uidClone(
        srcUid: ByteArray,
        sak: Int = 0x08,
        atqa: ByteArray = byteArrayOf(0x04, 0x00),
        log: (String) -> Unit,
    ): String? {
        if (!detect(attempts = 5)) {
            return "偵測不到卡片——請把空白魔術卡放上感應區"
        }
        val tgt = uid
        if (tgt.contentEquals(srcUid)) {
            return "感應區上的卡 UID 與來源相同——這可能就是來源卡本身。請換上空白魔術卡"
        }
        if (srcUid.size != 4) {
            return "目前支援 4 byte UID（來源為 ${srcUid.size} byte）"
        }
        log("目標卡 UID: ${bytesToHex(tgt)}，以出廠預設金鑰嘗試開鎖…")
        var bcc = 0
        for (bb in srcUid) bcc = bcc xor (bb.toInt() and 0xFF)
        val blk = srcUid + byteArrayOf(bcc.toByte(), sak.toByte()) + atqa.copyOfRange(0, 2) + ByteArray(8)
        log("將寫入塊 0: ${bytesToHex(blk)}")
        val defaultKey = hexToBytes("FFFFFFFFFFFF")
        val okKey = when {
            auth(0, 'A', defaultKey) -> 'A'
            auth(0, 'B', defaultKey) -> 'B'
            else -> null
        }
        if (okKey == null) {
            return "目標卡塊 0 認證失敗——這張卡不是出廠預設狀態。\n請確認是全新的 CUID/GEN2 魔術卡。"
        }
        if (!writeBlock(0, blk)) {
            return "塊 0 寫入失敗——此卡不支援 UID 寫入。\n一般空白卡無法改 UID，需要 CUID/GEN2 魔術卡。"
        }
        val rb = readBlock(0)
        if (rb == null || !rb.contentEquals(blk)) {
            return "寫入後讀回不一致"
        }
        log("UID 複製完成！${bytesToHex(srcUid)} 已寫入並驗證。")
        log("把卡片移開再重新放上（重新出場即套用新 UID），即可拿去電子鎖測試。")
        return null
    }
}

// ---------------- Ultralight / NTAG ----------------

class UltralightCard(private val p: Pn532) {

    private val CC_PAGES = mapOf(0x06 to 20, 0x0E to 41, 0x12 to 45, 0x3E to 135, 0x6D to 231)

    var tg = 0
    var uid = ByteArray(0)
    var atqa = ByteArray(0)
    var sak = 0

    fun detect(attempts: Int = 4): Boolean {
        val r = p.listTarget(waitMs = 1000, attempts = attempts) ?: return false
        tg = r.tg; uid = r.uid; atqa = r.atqa; sak = r.sak
        return true
    }

    private fun readPages(page: Int): ByteArray? {
        val (st, data) = p.exchangeStatus(byteArrayOf(0x30, page.toByte()), waitMs = 500)
        return if (st == 0 && data.size >= 16) data.copyOfRange(0, 16) else null
    }

    /** 讀取全部頁面；非 NTAG/Ultralight 回傳 null */
    fun readAll(
        progress: ((done: Int, total: Int) -> Unit)? = null,
        stopped: () -> Boolean = { false },
    ): ByteArray? {
        val first = readPages(0) ?: return null
        val cc = first.copyOfRange(12, 16)
        if (cc[0] != 0xE1.toByte()) return null
        val n = CC_PAGES[cc[2].toInt() and 0xFF] ?: 20
        val out = ByteArrayOutputStream()
        out.write(first)
        var pg = 4
        while (pg < n) {
            if (stopped()) break
            val dd = readPages(pg) ?: break
            val take = minOf(16, (n - pg) * 4)
            out.write(dd, 0, take)
            pg += 4
            progress?.invoke(pg, n)
        }
        return out.toByteArray()
    }

    fun writePage(page: Int, data4: ByteArray): Boolean {
        if (data4.size != 4) return false
        val (st, _) = p.exchangeStatus(byteArrayOf(0xA2.toByte(), page.toByte()) + data4, waitMs = 500)
        return st == 0
    }

    /** 逐頁寫入。skipUid=true 跳過頁 0-2（UID/內部頁）與頁 3（CC） */
    fun writeAll(
        dump: ByteArray,
        skipUid: Boolean = true,
        progress: ((done: Int, total: Int) -> Unit)? = null,
        stopped: () -> Boolean = { false },
    ): List<Int> {
        val nPages = dump.size / 4
        val errors = ArrayList<Int>()
        for (pg in 0 until nPages) {
            if (stopped()) break
            if (skipUid && pg < 3) continue
            if (pg == 3) continue
            if (!writePage(pg, dump.copyOfRange(pg * 4, pg * 4 + 4))) errors.add(pg)
            progress?.invoke(pg + 1, nPages)
        }
        return errors
    }
}
