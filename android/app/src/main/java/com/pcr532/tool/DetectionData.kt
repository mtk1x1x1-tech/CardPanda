package com.pcr532.tool

/**
 * 偵測記錄封包解析——移植自 OpenRevGP（AuroraRAS）DetectionData.c。
 *
 * 封包結構（DetectionData.c，packet.length 含自身 2 bytes）：
 *   header: uint16 length（LE，= 2 + Σ(len_unit+2)）
 *   units:  每個 unit stride = len_unit + 2
 *   unit:   magic(1) len_unit(1) type(1) block(1)
 *           uid(4 BE) nt(4 BE) nr(4 BE) ar(4 BE) [+ padding]
 *
 * nt/nr/ar 三元組是 Crypto1 中間值，喂 mfkey32v2（RfidResearchGroup/proxmark3
 * tools/mfc/card_reader/mfkey32v2.c）可還原扇區金鑰：
 *   mfkey32v2 <uid> <nt> <nr> <ar> <nt2> <nr2> <ar2>
 * 同一 (uid, block) 需兩組 nonce（reader→card 與 card→reader 各一）才能算出金鑰。
 *
 * Rev.downloadDet() 給的 count 是前 2 bytes **LE**（官方 toIntFrom2Byte）；
 * count<4 = 沒有結果。此處照 DetectionData.c 的 process_packet 語意：
 * offset 從 2 起、每次 +len_unit+2，走到大於 declared length-2 為止；
 * 邊界檢查 + stride<16 即停，防垃圾資料死迴圈。
 */
object DetectionData {

    data class Unit(
        val magic: Int,
        val lenUnit: Int,
        val type: Int,
        val block: Int,
        val uid: Long,
        val nt: Long,
        val nr: Long,
        val ar: Long,
    )

    /** 解析 units；回傳空清單 = 沒有可解析的 unit（count<4 也走這裡） */
    fun parse(bytes: ByteArray): List<Unit> {
        if (bytes.size < 4) return emptyList()
        val declared = (bytes[0].toInt() and 0xFF) or ((bytes[1].toInt() and 0xFF) shl 8)
        // declared 含 header 2 bytes 且不得超過實際收到的資料；不合理就掃到底
        val limit = if (declared in 4..bytes.size) declared else bytes.size
        val out = ArrayList<Unit>()
        var off = 2
        while (off + 18 <= limit && out.size < 4096) {
            val lenUnit = bytes[off + 1].toInt() and 0xFF
            val stride = lenUnit + 2
            if (stride < 16 || off + stride > limit) break
            out.add(
                Unit(
                    bytes[off].toInt() and 0xFF, lenUnit,
                    bytes[off + 2].toInt() and 0xFF, bytes[off + 3].toInt() and 0xFF,
                    be32(bytes, off + 4), be32(bytes, off + 8),
                    be32(bytes, off + 12), be32(bytes, off + 16),
                )
            )
            off += stride
        }
        return out
    }

    /** 完整報告文字：unit 表 + 每 (uid,block) 的 mfkey32v2 候選行 */
    fun report(bytes: ByteArray): String {
        val count = (bytes[0].toInt() and 0xFF) or ((bytes[1].toInt() and 0xFF) shl 8)
        val units = parse(bytes)
        val sb = StringBuilder()
        sb.append("偵測記錄：count=$count，解析到 ").append(units.size).append(" 個 unit\n\n")
        if (units.isEmpty()) {
            sb.append("（沒有可解析的 unit——可能沒做過偵測，或資料格式非 DetectionData）")
            return sb.toString()
        }
        for ((i, u) in units.withIndex()) {
            sb.append("[%02d] magic=%02X type=%d block=%d UID=%08X\n".format(i, u.magic, u.type, u.block, u.uid))
            sb.append("     nt=%08X  nr=%08X  ar=%08X\n".format(u.nt, u.nr, u.ar))
        }
        // mfkey32v2 候選：同 (uid, block) 分組
        sb.append("\n── mfkey32v2 候選（同 uid+block 分組）──\n")
        val groups = LinkedHashMap<Pair<Long, Int>, MutableList<Unit>>()
        for (u in units) groups.getOrPut(u.uid to u.block) { mutableListOf() }.add(u)
        var printed = 0
        for ((key, g) in groups) {
            if (g.size < 2) continue   // 一組 nonce 算不出金鑰
            val a = g[0]; val z = g[1]
            sb.append("block ").append(a.block).append(" UID=%08X\n".format(key.first))
            sb.append("mfkey32v2 %08X %08X %08X %08X %08X %08X %08X\n"
                .format(a.uid, a.nt, a.nr, a.ar, z.nt, z.nr, z.ar))
            printed++
            if (printed >= 64) { sb.append("…（超過 64 組，僅列前 64）\n"); break }
        }
        if (printed == 0) {
            sb.append("（每個 uid+block 只有 1 組 nonce——mfkey32v2 需兩組；多讀幾次同一扇區）")
        }
        return sb.toString()
    }

    private fun be32(b: ByteArray, i: Int): Long {
        var v = 0L
        for (k in 0 until 4) v = (v shl 8) or (b[i + k].toLong() and 0xFF)
        return v
    }
}