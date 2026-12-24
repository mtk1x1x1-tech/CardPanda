package com.pcr532.tool

import java.util.Random

/**
 * Foomiibo — amiibo dump 產生器，自官方 APK cn.rrg.rdv.activities.tools.Foomiibo
 * （jadx 反編譯）忠實移植。
 *
 * 532-byte dump 佈局：
 * - [0] = uid[8]（BCC-like byte）
 * - [1..7] = magic {72, 15, -32, -15, 16, -1, -18}
 * - [40..43] = {-91, 0, 0, 0}
 * - [468..476] = 9-byte random UID（uid[0]=4, uid[3]=BCC, uid[8]=XOR）
 * - [488..519] = 32 random bytes（SDK>=24 路徑）
 * - [84..99] 與 [476..491] = 輸入的 16 bytes hex（loop 同時寫兩處，488..491 被覆寫 4 bytes）
 * - [520..523] = {1, 0, 15, -67}
 * - [524..527] = {0, 0, 0, 4}
 * - [528..531] = {95, 0, 0, 0}
 */
object Foomiibo {

    /**
     * 官方 generateData(String str)：str = 32 個 hex 字元（16 bytes UID）。
     * 若 str 為空或 null → 全隨機（先產生 32-hex 字串再呼叫）。
     */
    fun generate(str: String? = null): ByteArray {
        val s = if (str.isNullOrBlank()) randomUidHex() else str.trim()
        require(s.length == 32) { "UID hex 須為 32 字元，收到 ${s.length}" }
        return generateData(s)
    }

    /** 官方 generateData(String str) 直接移植。 */
    private fun generateData(str: String): ByteArray {
        val bArr = ByteArray(532)
        val uid = generateRandomUID()
        System.arraycopy(uid, 0, bArr, 468, uid.size)
        bArr[0] = uid[8]
        System.arraycopy(byteArrayOf(72, 15, -32, -15, 16, -1, -18), 0, bArr, 1, 7)
        System.arraycopy(byteArrayOf(-91, 0, 0, 0), 0, bArr, 40, 4)
        System.arraycopy(byteArrayOf(1, 0, 15, -67), 0, bArr, 520, 4)
        System.arraycopy(byteArrayOf(0, 0, 0, 4), 0, bArr, 524, 4)
        System.arraycopy(byteArrayOf(95, 0, 0, 0), 0, bArr, 528, 4)
        // SDK>=24：32 random bytes @488（官方用 new Random() 非 SecureRandom）
        System.arraycopy(getRandomBytes(32), 0, bArr, 488, 32)
        // 16 bytes hex 同時寫 84..99 與 476..491（後者覆寫 488..491 的 4 bytes）
        var i = 0
        var i2 = 84
        var i3 = 476
        val s = str
        while (i < 16) {
            val i4 = i + 2
            val b = s.substring(i, i4).toInt(16).toByte()
            bArr[i2] = b
            bArr[i3] = b
            i2++
            i3++
            i = i4
        }
        return bArr
    }

    /** 官方 generateRandomUID：uid[0]=4, uid[3]=BCC, uid[8]=XOR of uid[4..7]。 */
    private fun generateRandomUID(): ByteArray {
        val randomBytes = getRandomBytes(9)
        randomBytes[0] = 4
        randomBytes[3] = (((randomBytes[0].toInt() xor 136) xor randomBytes[1].toInt()) xor randomBytes[2].toInt()).toByte()
        randomBytes[8] = (((randomBytes[4].toInt() xor randomBytes[5].toInt()) xor randomBytes[6].toInt()) xor randomBytes[7].toInt()).toByte()
        return randomBytes
    }

    private fun getRandomBytes(n: Int): ByteArray {
        val bArr = ByteArray(n)
        Random().nextBytes(bArr)
        return bArr
    }

    /** 全隨機路徑：產生 9-byte UID → 轉 32-hex 字串（官方 instance overload 的等效）。 */
    private fun randomUidHex(): String {
        val uid = generateRandomUID()
        return "%02x%02x%02x%02x%02x%02x%02x%02x%02x".format(
            uid[0].toInt() and 0xFF, uid[1].toInt() and 0xFF, uid[2].toInt() and 0xFF,
            uid[3].toInt() and 0xFF, uid[4].toInt() and 0xFF, uid[5].toInt() and 0xFF,
            uid[6].toInt() and 0xFF, uid[7].toInt() and 0xFF, uid[8].toInt() and 0xFF,
        )
    }
}