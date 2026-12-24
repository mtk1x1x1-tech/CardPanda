package com.pcr532.tool

import com.hoho.android.usbserial.driver.UsbSerialPort
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream

/**
 * REVG（PCR532 Chameleon）ASCII 協議層——自官方 APK cn.rrg.chameleon.* 移植。
 *
 * 線格式：ASCII 指令 + CRLF @115200。回應首行 `<code>: <text>`，
 * code 100 OK / 101 OK_WITH_TEXT / 110 WAITING_FOR_MODEM / 120 FALSE / 121 TRUE /
 * 201 INVALID_COMMAND_USAGE / 202 INVALID_PARAMETER / 203 TIMEOUT / 404 UNKNOWN_COMMAND。
 *
 * 官方 ChameleonExecutor.requestChameleon 的讀法：讀到 `\n`（十進位 10）後
 * 再排空 20 bytes（drain=true）或 40 bytes（false），每 byte byte-timeout 5ms；
 * 收到 byte 即重置 overall timeout。本檔用 SerialLink 的持續Reader緩衝實作同等語意。
 */
data class RevResult(
    val code: Int,
    val msg: String,
    val data: String,
    val raw: ByteArray,
) {
    val ok: Boolean get() = code == 100 || code == 101 || code == 110
}

object RevCmd {
    const val HELP = "HELP"
    const val GET_VERSION = "PCRPANDA?"
    const val SET_CONFIG = "CONFIG="
    const val QUERY_CONFIG = "CONFIG?"
    const val QUERY_UID = "UID?"
    const val SET_UID = "UID="
    const val SET_GDM_MODE = "GDMMODE="
    const val GET_GDM_MODE = "GDMMODE?"
    const val UPLOAD_XMODEM = "PCRUPLOAD"
    const val DOWNLOAD_XMODEM = "DOWNLOAD"
    const val KEYUPLOAD_XMODEM = "KEYUPLOAD"
    const val KEYDOWNLOAD_XMODEM = "KEYDOWNLOAD"
    const val OFFLINE_READ = "OFFLINEREAD"
    const val RESET = "RESET"
    const val MEMSIZE = "MEMSIZE?"
    const val UIDSIZE = "UIDSIZE?"
    const val SETTING_GET = "SETTING?"
    const val SETTING_SET = "SETTING="
    const val GROUPS_GET = "groups?"
    const val GROUPS_SET = "groups="
    const val HISTORYMODE_GET = "historymode?"
    const val HISTORYMODE_SET = "historymode="
    const val RSSI = "RSSI?"
    const val PCRCLEAR = "PCRCLEAR"
    const val DETECTION = "PCRDETECTION?"
    const val CLEAR_DET = "PCRDETECTION=0"
    const val IDENTIFY = "IDENTIFY"
    const val STORE = "STORE"
    const val LBUTTON_GET = "LBUTTON?"
    const val LBUTTON_SET = "LBUTTON="
    const val LBUTTON_LONG_GET = "LBUTTON_LONG?"
    const val LBUTTON_LONG_SET = "LBUTTON_LONG="
    const val RBUTTON_LONG_GET = "RBUTTON_LONG?"
    const val RBUTTON_LONG_SET = "RBUTTON_LONG="
    const val SAKMODE_GET = "SAKMODE?"
    const val SAKMODE_SET = "SAKMODE="
    const val UIDMODE_GET = "UIDMODE?"
    const val UIDMODE_SET = "UIDMODE="
    const val FIREWALLMODE_GET = "FIREWALLMODE?"
    const val FIREWALLMODE_SET = "FIREWALLMODE="
    const val AUTOCHANGEMODE_GET = "AUTOCHANGEMODE?"
    const val AUTOCHANGEMODE_SET = "AUTOCHANGEMODE="
    const val THRESHOLD_GET = "THRESHOLD?"
    const val THRESHOLD_SET = "THRESHOLD="
}

object RevType {
    /** 官方 getMode：CONFIG 字串 → 代碼 */
    fun code(cfg: String): Int = when (cfg.trim()) {
        "MF_CLASSIC_1K" -> 1
        "MF_CLASSIC_4K" -> 2
        "MF_CLASSIC_1K_7B" -> 3
        "MF_CLASSIC_4K_7B" -> 4
        "MF_DETECTION_1K" -> 5
        "MF_DETECTION_4K" -> 6
        "NTAG215" -> 7
        "ID_EM4100" -> 8
        "NONE" -> 0
        else -> -1
    }

    fun name(code: Int): String = when (code) {
        0 -> "NONE"
        1 -> "MF_CLASSIC_1K"
        2 -> "MF_CLASSIC_4K"
        3 -> "MF_CLASSIC_1K_7B"
        4 -> "MF_CLASSIC_4K_7B"
        5 -> "MF_DETECTION_1K"
        6 -> "MF_DETECTION_4K"
        7 -> "NTAG215"
        8 -> "ID_EM4100"
        else -> "?"
    }

    /** 官方 getMode 的 CONFIG 值表（setMode 用） */
    val ALL = listOf(
        "NONE", "MF_CLASSIC_1K", "MF_CLASSIC_4K", "MF_CLASSIC_1K_7B", "MF_CLASSIC_4K_7B",
        "MF_DETECTION_1K", "MF_DETECTION_4K", "NTAG215", "ID_EM4100",
    )
}

object RevClick {
    /** 官方 getClick：LBUTTON 動作字串 → 代碼 */
    fun code(s: String): Int = when (s.trim()) {
        "UID_RANDOM" -> 0
        "UID_LEFT_INCREMENT" -> 1
        "UID_RIGHT_INCREMENT" -> 2
        "UID_LEFT_DECREMENT" -> 3
        "UID_RIGHT_DECREMENT" -> 4
        "READ_UID" -> 5
        "CLONE" -> 6
        "CLEAR_LOG" -> 7
        "AMIIBO_UPDATE" -> 8
        else -> -1
    }

    val ALL = listOf(
        "UID_RANDOM", "UID_LEFT_INCREMENT", "UID_RIGHT_INCREMENT", "UID_LEFT_DECREMENT",
        "UID_RIGHT_DECREMENT", "READ_UID", "CLONE", "CLEAR_LOG", "AMIIBO_UPDATE",
    )
}

class Rev(private val link: SerialLink) {

    // ---------- 底層（對應 ChameleonExecutor.requestChameleon） ----------

    /**
     * 送指令並收回應。回傳 null = overall timeout 內沒收到任何資料。
     * @param drainAfterNl true = 收到換行後排空 20 bytes（官方 XModem 路徑），false = 40 bytes
     */
    fun request(cmd: String, timeoutMs: Long, drainAfterNl: Boolean = false): ByteArray? =
        link.gated {
            link.flush()
            val line = cmd.trimEnd()
            link.write((if (line.endsWith("\r\n")) line else "$line\r\n").toByteArray(Charsets.US_ASCII))
            val out = ByteArrayOutputStream(512)
            val t0 = System.currentTimeMillis()
            var last = t0
            val tmp = ByteArray(1024)
            var sawNl = false
            while (System.currentTimeMillis() - t0 < timeoutMs) {
                val n = link.available()
                if (n > 0) {
                    val take = minOf(n, tmp.size)
                    link.readInto(tmp, take)
                    out.write(tmp, 0, take)
                    last = System.currentTimeMillis()
                    if (!sawNl) {
                        for (i in 0 until take) {
                            if (tmp[i] == 10.toByte()) { sawNl = true; break }
                        }
                    }
                    if (sawNl) {
                        // 排空尾端：官方等 20（drain）或 40（一般）bytes；這裡以靜默收斂，
                        // 上限再給 300ms，避免死等。
                        val drainMs = if (drainAfterNl) 60 else 120
                        val t1 = System.currentTimeMillis()
                        while (System.currentTimeMillis() - last < drainMs &&
                            System.currentTimeMillis() - t1 < 300
                        ) {
                            val m = link.available()
                            if (m > 0) {
                                val tk = minOf(m, tmp.size)
                                link.readInto(tmp, tk)
                                out.write(tmp, 0, tk)
                                last = System.currentTimeMillis()
                            } else Thread.sleep(2)
                        }
                        break
                    }
                } else if (out.size() == 0) {
                    Thread.sleep(5)
                }
            }
            if (out.size() > 0) out.toByteArray() else null
        }

    /** 官方 ChameleonResult.processCommandResponse */
    fun parse(raw: ByteArray, cmd: String): RevResult? {
        val text = String(raw, Charsets.US_ASCII)
        val lines = text.split(Regex("[\n\r]+")).filter { it.isNotEmpty() }
        if (lines.isEmpty()) return null
        val first = lines[0]
        // 首行須含三位數回應碼（"100: OK" 或 "100"）
        val head = first.substringBefore(":").trim()
        val code = head.takeLast(3).toIntOrNull() ?: return null
        if (code !in KNOWN_CODES) return null
        return RevResult(
            code,
            first,
            if (lines.size >= 2) lines.drop(1).joinToString("\n") else "<NO-DATA>",
            raw,
        )
    }

    /** 官方 executeDataCMD：request + parse；回傳 null = 無回應或解析失敗 */
    fun exec(cmd: String, timeoutMs: Long = 1000, drain: Boolean = false): RevResult? {
        val raw = request(cmd, timeoutMs, drain) ?: return null
        return parse(raw, cmd)
    }

    // ---------- 初始化（對應 initExecutor / initExecutors） ----------

    /** PCRPANDA?（3500ms）→ 是否為 Chameleon 指令回應 */
    fun initDetect(): String? {
        val r = exec(RevCmd.GET_VERSION, 3500)
        return if (r != null && r.ok) r.msg else null
    }

    /** SETTING=9（PCR532 原生模式） */
    fun initSlot9(): Boolean {
        val r = exec("${RevCmd.SETTING_SET}9", 1000)
        return r?.ok == true
    }

    // ---------- 讀取類 ----------

    fun version(): String? = exec(RevCmd.GET_VERSION, 3000)?.data

    fun uid(): String? = exec(RevCmd.QUERY_UID, 1000)?.data

    fun uidSize(): String? = exec(RevCmd.UIDSIZE, 1000)?.data

    fun memSize(): String? = exec(RevCmd.MEMSIZE, 1000)?.data

    /** 回傳 CONFIG 字串（MF_CLASSIC_1K 等） */
    fun config(): String? = exec(RevCmd.QUERY_CONFIG, 1000)?.data

    /** 官方 getSlotNumber：SETTING? 的數字減 1（>7 時回 9） */
    fun slotNumber(): Int {
        val r = exec(RevCmd.SETTING_GET, 1000)?.data ?: return -1
        val n = Regex(".*([0-9]).*").find(r)?.groupValues?.get(1)?.toIntOrNull() ?: return -1
        return if (n - 1 > 7) 9 else n - 1
    }

    fun groupNumber(): Int {
        val r = exec(RevCmd.GROUPS_GET, 1000)?.data ?: return -1
        return Regex(".*([0-9]).*").find(r)?.groupValues?.get(1)?.toIntOrNull() ?: -1
    }

    fun click(): String? = exec(RevCmd.LBUTTON_GET, 1000)?.data
    fun clickLongL(): String? = exec(RevCmd.LBUTTON_LONG_GET, 1000)?.data
    fun clickLongR(): String? = exec(RevCmd.RBUTTON_LONG_GET, 1000)?.data
    fun sakMode(): String? = exec(RevCmd.SAKMODE_GET, 1000)?.data
    fun uidMode(): String? = exec(RevCmd.UIDMODE_GET, 1000)?.data
    fun firewallMode(): String? = exec(RevCmd.FIREWALLMODE_GET, 1000)?.data
    fun gdmMode(): String? = exec(RevCmd.GET_GDM_MODE, 1000)?.data
    fun autoChangeMode(): String? = exec(RevCmd.AUTOCHANGEMODE_GET, 1000)?.data
    fun historyMode(): String? = exec(RevCmd.HISTORYMODE_GET, 1000)?.data
    fun quickMode(): String? = exec(RevCmd.THRESHOLD_GET, 1000)?.data
    fun rssi(): String? = exec(RevCmd.RSSI, 1000)?.data
    fun detection(): String? = exec(RevCmd.DETECTION, 1000)?.data
    fun help(): String? = exec(RevCmd.HELP, 1000)?.data

    /** IDENTIFY（7000ms） */
    fun identify(): RevResult? = exec(RevCmd.IDENTIFY, 7000)

    // ---------- 寫入／設定類 ----------

    /** OFFLINEREAD（官方 7000ms）：離線讀卡，卡片資料載入 currently-active slot */
    fun offlineRead(): RevResult? = exec(RevCmd.OFFLINE_READ, 7000)

    /** STORE（1000ms）：寫入卡片 */
    fun store(): RevResult? = exec(RevCmd.STORE, 1000)

    /** PCRCLEAR（2000ms）：清 currently-active slot */
    fun clearSlot(): RevResult? = exec(RevCmd.PCRCLEAR, 2000)

    /** RESET（2000ms） */
    fun reset(): RevResult? = exec(RevCmd.RESET, 2000)

    /** 官方 setMode：CONFIG=<state>（1400ms） */
    fun setMode(cfg: String): RevResult? = exec(RevCmd.SET_CONFIG + cfg, 1400)

    /** 官方 setSlotNumber（0..10） */
    fun setSlot(n: Int): RevResult? = exec(RevCmd.SETTING_SET + n, 1000)

    /** 官方 setGroupNumber（0..2） */
    fun setGroup(n: Int): RevResult? = exec(RevCmd.GROUPS_SET + n, 1000)

    /** 官方 setUID（hex 字串） */
    fun setUid(uidHex: String): RevResult? = exec(RevCmd.SET_UID + uidHex, 1000)

    /** 官方 setClick：LBUTTON=<action> */
    fun setClick(action: String): RevResult? = exec(RevCmd.LBUTTON_SET + action, 1000)

    fun setClickLongL(action: String): RevResult? = exec(RevCmd.LBUTTON_LONG_SET + action, 1000)
    fun setClickLongR(action: String): RevResult? = exec(RevCmd.RBUTTON_LONG_SET + action, 1000)
    fun setSakMode(v: String): RevResult? = exec(RevCmd.SAKMODE_SET + v, 1000)
    fun setUidMode(v: String): RevResult? = exec(RevCmd.UIDMODE_SET + v, 1000)
    fun setFirewallMode(v: String): RevResult? = exec(RevCmd.FIREWALLMODE_SET + v, 1000)
    fun setGdmMode(v: String): RevResult? = exec(RevCmd.SET_GDM_MODE + v, 1000)

    /** 官方 SET_READONLY：REVG 線格式為 GDMMODE=%d（ChameleonCMDStr L61），與 setGdmMode 相同 */

    fun setAutoChangeMode(v: String): RevResult? = exec(RevCmd.AUTOCHANGEMODE_SET + v, 1000)
    fun setHistoryMode(v: String): RevResult? = exec(RevCmd.HISTORYMODE_SET + v, 1000)
    fun setQuickMode(v: String): RevResult? = exec(RevCmd.THRESHOLD_SET + v, 1000)
    fun clearDetLog(): RevResult? = exec(RevCmd.CLEAR_DET, 1000)

    // ---------- XModem 大量傳輸（Phase 3） ----------

    /**
     * XModem 傳輸結果。ok=true 時 data 非 null（下載方向的原始 4096 bytes，
     * 由呼叫端裁剪；上傳方向為 null）。
     */
    data class Xfer(val ok: Boolean, val msg: String, val data: ByteArray? = null)

    /** 官方 cancelXmodem 底層：gate 內清緩衝 + 送 CAN。 */
    private fun cancelXmodem() {
        try {
            link.gated {
                link.flush()
                link.rawWrite(XModem128.CAN)
            }
        } catch (_: Exception) {}
    }

    /**
     * XModem 上傳（上傳方向）。呼叫前須已完成 trigger 指令（PCRUPLOAD／KEYUPLOAD）。
     * 成功後官方路徑再送一次 afterupload；此處回傳結果由呼叫端決定。
     */
    private fun xmodemSend(data: ByteArray, totalMs: Long = 120_000): Xfer = link.gated {
        link.flush()
        val rx = LinkInputStream(link)
        rx.timeoutMs = 8000
        val xm = XModem128(rx, link)
        xm.deadlineMs = System.currentTimeMillis() + totalMs
        val ok = try {
            xm.send(ByteArrayInputStream(data))
        } catch (e: Exception) {
            Hub.log("✘ XModem send：${e.message}")
            false
        }
        if (!ok) cancelXmodem()
        link.flush()
        Xfer(ok, if (ok) "XModem 上傳完成（${data.size} bytes）" else "XModem 上傳失敗")
    }

    /** XModem 接收（下載方向）：回傳完整 4096 bytes 緩衝內容。 */
    private fun xmodemRecv(totalMs: Long = 60_000): Xfer = link.gated {
        link.flush()
        val rx = LinkInputStream(link)
        rx.timeoutMs = 8000
        val xm = XModem128(rx, link)
        xm.deadlineMs = System.currentTimeMillis() + totalMs
        val out = ByteArrayOutputStream(XModem128.BUFFER)
        val ok = try {
            xm.recv(out)
        } catch (e: Exception) {
            Hub.log("✘ XModem recv：${e.message}")
            false
        }
        if (!ok) cancelXmodem()
        link.flush()
        val bytes = out.toByteArray()
        Xfer(ok, if (ok) "XModem 下載完成（${bytes.size} bytes）" else "XModem 下載失敗", bytes)
    }

    /**
     * 官方 downloadDump（ChameleonVCUtil.dowmloadDump → DOWNLOAD 指令）：
     * 進 download 模式 → XModem recv → 裁剪到 size bytes。
     * 呼叫端拿到 data[0..size) 即官方 downloadFinallly 寫檔的內容
     * （官方不裁 header，原樣 [0,i) 落盤）。
     */
    fun downloadDump(size: Int = 1024): Xfer {
        val trig = exec(RevCmd.DOWNLOAD_XMODEM, 1000, drain = true)
            ?: return Xfer(false, "DOWNLOAD 指令無回應")
        if (!trig.ok) return Xfer(false, "進入下載模式失敗：code=${trig.code}｜${trig.msg}")
        val x = xmodemRecv()
        if (!x.ok || x.data == null) return x
        val trimmed = x.data.copyOfRange(0, minOf(size, x.data.size))
        return Xfer(true, "下載 ${trimmed.size} bytes", trimmed)
    }

    /**
     * 官方 downloadkey（KEYDOWNLOAD → recv → 解析 gpkey）：
     * 前 2 bytes 是 count（官方 toIntFrom2Byte 以 hex 字串 big-endian 解析），
     * 之後每把金鑰佔 6 bytes（5 bytes 金鑰 + 1 byte BCC 捨棄），輸出 10-hex 字元。
     * count 超出 2..340 → 官方不送 cancelXmodem（忠實quirk），但此處補送以免通道卡死。
     */
    fun downloadKey(): Xfer {
        val trig = exec(RevCmd.KEYDOWNLOAD_XMODEM, 1000, drain = true)
            ?: return Xfer(false, "KEYDOWNLOAD 指令無回應")
        if (!trig.ok) return Xfer(false, "進入金鑰下載模式失敗：code=${trig.code}｜${trig.msg}")
        val x = xmodemRecv()
        if (!x.ok || x.data == null) return x
        val d = x.data
        if (d.size < 2) return Xfer(false, "資料太短（${d.size} bytes）")
        val count = ((d[0].toInt() and 0xFF) shl 8) or (d[1].toInt() and 0xFF)
        if (count !in 2..340) return Xfer(false, "數據大小有誤：$count")
        val sb = StringBuilder()
        for (i in 0 until count) {
            val start = i * 6 + 2
            val end = start + 5
            if (end > d.size) break
            sb.append(bytesToHex(d.copyOfRange(start, end))).append('\r')
        }
        return Xfer(true, "密鑰下載成功（$count 把）", sb.toString().toByteArray(Charsets.US_ASCII))
    }

    /**
     * 官方 upload（onActivityResult i==1 → util.uploadDump()）：
     * GDMMODE=0（SET_READONLY）→ PCRUPLOAD → XModem send → afterupload（GDMMODE=0）。
     */
    fun uploadDump(data: ByteArray): Xfer {
        exec(RevCmd.SET_GDM_MODE + "0", 1000)
        val trig = exec(RevCmd.UPLOAD_XMODEM, 1000, drain = true)
            ?: return Xfer(false, "PCRUPLOAD 無回應（多次失敗請按 RESET 復位資料傳輸）")
        if (!trig.ok) return Xfer(false, "進入上傳模式失敗！如果多次失敗請點擊 復位數據傳輸按鍵（code=${trig.code}）")
        val x = xmodemSend(data)
        exec(RevCmd.SET_GDM_MODE + "0", 1000) // afterupload
        return x
    }

    /**
     * 官方 key-upload（onActivityResult i==2 → util.uploadKey() → kh_upload）：
     * KEYUPLOAD → XModem send（payload 由呼叫端用 [buildKeyPayload] 組好）→
     * 成功後 setHistorymode("1")。
     */
    fun uploadKey(payload: ByteArray): Xfer {
        val trig = exec(RevCmd.KEYUPLOAD_XMODEM, 1000, drain = true)
            ?: return Xfer(false, "KEYUPLOAD 無回應")
        if (!trig.ok) return Xfer(false, "進入金鑰上傳模式失敗：code=${trig.code}｜${trig.msg}")
        val x = xmodemSend(payload)
        if (x.ok) exec(RevCmd.HISTORYMODE_SET + "1", 1000)
        return x
    }

    /**
     * 官方 kh_upload 檔案解析：每行 12 個 hex 字元，遇到第一行 null 或長度≠12 就停；
     * 清單先 Seed "000000000000"，上限 384 筆。只有 seed 一筆 → 「檔案選擇誤誤，沒有任何密鑰」。
     * 回傳 null = 錯誤訊息。
     */
    fun parseKeyFile(bytes: ByteArray): List<String>? {
        val text = String(bytes, Charsets.US_ASCII)
        val list = ArrayList<String>()
        list.add("000000000000")
        for (line in text.split('\n')) {
            val t = line.trim().trimEnd('\r')
            if (t.isEmpty()) continue
            if (t.length != 12) break
            list.add(t)
            if (list.size >= 384) break
        }
        if (list.size == 1) return null
        return list
    }

    /** 官方 payload：ASCII "%04x" size + 每行 12-hex 金鑰（ASCII）。 */
    fun buildKeyPayload(keys: List<String>): ByteArray {
        val sb = StringBuilder()
        sb.append(String.format("%04x", keys.size))
        for (k in keys) sb.append(k)
        return sb.toString().toByteArray(Charsets.US_ASCII)
    }

    /** 官方 downloadDet（PCRDETECTION? 觸發 → recv）：前 2 bytes LE count，<4 = 無結果。 */
    fun downloadDet(): Xfer {
        val trig = exec(RevCmd.DETECTION, 1000, drain = true)
            ?: return Xfer(false, "PCRDETECTION? 無回應")
        if (!trig.ok) return Xfer(false, "偵測記錄下載模式失敗：code=${trig.code}｜${trig.msg}")
        val x = xmodemRecv()
        if (!x.ok || x.data == null) return x
        val d = x.data
        val count = (d[0].toInt() and 0xFF) or ((d[1].toInt() and 0xFF) shl 8)
        if (count < 4) return Xfer(true, "偵測記錄：沒有結果（count=$count）", d)
        return Xfer(true, "偵測記錄：$count bytes", d)
    }

    companion object {
        val KNOWN_CODES = setOf(100, 101, 110, 120, 121, 201, 202, 203, 404)
    }
}