package com.pcr532.tool

import android.os.Bundle
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import androidx.appcompat.app.AlertDialog
import androidx.fragment.app.Fragment
import androidx.lifecycle.lifecycleScope
import com.pcr532.tool.databinding.FragmentDualBinding
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

class DualFreqFragment : Fragment() {

    private var _b: FragmentDualBinding? = null
    private val b get() = _b!!
    private var job: Job? = null

    private val logListener: (String) -> Unit = { line ->
        _b?.tvHf?.post { append(_b!!.tvHf, line) }
    }

    private fun append(tv: android.widget.TextView, line: String) {
        if (tv.text.isNullOrEmpty()) tv.text = line else tv.append("\n$line")
    }

    override fun onCreateView(
        inflater: LayoutInflater, container: ViewGroup?, savedInstanceState: Bundle?,
    ): View {
        _b = FragmentDualBinding.inflate(inflater, container, false)
        return b.root
    }

    override fun onViewCreated(view: View, savedInstanceState: Bundle?) {
        super.onViewCreated(view, savedInstanceState)
        b.btnHfDetect.setOnClickListener { actHfDetect() }
        b.btnLfRead.setOnClickListener { actLfRead() }
        b.btnRevInit.setOnClickListener { actRevInit() }
        b.btnRevStatus.setOnClickListener { actRevStatus() }
        b.btnRevOffline.setOnClickListener { actRevOffline() }
        b.btnRevIdentify.setOnClickListener { actRevIdentify() }
        b.btnRevStore.setOnClickListener {
            confirm("STORE 會把 currently-active slot 的資料寫上天線上的卡片。\n\n確定執行？") { actRevStore() }
        }
        b.btnRevClear.setOnClickListener {
            confirm("PCRCLEAR 會清除 currently-active slot 的「偵測記錄」（不動卡片資料）。\n\n確定執行？") { actRevClear() }
        }
        b.btnRevClearAll.setOnClickListener {
            confirm("PCRDETECTION=0 會清除「全部」slot 的偵測記錄。\n\n確定執行？") { actRevClearAll() }
        }
        b.btnRevUid.setOnClickListener { actRevUid() }
        // Phase 2 缺陷修正：logListener 註冊到 Hub
        Hub.addListener(logListener)
    }

    override fun onDestroyView() {
        Hub.removeListener(logListener)
        _b = null
        super.onDestroyView()
    }

    private fun runWork(block: suspend () -> Unit) {
        if (job?.isActive == true) return
        job = viewLifecycleOwner.lifecycleScope.launch(Dispatchers.IO) {
            try {
                block()
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                Hub.log("✘ 錯誤：${e.message}")
            }
        }
    }

    private fun actHfDetect() = runWork {
        val p = Hub.pn532
        if (p == null || !p.isOpen) {
            Hub.log("✘ 請先在「讀寫」分頁連接讀卡機"); return@runWork
        }
        val c = Hub.card ?: MifareCard(p).also { Hub.card = it }
        Hub.log("HF 偵測中…")
        if (c.detect(attempts = 5)) {
            val (sc, bc) = c.geometry
            Hub.log("✔ UID=${bytesToHex(c.uid)}  ${c.typeName}  ATQA=${bytesToHex(c.atqa)} SAK=0x%02X  %d扇區/%d塊".format(c.sak, sc, bc))
            withContext(Dispatchers.Main) {
                _b?.tvHf?.text = "UID ${bytesToHex(c.uid)}\n${c.typeName}\nATQA ${bytesToHex(c.atqa)}　SAK 0x%02X\n%d 扇區 / %d 塊".format(c.sak, sc, bc)
            }
        } else {
            Hub.log("✘ HF 偵測不到卡片")
            withContext(Dispatchers.Main) { _b?.tvHf?.text = "HF：偵測不到卡片" }
        }
    }

    private fun actLfRead() = runWork {
        val p = Hub.pn532
        if (p == null || !p.isOpen) {
            Hub.log("✘ 請先在「讀寫」分頁連接讀卡機"); return@runWork
        }
        Hub.log("低頻讀取中…請將 125 kHz ID 卡放上感應區")
        val r = p.readIdCard()
        if (r == null) {
            Hub.log("✘ 未連線"); return@runWork
        }
        if (!r.ok) {
            Hub.log("天線上未偵測到 125 kHz 卡（freq=0, uid=0）")
            withContext(Dispatchers.Main) { _b?.tvLf?.text = "LF：未偵測到卡\n（freq=0）" }
        } else {
            Hub.log("✔ LF 讀取：頻寬=${r.freqLabel}  卡號=${r.cardNo}  UID=${bytesToHex(r.uid)}")
            withContext(Dispatchers.Main) {
                _b?.tvLf?.text = "頻率：${r.freqLabel}\n卡號（十進位）：${r.cardNo}\nUID：${bytesToHex(r.uid)}\n原始：%s".format(bytesToHex(r.raw))
            }
        }
    }

    // ---------- REVG（Chameleon ASCII 協議） ----------

    private fun confirm(msg: String, onYes: () -> Unit) {
        AlertDialog.Builder(requireContext())
            .setMessage(msg)
            .setPositiveButton("確定") { _, _ -> onYes() }
            .setNegativeButton("取消", null)
            .show()
    }

    private suspend fun showRev(text: String) {
        withContext(Dispatchers.Main) { _b?.tvRev?.text = text }
    }

    /** 取 Rev 實例；連線存在但尚未建立時.lazy 補建 */
    private fun rev(): Rev? {
        val l = Hub.link ?: return null
        return Hub.rev ?: Rev(l).also { Hub.rev = it }
    }

    private fun actRevInit() = runWork {
        val r = rev()
        if (r == null) {
            Hub.log("✘ 請先在「讀寫」分頁連接讀卡機"); return@runWork
        }
        Hub.log("REVG 初始化：SETTING=9 …")
        val slot9 = r.initSlot9()
        val ver = r.initDetect()
        if (ver != null) {
            Hub.log("✔ REVG 回應：$ver（SETTING=9 ${if (slot9) "OK" else "無回應"}）")
            showRev("已初始化\n版本：$ver\nSlot 9（PCR532 原生模式）")
        } else {
            Hub.log("✘ REVG 無回應——裝置可能處於 LF/ID 模式或未進 Chameleon 模式（重插 USB 再試）")
            showRev("✘ 無回應（LF/ID 模式鎖存？重插 USB）")
        }
    }

    private fun actRevStatus() = runWork {
        val r = rev()
        if (r == null) {
            Hub.log("✘ 請先在「讀寫」分頁連接讀卡機"); return@runWork
        }
        Hub.log("REVG 狀態讀取中…")
        val sb = StringBuilder()
        fun q(label: String, v: String?) = sb.append(label).append(": ").append(v ?: "—").append('\n')
        q("CONFIG", r.config())
        q("UID", r.uid())
        q("UIDSIZE", r.uidSize())
        q("MEMSIZE", r.memSize())
        q("Slot", r.slotNumber().toString())
        q("groups", r.groupNumber().toString())
        q("LBUTTON", r.click())
        q("LBUTTON_LONG", r.clickLongL())
        q("RBUTTON_LONG", r.clickLongR())
        q("SAKMODE", r.sakMode())
        q("UIDMODE", r.uidMode())
        q("FIREWALLMODE", r.firewallMode())
        q("GDMMODE", r.gdmMode())
        q("AUTOCHANGEMODE", r.autoChangeMode())
        q("RSSI", r.rssi())
        val text = sb.toString().trimEnd()
        Hub.log("REVG 狀態：\n$text")
        showRev(text)
    }

    private fun actRevOffline() = runWork {
        val r = rev()
        if (r == null) {
            Hub.log("✘ 請先在「讀寫」分頁連接讀卡機"); return@runWork
        }
        Hub.log("OFFLINEREAD：請放上卡片…")
        val res = r.offlineRead()
        if (res == null) {
            Hub.log("✘ OFFLINEREAD 無回應")
            showRev("✘ OFFLINEREAD 無回應")
            return@runWork
        }
        Hub.log("OFFLINEREAD code=${res.code}｜${res.msg}")
        val data = res.data
        if (res.code == 100 && data != "<NO-DATA>") {
            // 嘗試把回應資料當 hex dump 收進 Hub.dump（1K/4K/Ultralight 皆收）
            val hex = data.replace(Regex("[^0-9A-Fa-f]"), "")
            if (hex.length % 2 == 0 && hex.length >= 32) {
                val bytes = hexToBytes(hex)
                Hub.dump = bytes
                Hub.dumpLabel = "REVG OFFLINEREAD"
                Hub.log("✔ 已收進 Dump：${bytes.size} bytes（Dump 分頁可查看）")
            }
            showRev("✔ code=${res.code}\n${data.take(600)}")
        } else {
            showRev("code=${res.code}\n${data.take(600)}")
        }
    }

    private fun actRevIdentify() = runWork {
        val r = rev()
        if (r == null) {
            Hub.log("✘ 請先在「讀寫」分頁連接讀卡機"); return@runWork
        }
        Hub.log("IDENTIFY：請放上卡片（最長等 7 秒）…")
        val res = r.identify()
        if (res == null) {
            Hub.log("✘ IDENTIFY 無回應")
            showRev("✘ IDENTIFY 無回應")
        } else {
            Hub.log("IDENTIFY code=${res.code}｜${res.msg}｜${res.data.take(200)}")
            showRev("IDENTIFY code=${res.code}\n${res.data.take(400)}")
        }
    }

    private fun actRevStore() = runWork {
        val r = rev() ?: run { Hub.log("✘ 請先連接"); return@runWork }
        val res = r.store()
        if (res == null) {
            Hub.log("✘ STORE 無回應")
            showRev("✘ STORE 無回應")
        } else {
            Hub.log("STORE code=${res.code}｜${res.msg}")
            showRev("STORE code=${res.code}\n${res.msg}")
        }
    }

    private fun actRevClear() = runWork {
        val r = rev() ?: run { Hub.log("✘ 請先連接"); return@runWork }
        val res = r.clearSlot()
        if (res == null) {
            Hub.log("✘ PCRCLEAR 無回應")
            showRev("✘ PCRCLEAR 無回應")
        } else {
            Hub.log("PCRCLEAR code=${res.code}｜${res.msg}")
            showRev("PCRCLEAR code=${res.code}\n${res.msg}")
        }
    }

    /** 清除全部 slot 的偵測記錄（PCRDETECTION=0，OpenRevGP detec_clear_all） */
    private fun actRevClearAll() = runWork {
        val r = rev() ?: run { Hub.log("✘ 請先連接"); return@runWork }
        val res = r.clearDetLog()
        if (res == null) {
            Hub.log("✘ PCRDETECTION=0 無回應")
            showRev("✘ PCRDETECTION=0 無回應")
        } else {
            Hub.log("PCRDETECTION=0 code=${res.code}｜${res.msg}")
            showRev("PCRDETECTION=0 code=${res.code}\n${res.msg}")
        }
    }

    /** 寫入 currently-active slot 的 UID（UID=<hex>，OpenRevGP uid 腳本） */
    private fun actRevUid() {
        val txt = android.widget.EditText(requireContext()).apply {
            hint = "8 個 hex 字元（例：4A39BA67）"
            inputType = android.text.InputType.TYPE_CLASS_TEXT
        }
        val container = android.widget.FrameLayout(requireContext()).apply {
            val pad = (resources.displayMetrics.density * 16).toInt()
            setPadding(pad, pad, pad, 0)
            addView(txt)
        }
        AlertDialog.Builder(requireContext())
            .setTitle("寫入 UID（UID=<hex>）")
            .setMessage("設定 currently-active slot 的 UID（虛擬卡 UID）。\n\n確定後執行 UID=<hex>。")
            .setView(container)
            .setPositiveButton("確定") { _, _ ->
                val uid = txt.text.toString().trim().replace(" ", "")
                if (uid.isEmpty() || uid.length % 2 != 0 || uid.any { it.code !in 48..57 && it.code !in 65..70 && it.code !in 97..102 }) {
                    Hub.log("✘ UID 格式錯誤（需偶數個 hex 字元）")
                    return@setPositiveButton
                }
                runWork {
                    val r = rev() ?: run { Hub.log("✘ 請先連接"); return@runWork }
                    val res = r.setUid(uid.uppercase())
                    if (res == null) {
                        Hub.log("✘ UID= 無回應")
                        showRev("✘ UID= 無回應")
                    } else {
                        Hub.log("UID=${uid.uppercase()} code=${res.code}｜${res.msg}")
                        showRev("UID=${uid.uppercase()}\ncode=${res.code}\n${res.msg}")
                    }
                }
            }
            .setNegativeButton("取消", null)
            .show()
    }
}
