package com.pcr532.tool

import android.content.ContentValues
import android.os.Build
import android.os.Bundle
import android.provider.MediaStore
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AlertDialog
import androidx.fragment.app.Fragment
import androidx.lifecycle.lifecycleScope
import com.pcr532.tool.databinding.FragmentDumpBinding
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import kotlin.math.min

class DumpFragment : Fragment() {

    private var _b: FragmentDumpBinding? = null
    private val b get() = _b!!
    private var job: Job? = null

    /** 0=idle, 1=uploadDump（等選檔案）, 2=uploadKey（等選檔案） */
    private var pendingUpload = 0

    private val openDoc = registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri == null) {
            if (pendingUpload != 0) {
                // 官方：取消選檔 → afterupload + cancelXmodem
                val r = rev()
                if (r != null) {
                    lifecycleScope.launch(Dispatchers.IO) {
                        if (pendingUpload == 1) r.exec(com.pcr532.tool.RevCmd.SET_GDM_MODE + "0", 1000)
                        else r.exec(com.pcr532.tool.RevCmd.KEYUPLOAD_XMODEM, 1000, drain = true)
                    }
                }
                Hub.log("沒有選擇檔案，將關閉通道!")
                pendingUpload = 0
            }
            return@registerForActivityResult
        }
        val mode = pendingUpload
        pendingUpload = 0
        if (mode == 0) {
            // 一般載入
            lifecycleScope.launch(Dispatchers.IO) {
                try {
                    requireContext().contentResolver.openInputStream(uri)?.use { input ->
                        val bytes = input.readBytes()
                        Hub.dump = bytes
                        Hub.dumpLabel = uri.lastPathSegment ?: "載入的檔案"
                        Hub.log("✔ 已載入 Dump：${bytes.size} bytes（${Hub.dumpLabel}）")
                        withContext(Dispatchers.Main) { refresh() }
                    } ?: Hub.log("✘ 無法讀取檔案")
                } catch (e: Exception) {
                    Hub.log("✘ 載入失敗：${e.message}")
                }
            }
        } else {
            // XModem 上傳（1=dump, 2=key）
            lifecycleScope.launch(Dispatchers.IO) {
                val r = rev()
                if (r == null) { Hub.log("✘ 請先連接"); return@launch }
                try {
                    val bytes = requireContext().contentResolver.openInputStream(uri)?.use { it.readBytes() }
                    if (bytes == null) { Hub.log("✘ 無法讀取檔案"); return@launch }
                    if (mode == 1) {
                        Hub.log("XModem 上傳 dump（${bytes.size} bytes）…")
                        val x = r.uploadDump(bytes)
                        Hub.log(if (x.ok) "✔ ${x.msg}" else "✘ ${x.msg}")
                    } else {
                        val keys = r.parseKeyFile(bytes)
                        if (keys == null) {
                            Hub.log("✘ 檔案選擇誤誤，沒有任何密鑰（每行須 12 個 hex 字元）")
                        } else {
                            Hub.log("XModem 上傳金鑰（${keys.size - 1} 把，含 seed）…")
                            val payload = r.buildKeyPayload(keys)
                            val x = r.uploadKey(payload)
                            Hub.log(if (x.ok) "✔ ${x.msg}" else "✘ ${x.msg}")
                        }
                    }
                } catch (e: Exception) {
                    Hub.log("✘ 上傳失敗：${e.message}")
                }
            }
        }
    }

    override fun onCreateView(
        inflater: LayoutInflater, container: ViewGroup?, savedInstanceState: Bundle?,
    ): View {
        _b = FragmentDumpBinding.inflate(inflater, container, false)
        return b.root
    }

    override fun onViewCreated(view: View, savedInstanceState: Bundle?) {
        super.onViewCreated(view, savedInstanceState)
        b.btnSave.setOnClickListener { actSave() }
        b.btnLoad.setOnClickListener { pendingUpload = 0; openDoc.launch(arrayOf("*/*")) }
        b.btnClear.setOnClickListener {
            Hub.dump = null
            Hub.dumpLabel = null
            Hub.log("已清除內存中的 Dump")
            refresh()
        }
        // Phase 3 XModem 按鈕
        b.btnXferDownload.setOnClickListener { actDownload() }
        b.btnXferUpload.setOnClickListener { actUploadDump() }
        b.btnXferKeyDl.setOnClickListener { actDownloadKey() }
        b.btnXferKeyUl.setOnClickListener { actUploadKey() }
        b.btnXferDet.setOnClickListener { actDownloadDet() }
        // Foomiibo
        b.btnFoomiibo.setOnClickListener { actFoomiibo() }
        refresh()
    }

    override fun onDestroyView() {
        _b = null
        super.onDestroyView()
    }

    private fun rev(): Rev? {
        val l = Hub.link ?: return null
        return Hub.rev ?: Rev(l).also { Hub.rev = it }
    }

    private fun runWork(block: suspend () -> Unit) {
        if (job?.isActive == true) return
        job = viewLifecycleOwner.lifecycleScope.launch(Dispatchers.IO) {
            try { block() }
            catch (e: CancellationException) { throw e }
            catch (e: Exception) { Hub.log("✘ 錯誤：${e.message}") }
        }
    }

    // ---------- 下載 dump（大小選擇） ----------

    private fun actDownload() = runWork {
        val r = rev() ?: run { Hub.log("✘ 請先連接"); return@runWork }
        withContext(Dispatchers.Main) {
            val sizes = arrayOf("1024（MIFARE Classic 1K）", "4096（MIFARE Classic 4K）", "1024（NTAG 215）")
            val sizeMap = intArrayOf(1024, 4096, 1024)
            AlertDialog.Builder(requireContext())
                .setTitle("下載 Dump — 選擇卡片類型")
                .setSingleChoiceItems(sizes, 0) { dialog, which ->
                    dialog.dismiss()
                    runWork {
                        Hub.log("XModem 下載中（${sizeMap[which]} bytes）…")
                        val x = r.downloadDump(sizeMap[which])
                        if (x.ok && x.data != null) {
                            Hub.dump = x.data
                            Hub.dumpLabel = "XModem 下載（${x.data.size} bytes）"
                            Hub.log("✔ ${x.msg}")
                            withContext(Dispatchers.Main) { refresh() }
                            // 官方：自動儲存到檔案
                            saveToDownloads(x.data, "pcr532_dump_xmodem.bin")
                        } else {
                            Hub.log("✘ ${x.msg}")
                        }
                    }
                }
                .setNegativeButton("取消", null)
                .show()
        }
    }

    // ---------- 上傳 dump ----------

    private fun actUploadDump() = runWork {
        val r = rev() ?: run { Hub.log("✘ 請先連接"); return@runWork }
        val dump = Hub.dump
        if (dump == null) { Hub.log("✘ 沒有可上傳的 Dump（先載入或讀卡）"); return@runWork }
        withContext(Dispatchers.Main) {
            AlertDialog.Builder(requireContext())
                .setTitle("上傳 Dump 到卡片")
                .setMessage("PCRUPLOAD → XModem 寫入 currently-active slot。\n\n確定執行？")
                .setPositiveButton("確定") { _, _ ->
                    pendingUpload = 1
                    openDoc.launch(arrayOf("*/*"))
                }
                .setNegativeButton("取消", null)
                .show()
        }
    }

    // ---------- 下載金鑰 ----------

    private fun actDownloadKey() = runWork {
        val r = rev() ?: run { Hub.log("✘ 請先連接"); return@runWork }
        Hub.log("XModem 下載金鑰…")
        val x = r.downloadKey()
        if (x.ok && x.data != null) {
            val text = String(x.data, Charsets.US_ASCII)
            Hub.log("✔ ${x.msg}")
            saveToDownloads(x.data, "pcr532_keys.bin")
            Hub.log(text.trim())
        } else {
            Hub.log("✘ ${x.msg}")
        }
    }

    // ---------- 上傳金鑰 ----------

    private fun actUploadKey() = runWork {
        val r = rev() ?: run { Hub.log("✘ 請先連接"); return@runWork }
        withContext(Dispatchers.Main) {
            AlertDialog.Builder(requireContext())
                .setTitle("上傳金鑰到卡片")
                .setMessage("KEYUPLOAD → XModem 寫入卡片。\n\n檔案格式：每行 12 個 hex 字元。\n\n確定執行？")
                .setPositiveButton("確定") { _, _ ->
                    pendingUpload = 2
                    openDoc.launch(arrayOf("*/*"))
                }
                .setNegativeButton("取消", null)
                .show()
        }
    }

    // ---------- 下載偵測記錄 ----------

    private fun actDownloadDet() = runWork {
        val r = rev() ?: run { Hub.log("✘ 請先連接"); return@runWork }
        Hub.log("XModem 下載偵測記錄…")
        val x = r.downloadDet()
        if (x.ok && x.data != null) {
            Hub.log("✔ ${x.msg}")
            saveToDownloads(x.data, "pcr532_detection.bin")
            val text = DetectionData.report(x.data)
            Hub.log("偵測記錄解析：")
            text.lines().forEach { Hub.log(it) }
            withContext(Dispatchers.Main) {
                b.tvDet.text = text
                b.tvDet.visibility = View.VISIBLE
            }
        } else {
            Hub.log("✘ ${x.msg}")
        }
    }

    // ---------- Foomiibo（amiibo dump 產生器） ----------

    private fun actFoomiibo() {
        val txt = android.widget.EditText(requireContext()).apply {
            hint = "32 個 hex 字元（留空 = 隨機）"
            textSize = 14f
        }
        val container = android.widget.FrameLayout(requireContext()).apply {
            val pad = (resources.displayMetrics.density * 16).toInt()
            setPadding(pad, pad, pad, 0)
            addView(txt)
        }
        AlertDialog.Builder(requireContext())
            .setTitle("Foomiibo — 產生 amiibo dump")
            .setMessage("輸入 32 個 hex 字元（16 bytes UID）填入 dump 的 UID 區塊。\n留空 = 全隨機。\n\n產生後載入 Dump 分頁。")
            .setView(container)
            .setPositiveButton("產生") { _, _ ->
                val str = txt.text.toString().trim()
                runWork {
                    val data = Foomiibo.generate(if (str.isEmpty()) null else str)
                    Hub.dump = data
                    Hub.dumpLabel = "Foomiibo amiibo（${data.size} bytes）"
                    Hub.log("✔ Foomiibo：已產生 ${data.size} bytes 的 amiibo dump")
                    withContext(Dispatchers.Main) { refresh() }
                }
            }
            .setNegativeButton("取消", null)
            .show()
    }

    // ---------- 共用 ----------

    private fun refresh() {
        _b ?: return
        val dump = Hub.dump
        if (dump == null) {
            b.tvDumpInfo.text = "尚未載入 Dump\n（在「讀寫」分頁讀取卡片，或點「載入」選檔案）"
            b.tvHex.text = ""
        } else {
            b.tvDumpInfo.text = "${Hub.dumpLabel ?: "Dump"}　—　${dump.size} bytes"
            b.tvHex.text = formatHex(dump.copyOfRange(0, min(512, dump.size)))
        }
    }

    private fun actSave() {
        val dump = Hub.dump ?: run { Hub.log("✘ 沒有可儲存的 Dump"); return }
        saveToDownloads(dump, "pcr532_dump_${SimpleDateFormat("yyyyMMdd_HHmmss", Locale.US).format(Date())}.dump")
    }

    private fun saveToDownloads(dump: ByteArray, name: String) {
        lifecycleScope.launch(Dispatchers.IO) {
            try {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                    val values = ContentValues().apply {
                        put(MediaStore.Downloads.DISPLAY_NAME, name)
                        put(MediaStore.Downloads.MIME_TYPE, "application/octet-stream")
                    }
                    val uri = requireContext().contentResolver.insert(
                        MediaStore.Downloads.EXTERNAL_CONTENT_URI, values,
                    )
                    if (uri != null) {
                        requireContext().contentResolver.openOutputStream(uri)?.use { it.write(dump) }
                        Hub.log("✔ 已儲存到「下載」資料夾：$name")
                        return@launch
                    }
                }
                val dir = requireContext().getExternalFilesDir(null)
                if (dir == null) { Hub.log("✘ 無可寫入的儲存空間"); return@launch }
                val f = File(dir, name)
                f.writeBytes(dump)
                Hub.log("✔ 已儲存：${f.absolutePath}")
            } catch (e: Exception) {
                Hub.log("✘ 儲存失敗：${e.message}")
            }
        }
    }

    private fun formatHex(bytes: ByteArray): String {
        val sb = StringBuilder()
        for (i in bytes.indices step 16) {
            sb.append("%04X  ".format(i))
            for (j in 0 until 16) {
                if (i + j < bytes.size) sb.append("%02X ".format(bytes[i + j]))
                else sb.append("   ")
                if (j == 7) sb.append(" ")
            }
            sb.append(" |")
            for (j in 0 until 16) {
                if (i + j < bytes.size) {
                    val c = bytes[i + j].toInt() and 0xFF
                    sb.append(if (c in 0x20..0x7E) c.toChar() else '.')
                }
            }
            sb.append("|\n")
        }
        return sb.toString()
    }
}
