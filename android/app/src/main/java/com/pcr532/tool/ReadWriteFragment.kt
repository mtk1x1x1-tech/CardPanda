package com.pcr532.tool

import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.hardware.usb.UsbDevice
import android.hardware.usb.UsbManager
import android.os.Bundle
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.ArrayAdapter
import android.widget.Toast
import androidx.core.content.ContextCompat
import androidx.fragment.app.Fragment
import androidx.lifecycle.lifecycleScope
import androidx.recyclerview.widget.LinearLayoutManager
import com.pcr532.tool.databinding.FragmentReadWriteBinding
import com.hoho.android.usbserial.driver.UsbSerialDriver
import com.hoho.android.usbserial.driver.UsbSerialPort
import com.hoho.android.usbserial.driver.UsbSerialProber
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

class ReadWriteFragment : Fragment() {

    private var _b: FragmentReadWriteBinding? = null
    private val b get() = _b!!

    private var portList: List<UsbSerialDriver> = emptyList()
    private var job: Job? = null
    private val sectorAdapter = SectorAdapter()

    private val logListener: (String) -> Unit = { line ->
        _b?.tvLog?.post {
            tvLogAppend(line)
        }
    }

    /** USB 插拔／權限廣播：插入即自動重新整理並連接 */
    private val usbReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) {
            when (intent.action) {
                UsbManager.ACTION_USB_DEVICE_ATTACHED -> {
                    @Suppress("DEPRECATION")
                    val dev = intent.getParcelableExtra<UsbDevice>(UsbManager.EXTRA_DEVICE)
                    if (dev != null) onUsbAttached(dev)
                }
                UsbManager.ACTION_USB_DEVICE_DETACHED -> Hub.log("⇧ USB 拔出")
                ACTION_USB_PERMISSION -> Hub.log("◈ USB 權限廣播已送達")
            }
        }
    }

    override fun onCreateView(
        inflater: LayoutInflater, container: ViewGroup?, savedInstanceState: Bundle?,
    ): View {
        _b = FragmentReadWriteBinding.inflate(inflater, container, false)
        return b.root
    }

    override fun onViewCreated(view: View, savedInstanceState: Bundle?) {
        super.onViewCreated(view, savedInstanceState)
        b.rvSectors.layoutManager = LinearLayoutManager(requireContext())
        b.rvSectors.adapter = sectorAdapter
        Hub.addListener(logListener)

        b.btnRefresh.setOnClickListener { refreshPorts() }
        b.btnConnect.setOnClickListener { onConnectClick() }
        b.btnDetect.setOnClickListener { actDetect() }
        b.btnKeys.setOnClickListener { actCheckKeys() }
        b.btnRead.setOnClickListener { actRead() }
        b.btnWrite.setOnClickListener { actWrite() }
        b.btnUidClone.setOnClickListener { actUidClone() }
        b.btnStop.setOnClickListener {
            Hub.stopFlag.set(true)
            Hub.log("已要求停止（目前步驟結束後生效）")
        }

        val ctx = requireContext()
        ContextCompat.registerReceiver(
            ctx, usbReceiver,
            IntentFilter().apply {
                addAction(UsbManager.ACTION_USB_DEVICE_ATTACHED)
                addAction(UsbManager.ACTION_USB_DEVICE_DETACHED)
                addAction(ACTION_USB_PERMISSION)
            },
            ContextCompat.RECEIVER_EXPORTED,
        )

        refreshPorts()
        updateConnectedUi(false)
        Hub.log("歡迎使用。請以 OTG 連接讀卡機後按「連接」。")

        // 冷啟動時由 ATTACHED intent 暫存的裝置
        Hub.pendingUsbDevice?.let { dev ->
            Hub.pendingUsbDevice = null
            onUsbAttached(dev)
        }
    }

    override fun onDestroyView() {
        runCatching { requireContext().unregisterReceiver(usbReceiver) }
        Hub.removeListener(logListener)
        _b = null
        super.onDestroyView()
    }

    private fun tvLogAppend(line: String) {
        val bb = _b ?: return
        val tv = bb.tvLog
        if (tv.text.isNullOrEmpty()) tv.text = line else tv.append("\n$line")
        // 限制長度
        if (tv.lineCount > 400) {
            tv.setText("")
        }
        (bb.root as? android.widget.ScrollView)?.fullScroll(android.view.View.FOCUS_DOWN)
    }

    private fun toast(msg: String) {
        Toast.makeText(requireContext(), msg, Toast.LENGTH_SHORT).show()
    }

    // ---------- 連接 ----------

    private fun refreshPorts() {
        val um = requireContext().getSystemService(UsbManager::class.java)
        portList = try {
            UsbSerialProber.getDefaultProber().findAllDrivers(um)
        } catch (e: Exception) {
            Hub.log("✘ 列出 USB 裝置失敗: ${e.message}")
            emptyList()
        }
        // 診斷：列出已匹配序列驅動的裝置＋每個介面的 class/subclass/protocol
        // （02/0A=CDC 序列、06/08=磁碟、FF=vendor specific）
        try {
            Hub.log("USB 掃描：系統 ${um.deviceList.size} 台／序列驅動 ${portList.size} 個")
            for (drv in portList) {
                val dev = drv.device
                val itfs = (0 until dev.interfaceCount).joinToString(" ") { i ->
                    val it = dev.getInterface(i)
                    "itf%d %02X/%02X/%02X".format(i, it.interfaceClass, it.interfaceSubclass, it.interfaceProtocol)
                }
                Hub.log("· %s (%04X:%04X) %s".format(dev.productName ?: "?", dev.vendorId, dev.productId, itfs))
            }
        } catch (_: Exception) {}
        val names = portList.mapIndexed { i, d ->
            val dev = d.device
            val vn = String.format("%04X", dev.vendorId)
            val pn = String.format("%04X", dev.productId)
            "${dev.productName ?: "USB序列埠"} ($vn:$pn) #${i + 1}"
        }
        b.spinnerPorts.adapter = ArrayAdapter(
            requireContext(), android.R.layout.simple_spinner_item, names,
        ).also { it.setDropDownViewResource(android.R.layout.simple_spinner_dropdown_item) }
        if (portList.isEmpty()) Hub.log("找不到 USB 序列裝置——看上面「USB 掃描」診斷行：有 02/0A 介面具＝prober 問題；只有 06/08＝裝置只暴露磁碟模式")
    }

    /** USB 插入事件：重新整理＋自動連接 */
    private fun onUsbAttached(dev: UsbDevice) {
        Hub.log("⇩ USB 插入：%s (%04X:%04X)".format(dev.productName ?: "?", dev.vendorId, dev.productId))
        refreshPorts()
        if (Hub.pn532?.isOpen == true) {
            Hub.log("△ 已連線中，不自動切換")
            return
        }
        val drv = portList.firstOrNull { it.device.deviceId == dev.deviceId }
        if (drv == null) {
            Hub.log("△ 插入的裝置沒有對應序列驅動（見上方 USB 掃描診斷）")
            return
        }
        val idx = portList.indexOf(drv)
        if (idx >= 0) b.spinnerPorts.setSelection(idx)
        Hub.log("自動連接…")
        connectDevice(drv)
    }

    private fun onConnectClick() {
        if (Hub.pn532?.isOpen == true) {
            Hub.disconnect()
            updateConnectedUi(false)
            Hub.log("已中斷連線")
            return
        }
        val idx = b.spinnerPorts.selectedItemPosition
        if (idx < 0 || idx >= portList.size) {
            toast("請先選擇裝置"); return
        }
        connectDevice(portList[idx])
    }

    private fun connectDevice(drv: UsbSerialDriver) {
        val um = requireContext().getSystemService(UsbManager::class.java)
        if (!um.hasPermission(drv.device)) {
            val flags = if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.S)
                PendingIntent.FLAG_MUTABLE else PendingIntent.FLAG_IMMUTABLE
            // U+ (Android 14) 起 FLAG_MUTABLE＋implicit Intent 會直接拋 IllegalArgumentException，
            // 所以 Intent 要帶 component（explicit）＋action
            val pi = PendingIntent.getBroadcast(
                requireContext(), 100,
                Intent(requireContext(), MainActivity::class.java).setAction(ACTION_USB_PERMISSION),
                flags,
            )
            um.requestPermission(drv.device, pi)
            Hub.log("請在系統彈窗中按「允許」以取用 USB 裝置")
            viewLifecycleOwner.lifecycleScope.launch(Dispatchers.IO) {
                var waited = 0
                while (!um.hasPermission(drv.device) && waited < 30000) {
                    delay(300); waited += 300
                }
                val granted = um.hasPermission(drv.device)
                withContext(Dispatchers.Main) {
                    if (granted) openDevice(drv) else Hub.log("✘ 未取得 USB 權限")
                }
            }
            return
        }
        openDevice(drv)
    }

    private fun openDevice(drv: UsbSerialDriver) {
        job = viewLifecycleOwner.lifecycleScope.launch(Dispatchers.IO) {
            try {
                val um = requireContext().getSystemService(UsbManager::class.java)
                val conn = um.openDevice(drv.device)
                if (conn == null) {
                    Hub.log("✘ 無法開啟裝置（可能被其他 App 佔用）")
                    return@launch
                }
                val port = drv.ports[0]
                port.open(conn)
                port.setParameters(115200, 8, UsbSerialPort.STOPBITS_1, UsbSerialPort.PARITY_NONE)
                try { port.setDTR(true) } catch (_: Exception) {}
                try { port.setRTS(true) } catch (_: Exception) {}

                val link = SerialLink(port)
                link.start()
                val p = Pn532(link)
                val err = p.open()
                var revInfo: String? = null
                var revErr: String? = null
                if (err == null) {
                    val rev = Rev(link)
                    Hub.rev = rev
                    // REVG 探測：PCRPANDA?（官方 3500ms）。
                    // 若裝置已鎖存 LF/ID 模式，HF/REVG 指令可能無回應——不致命。
                    revInfo = rev.initDetect()
                    if (revInfo == null) revErr = "REVG 無回應（可能處於 LF/ID 模式，重插 USB 可恢復）"
                }
                withContext(Dispatchers.Main) {
                    if (err != null) {
                        Hub.log("✘ $err")
                        try { link.close() } catch (_: Exception) {}
                        return@withContext
                    }
                    Hub.link = link
                    Hub.pn532 = p
                    Hub.card = MifareCard(p)
                    Hub.ultra = UltralightCard(p)
                    updateConnectedUi(true)
                    val fw = p.fw
                    Hub.log("✔ 已連接：PN532 v${fw?.ver ?: "?"}  mode=${p.mode}  support=0x%02X".format(fw?.support ?: 0))
                    if (revInfo != null) Hub.log("✔ REVG：$revInfo")
                    else revErr?.let { Hub.log("△ $it") }
                }
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                Hub.log("✘ 連接失敗: ${e.message}")
            }
        }
    }

    private fun updateConnectedUi(connected: Boolean) {
        _b ?: return
        b.btnConnect.text = if (connected) "斷開" else "連接"
        if (connected) {
            val p = Hub.pn532
            b.tvDevStatus.text = "● 已連接（模式：${p?.mode ?: "?"}）"
            b.tvDevStatus.setTextColor(resources.getColor(R.color.ok, null))
        } else {
            b.tvDevStatus.text = "未連接"
            b.tvDevStatus.setTextColor(resources.getColor(R.color.dim, null))
            b.tvUid.text = "UID —"
            b.tvType.text = "類型 —"
            b.tvDetail.text = "ATQA —　SAK —"
            sectorAdapter.submit(emptyList())
        }
    }

    // ---------- 背景工作 ----------

    private fun runWork(block: suspend () -> Unit) {
        if (job?.isActive == true) {
            toast("目前有操作進行中"); return
        }
        Hub.resetStop()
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

    private fun requireCard(): MifareCard {
        val c = Hub.card
        if (c == null || Hub.pn532?.isOpen != true) throw IllegalStateException("請先連接讀卡機")
        return c
    }

    private fun setProgress(done: Int, total: Int) {
        _b ?: return
        activity?.runOnUiThread {
            _b?.let {
                it.progressBar.max = total
                it.progressBar.progress = done
            }
        }
    }

    // ---------- 動作 ----------

    private fun actDetect() = runWork {
        val c = requireCard()
        Hub.log("偵測卡片中…請將卡片放上感應區")
        if (c.detect(attempts = 5)) {
            val (sc, bc) = c.geometry
            Hub.log("✔ 偵測到卡片 UID=${bytesToHex(c.uid)}  ${c.typeName}")
            withContext(Dispatchers.Main) {
                _b?.let {
                    it.tvUid.text = "UID ${bytesToHex(c.uid)}"
                    it.tvType.text = c.typeName
                    it.tvDetail.text = "ATQA ${bytesToHex(c.atqa)}　SAK 0x%02X　%d 扇區/%d 塊".format(c.sak, sc, bc)
                }
            }
            if (c.sak == 0x00) {
                Hub.log("（SAK=0x00：Ultralight/NTAG，免金鑰，可直接讀取）")
            }
        } else {
            Hub.log("✘ 偵測不到卡片——請確認卡片放在感應區上")
        }
    }

    private fun actCheckKeys() = runWork {
        val c = requireCard()
        if (!c.detect(attempts = 3)) {
            Hub.log("✘ 偵測不到卡片"); return@runWork
        }
        val keys = Keysets.build(uid = c.uid)
        Hub.log("金鑰檢查中…（${keys.size} 組金鑰 × 全扇區；可按停止中斷）")
        val res = c.checkKeys(
            keys,
            progress = { done, total -> setProgress(done, total) },
            stopped = { Hub.stopFlag.get() },
        )
        Hub.keysFound = res
        var n = 0
        for ((s, v) in res) {
            val (a, bb) = v
            if (a != null) { Hub.log("  扇區 %2d KeyA = %s".format(s, bytesToHex(a))); n++ }
            if (bb != null) { Hub.log("  扇區 %2d KeyB = %s".format(s, bytesToHex(bb))); n++ }
        }
        val stopped = Hub.stopFlag.get()
        Hub.log("金鑰檢查完成${if (stopped) "（已中斷）" else ""}：$n/${res.size} 個扇區有已知金鑰")
        withContext(Dispatchers.Main) {
            _b?.let {
                val rows = res.keys.sorted().map { s ->
                    val (a, bb) = res[s]!!
                    SectorRow(
                        s,
                        a?.let { bytesToHex(it) } ?: "—",
                        bb?.let { bytesToHex(it) } ?: "—",
                        if (a != null || bb != null) "✔ 有" else "✘ 無",
                    )
                }
                sectorAdapter.submit(rows)
            }
        }
    }

    private fun actRead() = runWork {
        val c = requireCard()
        if (Hub.keysFound.isEmpty()) {
            Hub.log("✘ 請先按「金鑰檢查」取得扇區金鑰")
            return@runWork
        }
        if (!c.detect(attempts = 3)) {
            Hub.log("✘ 偵測不到卡片"); return@runWork
        }
        Hub.log("讀取卡片中…")
        val (dump, failed) = c.readCard(
            Hub.keysFound,
            progress = { done, total, _, _ -> setProgress(done, total) },
            stopped = { Hub.stopFlag.get() },
        )
        if (failed.isNotEmpty()) {
            Hub.log("⚠ ${failed.size} 個區塊讀取失敗：${failed.take(12)}")
        } else {
            Hub.log("✔ 全部區塊讀取成功")
        }
        Hub.dump = dump
        Hub.dumpLabel = "UID ${bytesToHex(c.uid)}"
        Hub.log("Dump 已載入內存：${dump.size} bytes（到「Dump」分頁可儲存/預覽）")
    }

    private fun actWrite() = runWork {
        val c = requireCard()
        val dump = Hub.dump
        if (dump == null) {
            Hub.log("✘ 請先讀取或載入一份 Dump"); return@runWork
        }
        if (!c.detect(attempts = 5)) {
            Hub.log("✘ 偵測不到卡片——請放上目標空白卡"); return@runWork
        }
        Hub.log("寫入中…（目標卡 UID=${bytesToHex(c.uid)}）")
        val (errors, mism) = c.writeCard(
            dump, Hub.keysFound, b.chkUid.isChecked,
            progress = { done, total, _, _ -> setProgress(done, total) },
            stopped = { Hub.stopFlag.get() },
        )
        if (errors.isNotEmpty()) {
            Hub.log("✘ 寫入問題 ${errors.size} 項：${errors.take(8)}")
        } else {
            Hub.log("✔ 寫入完成")
        }
        if (mism.isNotEmpty()) {
            Hub.log("⚠ 驗證不一致區塊：${mism.take(12)}")
        } else if (errors.isEmpty()) {
            Hub.log("✔ 驗證通過：寫入內容與來源一致")
        }
    }

    private fun actUidClone() = runWork {
        val c = requireCard()
        val s = b.etSrcUid.text.toString().trim()
        if (s.length != 8) {
            Hub.log("✘ 來源 UID 需為 8 位十六進位（如 468CD1CB）"); return@runWork
        }
        val srcUid = try {
            hexToBytes(s)
        } catch (e: Exception) {
            Hub.log("✘ UID 格式錯誤: ${e.message}"); return@runWork
        }
        val err = c.uidClone(srcUid, log = { Hub.log(it) })
        if (err != null) Hub.log("✘ $err")
    }

    companion object {
        const val ACTION_USB_PERMISSION = "com.pcr532.tool.USB_PERMISSION"
    }
}
