# -*- coding: utf-8 -*-
"""
revg.py — REVG（PCR532 Chameleon）ASCII 協議層 + XModem-128 接收 + 偵測記錄解析
移植來源：
  - 官方 APK cn.rrg.chameleon.*（jadx 反編譯）→ Rev.kt（Android 版）
  - OpenRevGP DetectionData.c（AuroraRAS）→ 偵測記錄封包解析

線格式：ASCII 指令 + CRLF @115200 8N1。回應首行 `<code>: <text>`，
code 100 OK / 101 OK_WITH_TEXT / 110 WAITING_FOR_MODEM / 120 FALSE / 121 TRUE /
201 INVALID_COMMAND_USAGE / 202 INVALID_PARAMETER / 203 TIMEOUT / 404 UNKNOWN_COMMAND。

使用方式（Windows 端無 gate 機制，呼叫端負責先釋放 COM 埠）：
    rev = Rev(ser)                     # ser = pyserial.Serial（已開啟）
    rev.exec("PCRPANDA?", 3.5)         # → RevResult 或 None
    rev.download_det()                 # → Xfer（偵測記錄原始 bytes）
    rev.set_uid("4A39BA67")

XModem 只有接收方向（downloadDet 用）：官方 PCRDETECTION? 觸發後
設備以 XModem-128 送出封包；上傳方向（PCRUPLOAD/KEYUPLOAD）官方
走同一 XModem128.send，此處暫未移植（vendor mfoc.exe -W 已覆蓋寫入）。
"""
import time

KNOWN_CODES = {100, 101, 110, 120, 121, 201, 202, 203, 404}

SOH = 0x01
EOT = 0x04
ACK = 0x06
NAK = 0x15
CAN = 0x18
BUFFER = 4096
ERROR_MAX = 20


class RevResult:
    __slots__ = ("code", "msg", "data", "raw")

    def __init__(self, code, msg, data, raw):
        self.code = code
        self.msg = msg
        self.data = data
        self.raw = raw

    @property
    def ok(self):
        return self.code in (100, 101, 110)

    def __repr__(self):
        return f"<RevResult {self.code} {self.msg!r}>"


class Xfer:
    __slots__ = ("ok", "msg", "data")

    def __init__(self, ok, msg, data=None):
        self.ok = ok
        self.msg = msg
        self.data = data


# ---------------------------------------------------------------- 指令表
REV_HELP = "HELP"
REV_VERSION = "PCRPANDA?"
REV_CONFIG_SET = "CONFIG="
REV_CONFIG_GET = "CONFIG?"
REV_UID_GET = "UID?"
REV_UID_SET = "UID="
REV_GDM_SET = "GDMMODE="
REV_GDM_GET = "GDMMODE?"
REV_UPLOAD = "PCRUPLOAD"
REV_DOWNLOAD = "DOWNLOAD"
REV_KEYUPLOAD = "KEYUPLOAD"
REV_KEYDOWNLOAD = "KEYDOWNLOAD"
REV_OFFLINE_READ = "OFFLINEREAD"
REV_RESET = "RESET"
REV_MEMSIZE = "MEMSIZE?"
REV_UIDSIZE = "UIDSIZE?"
REV_SETTING_GET = "SETTING?"
REV_SETTING_SET = "SETTING="
REV_GROUPS_GET = "groups?"
REV_GROUPS_SET = "groups="
REV_HISTORY_GET = "historymode?"
REV_HISTORY_SET = "historymode="
REV_RSSI = "RSSI?"
REV_PCRCLEAR = "PCRCLEAR"
REV_DETECTION = "PCRDETECTION?"
REV_CLEAR_DET = "PCRDETECTION=0"
REV_IDENTIFY = "IDENTIFY"
REV_STORE = "STORE"
REV_LBUTTON_GET = "LBUTTON?"
REV_LBUTTON_SET = "LBUTTON="
REV_LBUTTON_LONG_GET = "LBUTTON_LONG?"
REV_LBUTTON_LONG_SET = "LBUTTON_LONG="
REV_RBUTTON_LONG_GET = "RBUTTON_LONG?"
REV_RBUTTON_LONG_SET = "RBUTTON_LONG="
REV_SAKMODE_GET = "SAKMODE?"
REV_SAKMODE_SET = "SAKMODE="
REV_UIDMODE_GET = "UIDMODE?"
REV_UIDMODE_SET = "UIDMODE="
REV_FIREWALL_GET = "FIREWALLMODE?"
REV_FIREWALL_SET = "FIREWALLMODE="
REV_AUTOCHANGE_GET = "AUTOCHANGEMODE?"
REV_AUTOCHANGE_SET = "AUTOCHANGEMODE="
REV_THRESHOLD_GET = "THRESHOLD?"
REV_THRESHOLD_SET = "THRESHOLD="


class Rev:
    """REVG 協議層。ser 由呼叫端持有（pn532 同一 COM 埠，操作前先 close PN532）。"""

    def __init__(self, ser):
        self.ser = ser

    # ---------- 底層 request/parse（對應 Rev.request / Rev.parse） ----------

    def request(self, cmd, timeout=1.0, drain=False):
        """送 ASCII+CRLF，收回應。回傳 raw bytes 或 None（逾時）。
        語意照官方 ChameleonExecutor.requestChameleon：
        收到 \\n 後排空（drain 60ms / 一般 120ms，上限 300ms），5ms polling。"""
        ser = self.ser
        ser.reset_input_buffer()
        ser.write((cmd + "\r\n").encode("ascii", errors="replace"))
        ser.flush()
        out = b""
        t0 = time.time()
        last = t0
        saw_nl = False
        while time.time() - t0 < timeout:
            n = ser.in_waiting
            if n:
                chunk = ser.read(n)
                out += chunk
                last = time.time()
                if not saw_nl and b"\n" in chunk:
                    saw_nl = True
                if saw_nl:
                    drain_ms = 0.060 if drain else 0.120
                    t1 = time.time()
                    while time.time() - last < drain_ms and time.time() - t1 < 0.3:
                        m = ser.in_waiting
                        if m:
                            out += ser.read(m)
                            last = time.time()
                        else:
                            time.sleep(0.002)
                    break
            elif not out:
                time.sleep(0.005)
        return out if out else None

    def parse(self, raw):
        """官方 processCommandResponse：首行 <code>: <text>"""
        text = raw.decode("ascii", errors="replace")
        lines = [l for l in text.replace("\r", "\n").split("\n") if l]
        if not lines:
            return None
        first = lines[0]
        head = first.split(":", 1)[0].strip()
        code_s = head[-3:] if len(head) >= 3 else head
        try:
            code = int(code_s)
        except ValueError:
            return None
        if code not in KNOWN_CODES:
            return None
        data = "\n".join(lines[1:]) if len(lines) >= 2 else "<NO-DATA>"
        return RevResult(code, first, data, raw)

    def exec(self, cmd, timeout=1.0, drain=False):
        raw = self.request(cmd, timeout, drain)
        if raw is None:
            return None
        return self.parse(raw)

    # ---------- 初始化 / 狀態 ----------

    def init_detect(self):
        r = self.exec(REV_VERSION, 3.5)
        return r.msg if (r and r.ok) else None

    def init_slot9(self):
        r = self.exec(REV_SETTING_SET + "9", 1.0)
        return bool(r and r.ok)

    def version(self):
        r = self.exec(REV_VERSION, 3.0)
        return r.data if r else None

    def uid(self):
        r = self.exec(REV_UID_GET, 1.0)
        return r.data if r else None

    def uid_size(self):
        r = self.exec(REV_UIDSIZE, 1.0)
        return r.data if r else None

    def mem_size(self):
        r = self.exec(REV_MEMSIZE, 1.0)
        return r.data if r else None

    def config(self):
        r = self.exec(REV_CONFIG_GET, 1.0)
        return r.data if r else None

    def slot_number(self):
        import re
        r = self.exec(REV_SETTING_GET, 1.0)
        if not r:
            return -1
        m = re.search(r"(\d)", r.data or "")
        if not m:
            return -1
        n = int(m.group(1))
        return 9 if n - 1 > 7 else n - 1

    def group_number(self):
        import re
        r = self.exec(REV_GROUPS_GET, 1.0)
        if not r:
            return -1
        m = re.search(r"(\d)", r.data or "")
        return int(m.group(1)) if m else -1

    def rssi(self):
        r = self.exec(REV_RSSI, 1.0)
        return r.data if r else None

    def gdm_mode(self):
        r = self.exec(REV_GDM_GET, 1.0)
        return r.data if r else None

    def detection(self):
        r = self.exec(REV_DETECTION, 1.0)
        return r.data if r else None

    def help_text(self):
        r = self.exec(REV_HELP, 1.0)
        return r.data if r else None

    # ---------- 讀取／寫入類 ----------

    def identify(self):
        return self.exec(REV_IDENTIFY, 7.0)

    def offline_read(self):
        return self.exec(REV_OFFLINE_READ, 7.0)

    def store(self):
        return self.exec(REV_STORE, 1.0)

    def clear_slot(self):
        """PCRCLEAR：清 currently-active slot 的偵測記錄（2000ms）"""
        return self.exec(REV_PCRCLEAR, 2.0)

    def reset(self):
        return self.exec(REV_RESET, 2.0)

    def set_slot(self, n):
        return self.exec(REV_SETTING_SET + str(n), 1.0)

    def set_group(self, n):
        return self.exec(REV_GROUPS_SET + str(n), 1.0)

    def set_uid(self, uid_hex):
        """UID=<hex>：設定 currently-active slot 的 UID（OpenRevGP uid 腳本）"""
        return self.exec(REV_UID_SET + uid_hex, 1.0)

    def set_gdm_mode(self, v):
        return self.exec(REV_GDM_SET + str(v), 1.0)

    def clear_det_log(self):
        """PCRDETECTION=0：清除全部 slot 的偵測記錄（OpenRevGP detec_clear_all）"""
        return self.exec(REV_CLEAR_DET, 1.0)

    # ---------- XModem-128 接收（對應官方 XModem128.recv + Rev.downloadDet） ----------

    def _xmodem_recv(self, total_ms=60000):
        """官方 XModem128.recv 忠實移植（含 quirks）：
        - seq 比對成功後「先」遞增 expected，再驗補碼／chksum
        - read timeout → NAK（不算 protocol error）
        - 20 輪重試耗盡後照樣 advance seq（官方 bug，保留）
        回傳 (ok, data)；data 固定 4096 bytes 緩衝。"""
        ser = self.ser
        ser.reset_input_buffer()
        out = bytearray(BUFFER)
        expected = 1
        errors = 0
        deadline = time.time() + total_ms / 1000.0
        while time.time() < deadline:
            b = self._read_byte(8.0)
            if b is None:
                # 官方 recv：read exception → NAK 繼續等
                ser.write(bytes([NAK])); ser.flush()
                continue
            if b == SOH:
                seq = self._read_byte(2.0)
                nseq = self._read_byte(2.0)
                body = self._read_n(128)
                chk = self._read_byte(2.0)
                if seq is None or nseq is None or chk is None or len(body) < 128:
                    ser.write(bytes([NAK])); ser.flush()
                    continue
                if seq == expected:
                    exp_next = (expected + 1) % 256   # 官方：先遞增
                    if nseq == (seq ^ 0xFF) and chk == (sum(body) & 0xFF):
                        start = (expected - 1) * 128
                        out[start:start + 128] = body
                        expected = exp_next
                        errors = 0
                        ser.write(bytes([ACK])); ser.flush()
                    else:
                        ser.write(bytes([NAK])); ser.flush()
                else:
                    ser.write(bytes([NAK])); ser.flush()
            elif b == EOT:
                ser.write(bytes([ACK])); ser.flush()
                if errors == 0:
                    return True, bytes(out)
                # 官方 quirks：EOT with errors → 直接結束（recv 端）
                return True, bytes(out)
            elif b == CAN:
                return False, bytes(out)
            else:
                ser.write(bytes([NAK])); ser.flush()
            expected = expected  # loop continue
            # 官方 send 端有 20-retry 後 advance 的 bug；recv 端 errors 計數僅供判斷
            if b != SOH:
                errors += 1
                if errors > ERROR_MAX:
                    # 官方 recv 無明確退出；給 CAN 收尾避免死等
                    self._cancel()
                    return False, bytes(out)
        self._cancel()
        return False, bytes(out)

    def _cancel(self):
        try:
            self.ser.reset_input_buffer()
            self.ser.write(bytes([CAN, CAN, CAN, CAN])); self.ser.flush()
        except Exception:
            pass
        time.sleep(0.05)

    def _read_byte(self, timeout):
        ser = self.ser
        t0 = time.time()
        while time.time() - t0 < timeout:
            if ser.in_waiting:
                return ser.read(1)[0]
            time.sleep(0.002)
        return None

    def _read_n(self, n):
        ser = self.ser
        out = b""
        t0 = time.time()
        while len(out) < n and time.time() - t0 < 8.0:
            m = ser.in_waiting
            if m:
                out += ser.read(m)
            else:
                time.sleep(0.002)
        return out

    def download_det(self, total_ms=60000):
        """官方 downloadDet：PCRDETECTION? 觸發 → XModem recv → count<4 = 無結果。
        count 為前 2 bytes LE。回傳 Xfer（data = 原始 4096 bytes 緩衝）。"""
        trig = self.exec(REV_DETECTION, 1.0, drain=True)
        if trig is None:
            return Xfer(False, "PCRDETECTION? 無回應")
        if not trig.ok:
            return Xfer(False, f"偵測記錄下載模式失敗：code={trig.code}｜{trig.msg}")
        ok, data = self._xmodem_recv(total_ms)
        self.ser.reset_input_buffer()
        if not ok:
            return Xfer(False, "XModem 下載失敗", data)
        count = data[0] | (data[1] << 8)
        if count < 4:
            return Xfer(True, f"偵測記錄：沒有結果（count={count}）", data)
        return Xfer(True, f"偵測記錄：{count} bytes", data)


# ---------------------------------------------------------------- 偵測記錄解析
# OpenRevGP DetectionData.c：
#   packet: uint16 length（LE，含自身）+ units
#   unit:   magic(1) len_unit(1) type(1) block(1) uid(4 BE) nt(4 BE) nr(4 BE) ar(4 BE)
#   stride = len_unit + 2；process loop: offset < length - 2

def det_parse(data):
    """解析 units → list[dict]；邊界檢查 + stride<16 即停（防垃圾死迴圈）。"""
    if len(data) < 4:
        return []
    declared = data[0] | (data[1] << 8)
    limit = declared if 4 <= declared <= len(data) else len(data)
    out = []
    off = 2
    while off + 18 <= limit and len(out) < 4096:
        len_unit = data[off + 1]
        stride = len_unit + 2
        if stride < 16 or off + stride > limit:
            break
        def be32(i):
            return int.from_bytes(data[i:i + 4], "big")
        out.append({
            "magic": data[off],
            "len_unit": len_unit,
            "type": data[off + 2],
            "block": data[off + 3],
            "uid": be32(off + 4),
            "nt": be32(off + 8),
            "nr": be32(off + 12),
            "ar": be32(off + 16),
        })
        off += stride
    return out


def det_report(data):
    """完整報告文字：unit 表 + mfkey32v2 候選（同 uid+block 分組，需兩組 nonce）。"""
    count = data[0] | (data[1] << 8) if len(data) >= 2 else 0
    units = det_parse(data)
    lines = [f"偵測記錄：count={count}，解析到 {len(units)} 個 unit", ""]
    if not units:
        lines.append("（沒有可解析的 unit——可能沒做過偵測，或格式非 DetectionData）")
        return "\n".join(lines)
    for i, u in enumerate(units):
        lines.append(f"[{i:02d}] magic={u['magic']:02X} type={u['type']} "
                     f"block={u['block']} UID={u['uid']:08X}")
        lines.append(f"     nt={u['nt']:08X}  nr={u['nr']:08X}  ar={u['ar']:08X}")
    lines.append("")
    lines.append("── mfkey32v2 候選（同 uid+block 分組）──")
    groups = {}
    for u in units:
        groups.setdefault((u["uid"], u["block"]), []).append(u)
    printed = 0
    for (uid, blk), g in groups.items():
        if len(g) < 2:
            continue
        a, z = g[0], g[1]
        lines.append(f"block {a['block']} UID={uid:08X}")
        lines.append(f"mfkey32v2 {a['uid']:08X} {a['nt']:08X} {a['nr']:08X} "
                     f"{a['ar']:08X} {z['nt']:08X} {z['nr']:08X} {z['ar']:08X}")
        printed += 1
        if printed >= 64:
            lines.append("…（超過 64 組，僅列前 64）")
            break
    if printed == 0:
        lines.append("（每個 uid+block 只有 1 組 nonce——mfkey32v2 需兩組；多讀幾次同一扇區）")
    return "\n".join(lines)