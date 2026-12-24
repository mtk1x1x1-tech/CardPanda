# -*- coding: utf-8 -*-
"""
pn532.py — PN532 序列埠驅動（PCR532 已驗證可用之通訊層）
幀格式: 00 00 FF LEN LCS DATA... DCS 00
"""
import serial, time

WAKE = bytes([0x55, 0x55] + [0x00] * 14)

class PN532Error(Exception):
    pass

class PN532:
    def __init__(self, port, baud=115200, timeout=1.0):
        self.port_name = port
        self.baud = baud
        self.timeout = timeout
        self.ser = None
        self.mode = None          # "hf" = HF/SAM 連線成功；"lf" = 僅 LF/ID 模式可回應

    # ---------- 連線管理 ----------
    def open(self):
        try:
            self.ser = serial.Serial(self.port_name, self.baud, timeout=0.5)
        except Exception as e:
            raise PN532Error(f"無法開啟 {self.port_name}: {e}")
        # 喚醒 + SAM 配置（HF 路徑）
        self.ser.reset_input_buffer()
        self.ser.write(WAKE); self.ser.flush()
        time.sleep(0.2)
        r = self._send([0xD4, 0x14, 0x01], wait=0.5)     # SAMConfiguration
        if self._find(r, 0xD5, 0x15):
            self.mode = "hf"
            return True
        # HF 未回應：偵測是否處於 LF/ID 模式（送 A5，看是否有 ≥14 bytes 回應）
        self.ser.reset_input_buffer()
        self.ser.write(self._ID_A5); self.ser.flush()
        r = self._collect(0.8)
        if len(r) >= 14:
            self.mode = "lf"
            return True
        self.close()
        raise PN532Error("裝置無回應（HF SAM 與 LF A5 皆無回應）——請確認這是 PCR532 裝置")

    def close(self):
        if self.ser:
            try: self.ser.close()
            except Exception: pass
            self.ser = None

    @property
    def is_open(self):
        return self.ser is not None and self.ser.is_open

    # ---------- 幀處理 ----------
    @staticmethod
    def build(data, dcs=None):
        ln = len(data); lcs = (0x100 - ln) & 0xFF
        if dcs is None:
            dcs = (0x100 - (sum(data) & 0xFF)) & 0xFF
        return bytes([0, 0, 0xFF, ln, lcs]) + bytes(data) + bytes([dcs, 0])

    def _send(self, data, wait=0.8, retries=2):
        """送出指令並收集回應（原始位元組）"""
        for attempt in range(retries + 1):
            self.ser.reset_input_buffer()
            self.ser.write(self.build(data)); self.ser.flush()
            raw = self._collect(wait)
            if raw:
                return raw
        return b""

    def _collect(self, wait, idle_exit=0.015):
        """收集回應：收到資料且序列線靜默 idle_exit 秒後提前返回（大幅加速失敗認證）"""
        raw = b""; t0 = time.time(); last = None
        while time.time() - t0 < wait:
            n = self.ser.in_waiting
            if n:
                raw += self.ser.read(n)
                last = time.time()
            elif raw and last is not None and (time.time() - last) >= idle_exit:
                break
            elif not raw:
                time.sleep(0.01)
        return raw

    @staticmethod
    def parse_frames(raw):
        """解析回應串流中的 PN532 資料幀，回傳 list[bytes]"""
        out = []; i = 0
        while i < len(raw) - 5:
            if raw[i:i+3] == b"\x00\x00\xff":
                if raw[i+3] == 0 and raw[i+4] == 0xFF and raw[i+5] == 0:
                    i += 6; continue                       # ACK
                ln, lcs = raw[i+3], raw[i+4]
                if (ln + lcs) & 0xFF == 0 and 1 <= ln <= 250 and i + 6 + ln <= len(raw):
                    data = raw[i+5:i+5+ln]; dcs = raw[i+5+ln]
                    if (sum(data) + dcs) & 0xFF == 0:
                        out.append(bytes(data))
                        i += 7 + ln; continue
            i += 1
        return out

    @staticmethod
    def _find(raw, tfi, cmd):
        for d in PN532.parse_frames(raw):
            if len(d) >= 2 and d[0] == tfi and d[1] == cmd:
                return d
        return None

    # ---------- 高階操作 ----------
    def firmware_version(self):
        r = self._send([0xD4, 0x02], wait=0.4)
        d = self._find(r, 0xD5, 0x03)
        if d and len(d) >= 6:
            return {"ic": d[2], "ver": f"{d[3]}.{d[4]}", "support": d[5]}
        return None

    def list_target(self, wait=1.0, attempts=3):
        """偵測 14443A 卡片 → (tg, uid, atqa, sak) 或 None"""
        for _ in range(attempts):
            r = self._send([0xD4, 0x4A, 0x01, 0x00], wait=wait)
            d = self._find(r, 0xD5, 0x4B)
            if d and len(d) > 4 and d[2] >= 1:
                body = d[3:]
                tg = body[0]
                atqa = body[1:3]
                sak = body[3]
                ul = body[4]
                uid = body[5:5+ul]
                if ul:
                    return tg, uid, atqa, sak
            time.sleep(0.25)
        return None

    def data_exchange(self, payload, wait=0.6):
        """InDataExchange（payload 不含 Tg）"""
        return self._send([0xD4, 0x40] + list(payload), wait=wait)

    def exchange_status(self, payload, wait=0.6):
        """回傳 (status, data_bytes)"""
        r = self.data_exchange(payload, wait)
        d = self._find(r, 0xD5, 0x41)
        if d and len(d) >= 3:
            return d[2], d[3:]
        return -1, b""

    # ---------- 低頻 ID 卡（125 kHz）自訂 D4/D5 協定 ----------
    # 幀取自官方 PN532CardReader 反解（registry class j），原樣送出、不經 build()。
    _ID_A5   = bytes([0x00,0x00,0xFF,0x06,0xFA,0xD4,0xA5,0x5A,0xA5,0x5A,0xA5,0x5A,0x00,0x00])
    _ID_D4AC = bytes([0x00,0x00,0xFF,0x03,0xFD,0xD4,0xAC,0x00,0x00,0x00,0x00])
    _ID_FREQ = {0xAA:"125K", 0xAB:"250K", 0xAC:"375K", 0xAD:"500K", 0xAE:"750K"}

    def read_id_card(self, wait=1.2):
        """經自訂 D4/D5 協定讀 125 kHz ID 卡。
        回傳 dict：{ok, freq_code, freq_label, uid(bytes), card_no(int), raw}；未連線回 None。
        freq_code/uid 全 0 ＝ 未偵測到卡。"""
        if not self.is_open:
            return None
        ser = self.ser
        # Phase 1：送 A5 進入 ID 讀取模式，收 23-byte ACK
        ser.reset_input_buffer()
        ser.write(self._ID_A5); ser.flush()
        self._collect(wait)
        # Phase 2：送 D4 AC 讀卡，收 14-byte 幀 + 4-byte UID
        ser.reset_input_buffer()
        ser.write(self._ID_D4AC); ser.flush()
        resp = self._collect(wait + 0.6)
        if len(resp) < 14:
            return {"ok": False, "freq_code": 0, "freq_label": "?",
                    "uid": b"", "card_no": 0, "raw": resp, "reason": "no_response"}
        frame = resp[:14]
        freq = frame[13]
        uid = resp[14:18] if len(resp) >= 18 else b""
        card_no = int.from_bytes(uid, "big") if len(uid) == 4 else 0
        detected = (freq != 0) or (card_no != 0)
        return {"ok": detected, "freq_code": freq,
                "freq_label": self._ID_FREQ.get(freq, "?"),
                "uid": uid, "card_no": card_no, "raw": resp}
