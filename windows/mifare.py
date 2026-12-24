# -*- coding: utf-8 -*-
"""
mifare.py — MIFARE Classic 讀寫 / 金鑰檢查
含升級金鑰庫：出廠預設 + Fudan 後門金鑰 + 常見系統金鑰
"""
import time
from pn532 import PN532, PN532Error

# ---------------- 金鑰庫 ----------------
# Fudan 後門金鑰（Teuwen 2024 研究公開）— 這些晶片可用此金鑰直接通過認證
BACKDOOR_KEYS = [
    "A31667A8CEC1",   # FM11RF08
    "518B3354E760",   # FM11RF32N
]

COMMON_KEYS = [
    "FFFFFFFFFFFF",   # 出廠預設
    "A0A1A2A3A4A5",   # MAD / NDEF
    "B0B1B2B3B4B5",
    "4D3A99C351DD",
    "1A982C7E459A",
    "AABBCCDDEEFF",
    "123456789ABC",
    "010203040506",
    "000000000000",
    "D3F7D3F7D3F7",
    "7144A4390000",
    "AA BB CC DD EE FF".replace(" ", ""),
]

def load_dictionary(path):
    """載入使用者字典檔（每行一組 12 位十六進位金鑰）"""
    keys = []
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                k = line.strip().replace(" ", "").replace("-", "")
                if len(k) == 12:
                    try:
                        bytes.fromhex(k); keys.append(k)
                    except ValueError:
                        pass
    except FileNotFoundError:
        pass
    return keys

def build_keyset(extra_dict=None, uid=None):
    """組合完整金鑰庫（去重、保持順序）"""
    ordered = []
    seen = set()
    def add(k):
        if k not in seen:
            seen.add(k); ordered.append(bytes.fromhex(k))
    for k in COMMON_KEYS: add(k)
    for k in BACKDOOR_KEYS: add(k)          # 後門金鑰優先於長字典
    if uid:
        u = uid.hex().upper()
        for pat in (u + "0000", "0000" + u, u + u[:4], (u * 2)[:12]):
            if len(pat) == 12: add(pat)
    if extra_dict:
        for k in extra_dict: add(k)
    return ordered

# ---------------- 卡片幾何 ----------------
def card_geometry(sak):
    """回傳 (sector_count, block_count)；無法辨識時預設 1K"""
    if sak == 0x18: return 40, 256      # 4K
    if sak == 0x09: return 5, 20        # Mini
    return 16, 64                       # 1K

def sector_first_block(sector):
    """扇區 -> 該扇區第一個區塊號"""
    if sector < 32: return sector * 4
    return 128 + (sector - 32) * 16

def sector_block_count(sector):
    return 4 if sector < 32 else 16

def all_blocks(sector_count):
    for s in range(sector_count):
        fb = sector_first_block(s)
        for b in range(fb, fb + sector_block_count(s)):
            yield s, b, (b == fb + sector_block_count(s) - 1)

# ---------------- Ultralight / NTAG（SAK=0x00） ----------------
class UltralightCard:
    """MIFARE Ultralight / NTAG（含 Amiibo 卡）讀寫。無 Crypto1，免金鑰。"""
    CC_PAGES = {0x06: 20, 0x0E: 41, 0x12: 45, 0x3E: 135, 0x6D: 231}

    def __init__(self, pn532: PN532):
        self.p = pn532
        self.tg = None; self.uid = None; self.atqa = None; self.sak = None

    def detect(self, attempts=4):
        r = self.p.list_target(wait=1.0, attempts=attempts)
        if not r: return False
        self.tg, self.uid, self.atqa, self.sak = r
        return True

    def read_pages0_3(self):
        st, data = self.p.exchange_status([0x30, 0], wait=0.5)
        if st == 0 and len(data) >= 16:
            return bytes(data[:16])
        return None

    def total_pages(self):
        """回傳 (總頁數, 前 4 頁)；由 CC 判斷"""
        first = self.read_pages0_3()
        if first is None: return None, None
        cc = first[12:16]
        if cc[0] != 0xE1:
            return None, first        # 非 NTAG/Ultralight
        return self.CC_PAGES.get(cc[2], 20), first

    def read_page4(self, page):
        st, data = self.p.exchange_status([0x30, page], wait=0.5)
        if st == 0 and len(data) >= 16:
            return bytes(data[:16])
        return None

    def read_all(self, progress=None, stop_flag=None):
        n, first = self.total_pages()
        if n is None or first is None: return None
        dump = bytearray(first)
        pg = 4
        while pg < n:
            if stop_flag is not None and stop_flag.is_set(): break
            d = self.read_page4(pg)
            if d is None: break
            take = min(16, (n - pg) * 4)
            dump += d[:take]
            pg += 4
            if progress: progress(pg, n)
        return bytes(dump)

    def write_page(self, page, data4):
        if len(data4) != 4: raise ValueError("Ultralight 每頁 4 bytes")
        st, _ = self.p.exchange_status([0xA2, page] + list(data4), wait=0.5)
        return st == 0

    def write_all(self, dump, skip_uid=True, progress=None, stop_flag=None):
        """逐頁寫入。skip_uid=True 跳過頁 0-2（UID/內部頁，需魔術 NTAG）與頁 3（CC）"""
        n_pages = len(dump) // 4
        errors = []
        for pg in range(n_pages):
            if stop_flag is not None and stop_flag.is_set(): break
            if skip_uid and pg < 3: continue
            if pg == 3: continue
            if not self.write_page(pg, dump[pg*4:pg*4+4]):
                errors.append(pg)
            if progress: progress(pg + 1, n_pages)
        return errors

    @staticmethod
    def is_amiibo_size(dump):
        return len(dump) == 135 * 4      # NTAG215 = Amiibo
class MifareCard:
    def __init__(self, pn532: PN532):
        self.p = pn532
        self.tg = None
        self.uid = None
        self.atqa = None
        self.sak = None

    def detect(self, attempts=4):
        r = self.p.list_target(wait=1.0, attempts=attempts)
        if not r:
            return False
        self.tg, self.uid, self.atqa, self.sak = r
        return True

    @property
    def geometry(self):
        return card_geometry(self.sak)

    def auth(self, block, keytype, key):
        """keytype: 'A'/'B'；成功回 True"""
        cmd = [0x60 if keytype == "A" else 0x61, block] + list(key) + list(self.uid)
        st, _ = self.p.exchange_status(cmd, wait=0.45)
        return st == 0x00

    def read_block(self, block):
        st, data = self.p.exchange_status([0x30, block], wait=0.45)
        if st == 0x00 and len(data) >= 16:
            return data[:16]
        return None

    def write_block(self, block, data16):
        if len(data16) != 16:
            raise ValueError("寫入資料必須 16 bytes")
        st, _ = self.p.exchange_status([0xA0, block] + list(data16), wait=0.5)
        return st == 0x00

    # ---------- 金鑰檢查 ----------
    def check_keys(self, keys, progress=None, stop_flag=None):
        """對所有扇區測試金鑰。回傳 {sector: {"A": key|None, "B": key|None}}"""
        sc, _ = self.geometry
        result = {s: {"A": None, "B": None} for s in range(sc)}
        for s in range(sc):
            if stop_flag is not None and stop_flag.is_set():
                break
            fb = sector_first_block(s)
            for kt in ("A", "B"):
                for k in keys:
                    if stop_flag is not None and stop_flag.is_set():
                        return result
                    if self.auth(fb, kt, k):
                        result[s][kt] = k
                        break
            if progress:
                progress(s + 1, sc, result[s])
        return result

    # ---------- 讀取 ----------
    def read_card(self, keys_found, progress=None, stop_flag=None):
        """依已知金鑰讀取全部區塊 → (dump_bytes, failed_blocks)"""
        sc, bc = self.geometry
        dump = bytearray(b"\x00" * bc)
        failed = []
        done = 0
        for s, b, is_trailer in all_blocks(sc):
            if stop_flag is not None and stop_flag.is_set():
                break
            kt = "A" if keys_found[s]["A"] else ("B" if keys_found[s]["B"] else None)
            if kt is None:
                failed.append(b); done += 1
                if progress: progress(done, bc, b, False)
                continue
            fb = sector_first_block(s)
            if b == fb or not self._same_auth(s, b):
                if not self.auth(fb, kt, keys_found[s][kt]):
                    failed.append(b); done += 1
                    if progress: progress(done, bc, b, False)
                    continue
            data = self.read_block(b)
            if data:
                dump[b*16:(b+1)*16] = data
            else:
                failed.append(b)
            done += 1
            if progress: progress(done, bc, b, data is not None)
        return bytes(dump), failed

    def _same_auth(self, sector, block):
        """同一扇區內認證狀態延續，不需重複 AUTH"""
        fb = sector_first_block(sector)
        return block != fb

    # ---------- 寫入 ----------
    def write_card(self, dump, keys_found, include_block0=False,
                   progress=None, stop_flag=None, verify=True):
        """
        將 dump 寫入卡片。
        策略：每扇區先用「目標卡現有金鑰」認證 → 寫資料塊 → 最後寫尾塊（金鑰/存取控制）
        include_block0: 嘗試寫 UID 塊（僅魔術卡可成功）
        """
        sc, bc = self.geometry
        errors = []
        done = 0
        total = bc + (1 if include_block0 else 0)

        # 預設目標卡金鑰 = 出廠預設（空白魔術卡）
        default_key = bytes.fromhex("FFFFFFFFFFFF")

        if include_block0:
            blk0 = dump[0:16]
            if self.auth(0, "A", default_key) or self.auth(0, "B", default_key):
                if self.write_block(0, blk0):
                    pass
                else:
                    errors.append((0, "UID 塊寫入失敗（可能非魔術卡）"))
            else:
                errors.append((0, "UID 塊認證失敗（可能非魔術卡）"))
            done += 1
            if progress: progress(done, total, 0, True)

        for s in range(sc):
            if stop_flag is not None and stop_flag.is_set():
                break
            fb = sector_first_block(s)
            n = sector_block_count(s)
            # 用目前金鑰認證（先試 dump 內金鑰，再試預設）
            opened = False
            for kt in ("A", "B"):
                k = keys_found[s][kt] if keys_found[s][kt] else default_key
                if self.auth(fb, kt, k):
                    opened = True; break
                k2 = default_key
                if k2 != k and self.auth(fb, kt, k2):
                    opened = True; break
            if not opened:
                for b in range(fb, fb + n):
                    errors.append((b, "扇區認證失敗"))
                    done += 1
                    if progress: progress(done, total, b, False)
                continue
            # 資料塊
            for i in range(n - 1):
                b = fb + i
                if not self.write_block(b, dump[b*16:(b+1)*16]):
                    errors.append((b, "寫入失敗"))
                done += 1
                if progress: progress(done, total, b, True)
            # 尾塊（金鑰 + 存取控制）最後寫
            tb = fb + n - 1
            if not self.write_block(tb, dump[tb*16:(tb+1)*16]):
                errors.append((tb, "尾塊寫入失敗"))
            done += 1
            if progress: progress(done, total, tb, True)

        # 驗證
        mism = []
        if verify and not errors:
            for s, b, is_tr in all_blocks(sc):
                if stop_flag is not None and stop_flag.is_set():
                    break
                data = self._readback(b, keys_found, dump)
                if data is None:
                    mism.append(b)
                elif data != dump[b*16:(b+1)*16]:
                    mism.append(b)
        return errors, mism

    def _readback(self, block, keys_found, dump):
        sc, _ = self.geometry
        for s, b, is_tr in all_blocks(sc):
            if b == block:
                fb = sector_first_block(s)
                # 用 dump 內金鑰認證（寫入後的新金鑰）
                for kt in ("A", "B"):
                    k = keys_found[s][kt]
                    if k and self.auth(fb, kt, k):
                        return self.read_block(b)
                # 退而求其次用預設
                if self.auth(fb, "A", bytes.fromhex("FFFFFFFFFFFF")):
                    return self.read_block(b)
                return None
        return None
