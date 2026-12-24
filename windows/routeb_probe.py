# -*- coding: utf-8 -*-
"""
路線 B 前置測定：
1. nonce 暴露測試 — InDataExchange 認證回應是否帶回 nt（決定攻擊鏈架構）
2. 舊卡 PRNG 指紋 — weak / strong / static
3. torch CUDA 確認
"""
import sys, os, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from pn532 import PN532, PN532Error
from mifare import MifareCard

def hexs(b): return b.hex(' ').upper() if b else "(空)"

print("=" * 76)
print("路線 B 前置測定")
print("=" * 76)

# ---------- 測定 3: torch CUDA ----------
print("\n[3] torch CUDA 檢查")
try:
    import torch
    print("    torch 版本:", torch.__version__)
    print("    CUDA 可用:", torch.cuda.is_available())
    if torch.cuda.is_available():
        print("    GPU:", torch.cuda.get_device_name(0))
        x = torch.randn(1000, 1000, device="cuda")
        y = (x @ x).sum().item()
        print("    GPU 運算測試: OK")
except Exception as e:
    print("    torch 測試失敗:", e)

# ---------- 連接設備 ----------
print("\n[0] 連接設備")
p = PN532('COM3', 115200)
try:
    p.open()
except PN532Error as e:
    print("    連接失敗:", e); sys.exit(1)
print("    已連接，韌體:", p.firmware_version())

card = MifareCard(p)

# ---------- 測定 1: nonce 暴露（用 7144A439 那張已知金鑰卡） ----------
print("\n[1] nonce 暴露測試（請放 7144A439 那張卡，5 秒後開始）")
for i in range(5, 0, -1):
    print(f"    {i}...", flush=True); time.sleep(1)
if not card.detect(attempts=6):
    print("    偵測不到卡片——nonce 測試跳過")
else:
    uid = card.uid
    print(f"    卡片: {uid.hex().upper()}  SAK=0x{card.sak:02X}")
    key = bytes.fromhex("FFFFFFFFFFFF")
    # 正確金鑰認證
    raw_ok = p.data_exchange([0x60, 0, ] + list(key) + list(uid), wait=0.5)
    print("    正確金鑰 認證回應原始流:", hexs(raw_ok))
    for f in PN532.parse_frames(raw_ok):
        print("      幀:", hexs(f))
    # 換另一個扇區用錯誤金鑰（扇區1 塊4）
    raw_bad = p.data_exchange([0x60, 4] + list(bytes.fromhex("010203040506")) + list(uid), wait=0.5)
    print("    錯誤金鑰 認證回應原始流:", hexs(raw_bad))
    for f in PN532.parse_frames(raw_bad):
        print("      幀:", hexs(f))
    # 正確金鑰（塊4 用正確鍵 → 應該成功，觀察回應長度）
    raw_ok2 = p.data_exchange([0x60, 4] + list(key) + list(uid), wait=0.5)
    print("    正確金鑰(塊4) 認證回應原始流:", hexs(raw_ok2))
    for f in PN532.parse_frames(raw_ok2):
        print("      幀:", hexs(f))

# ---------- 測定 2: 舊卡 PRNG 指紋 ----------
print("\n[2] 舊卡 PRNG 指紋（請換上那張 10 幾年前的加密卡，5 秒後開始）")
for i in range(5, 0, -1):
    print(f"    {i}...", flush=True); time.sleep(1)
card2 = MifareCard(p)
if not card2.detect(attempts=6):
    print("    偵測不到卡片——PRNG 測試跳過")
else:
    uid = card2.uid
    print(f"    卡片: {uid.hex().upper()}  ATQA={card2.atqa.hex(' ').upper()}  SAK=0x{card2.sak:02X}")
    # 用錯誤金鑰收集 nonce：對塊 4 反覆發送錯誤認證，觀察回應中的 nt
    nonces = []
    wrong_key = bytes.fromhex("010203040506")
    for attempt in range(20):
        raw = p.data_exchange([0x60, 4] + list(wrong_key) + list(uid), wait=0.35)
        frames = PN532.parse_frames(raw)
        for f in frames:
            if len(f) >= 3 and f[0] == 0xD5 and f[1] == 0x41:
                nt = f[3:7] if len(f) >= 7 else None
                if nt:
                    nonces.append(nt.hex())
    print(f"    收集到 {len(nonces)} 個認證回應")
    if nonces:
        uniq = set(nonces)
        print(f"    不同值: {len(uniq)} 個")
        print("    前 10 個:", nonces[:10])
        if len(uniq) == 1 and len(nonces) >= 5:
            print("    >>> 判定: 靜態 nonce (static) → static nested 適用")
        elif len(uniq) < len(nonces) / 2:
            print("    >>> 判定: 可能有可預測 PRNG（weak 傾向）")
        else:
            print("    >>> 判定: 非靜態。weak/strong 需進一步分析（darkside 測試）")
    else:
        print("    >>> 回應中沒有 nonce 欄位——InDataExchange 不暴露 nt")
        print("        → Python 版攻擊需改用其他管線（外部引擎整合）")

p.close()
print("\n" + "=" * 76)
print("測定完成")
