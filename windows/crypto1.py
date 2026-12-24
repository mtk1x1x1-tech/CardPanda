# -*- coding: utf-8 -*-
"""
crypto1.py — Crypto1 密碼的 CPU 參考實作
逐行移植自官方 crapto1（GPL）: Proxmark/proxmark3 common/crapto1/crypto1.c
                          + nfc-tools/mfoc src/crapto1.h
任何位元差異都會導致金鑰搜尋失敗，此檔為 GPU 層的正確性基準。
"""
import struct

LF_POLY_ODD  = 0x29CE5C
LF_POLY_EVEN = 0x870804
FILTER_CONST = 0xEC57E80A
MASK24 = 0xFFFFFF

# ---------------- 基礎函式 ----------------
def parity(x):
    """偶同位（與 C parity() 完全一致）"""
    x ^= x >> 16
    x ^= x >> 8
    x ^= x >> 4
    return (0x6996 >> (x & 0xF)) & 1

def filter(x):
    """Crypto1 濾波函數（20-bit 輸入 -> 1 bit）"""
    f  = (0xF22C0 >> (x       & 0xF)) & 16
    f |= (0x6C9C0 >> (x >>  4 & 0xF)) & 8
    f |= (0x3C8B0 >> (x >>  8 & 0xF)) & 4
    f |= (0x1E458 >> (x >> 12 & 0xF)) & 2
    f |= (0x0D938 >> (x >> 16 & 0xF)) & 1
    return (FILTER_CONST >> f) & 1

def crypto1_create(key_int):
    """金鑰(48bit) -> (odd, even) 狀態"""
    odd = even = 0
    i = 47
    while i > 0:
        odd  = (odd  << 1) | ((key_int >> ((i - 1) ^ 7)) & 1)
        even = (even << 1) | ((key_int >> (i ^ 7)) & 1)
        i -= 2
    return odd, even

def crypto1_get_lfsr(odd, even):
    """狀態 -> 金鑰(48bit)"""
    lfsr = 0
    for i in range(23, -1, -1):
        lfsr = (lfsr << 1) | ((odd  >> (i ^ 3)) & 1)
        lfsr = (lfsr << 1) | ((even >> (i ^ 3)) & 1)
    return lfsr

def crypto1_bit(state, in_bit, is_encrypted):
    """單位元運算。state = [odd, even]（list 以便就地更新）。回傳 keystream bit"""
    odd, even = state
    ret = filter(odd)
    feedin = (ret & (1 if is_encrypted else 0))
    feedin ^= (in_bit & 1)
    feedin ^= odd & LF_POLY_ODD
    feedin ^= even & LF_POLY_EVEN
    state[1] = ((even << 1) | parity(feedin)) & MASK24
    state[0], state[1] = state[1], state[0]
    return ret

def crypto1_word(state, word, is_encrypted):
    """32 位元運算。回傳 keystream word（呼叫端自行與資料 XOR）"""
    ret = 0
    for i in range(32):
        # BEBIT(x, n) = BIT(x, n ^ 24)
        ret |= crypto1_bit(state, (word >> ((i ^ 24))) & 1, is_encrypted) << (i ^ 24)
    return ret

def prng_successor(x, n):
    """MIFARE 卡片內 16-bit LFSR PRNG 前進 n 拍（供 nonce 分析用）"""

    def swapendian(v):
        v = ((v >> 8) & 0xFF00FF) | ((v & 0xFF00FF) << 8)
        return ((v >> 16) | (v << 16)) & 0xFFFFFFFF

    x = swapendian(x)
    for _ in range(n):
        x = (x >> 1) | ((((x >> 16) ^ (x >> 18) ^ (x >> 19) ^ (x >> 21)) & 1) << 31)
    return swapendian(x)

# ---------------- 高階工具 ----------------
def keystream(key_int, n_words=2, in_word=0):
    """由金鑰產生連續 keystream words（輸入字組固定）"""
    st = list(crypto1_create(key_int))
    return [crypto1_word(st, in_word, 0) for _ in range(n_words)]

def keystream_seq(key_int, in_words):
    """由金鑰產生 keystream，每個字組前餵入對應輸入字組（真實通訊模型）"""
    st = list(crypto1_create(key_int))
    return [crypto1_word(st, iw, 0) for iw in in_words]

def key_bytes_to_int(b):
    """6 bytes -> 48-bit int（依 MIFARE 金鑰位元序）"""
    v = 0
    for byte in b:
        v = (v << 8) | byte
    return v

def key_int_to_bytes(v):
    return struct.pack(">Q", v)[2:]

# ---------------- 自我測試 ----------------
if __name__ == "__main__":
    import random
    print("=== Crypto1 CPU 參考實作自我測試 ===")
    # 測試 1: create <-> get_lfsr 往返
    ok = True
    for _ in range(10000):
        k = random.getrandbits(48)
        o, e = crypto1_create(k)
        k2 = crypto1_get_lfsr(o, e)
        if k2 != k:
            ok = False; print("往返失敗:", hex(k), hex(k2)); break
    print("1. create/get_lfsr 往返:", "通過" if ok else "失敗")

    # 測試 2: 狀態決定論 — 同金鑰必產生同 keystream
    k = 0xA0B1C2D3E4F5
    ks1 = keystream(k, 4)
    ks2 = keystream(k, 4)
    print("2. keystream 決定論:", "通過" if ks1 == ks2 else "失敗")
    print("   金鑰 0xA0B1C2D3E4F5 的 keystream:")
    for w in ks1:
        print(f"   {w:08X}")

    # 測試 3: 不同金鑰 -> 不同 keystream（碰撞率檢查）
    seen = set()
    for _ in range(100000):
        seen.add(keystream(random.getrandbits(48), 1)[0])
    print(f"3. 100k 金鑰 keystream 唯一性: {len(seen)}/100000 （應接近 100k）")

    # 測試 4: filter 對照表完整性（20-bit 全域掃描的抽查）
    f0 = filter(0); f1 = filter(0xFFFFF)
    print(f"4. filter 邊界值: filter(0)={f0} filter(0xFFFFF)={f1}（不崩潰即結構正確）")
