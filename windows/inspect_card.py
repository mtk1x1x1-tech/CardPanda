# -*- coding: utf-8 -*-
"""
inspect_card.py — 卡片身分檢查（嚴格唯讀，階梯式提速）
只發出偵測/認證/讀取指令；不寫入、不解鎖
"""
import sys, os, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from pn532 import PN532, PN532Error
from mifare import MifareCard, build_keyset, load_dictionary

PORT = "COM3"

def P(*a):
    print(*a, flush=True)

def main():
    p = PN532(PORT, 115200)
    try:
        p.open()
    except PN532Error as e:
        P("連接失敗:", e); return
    P("=" * 72)
    P("卡片身分檢查（嚴格唯讀：僅偵測/認證/讀取）")
    P("=" * 72)

    card = MifareCard(p)
    if not card.detect(attempts=6):
        P("偵測不到卡片"); p.close(); return

    uid = card.uid
    P(f"\n[1] 出場身分（防碰撞層）")
    P(f"    UID : {uid.hex().upper()}  ({len(uid)} byte)")
    P(f"    ATQA: {card.atqa.hex(' ').upper()}   SAK: 0x{card.sak:02X}")
    notes = []
    if card.sak == 0x08: notes.append("MIFARE Classic 1K 相容")
    if card.sak == 0x18: notes.append("MIFARE Classic 4K 相容")
    if card.sak == 0x88: notes.append("中國相容卡特徵")
    if card.sak == 0x00: notes.append("Ultralight/NTAG 類")
    P(f"    指紋: {'；'.join(notes) if notes else '未知名稱'}")

    # ---- 階梯 1：核心金鑰快掃扇區 0 ----
    core = build_keyset(uid=uid)                    # 預設+後門+UID衍生 ~20 組
    P(f"\n[2] 快掃扇區 0（核心 {len(core)} 組）…")
    t0 = time.time()
    ka = kb = None
    for k in core:
        if ka is None and card.auth(0, "A", k): ka = k
        if kb is None and card.auth(0, "B", k): kb = k
        if ka and kb: break
    P(f"    快掃結果: KeyA={ka.hex().upper() if ka else '----'}  "
      f"KeyB={kb.hex().upper() if kb else '----'}  ({time.time()-t0:.1f}s)")

    # ---- 階梯 2：全字典掃扇區 0（僅在快掃失敗時）----
    if ka is None and kb is None:
        extra = load_dictionary("keys.dic")
        alldict = [bytes.fromhex(k) for k in extra]
        P(f"    快掃失敗，改用全字典 {len(alldict)} 組掃扇區 0（約 1 分鐘）…")
        t0 = time.time()
        for k in alldict:
            if ka is None and card.auth(0, "A", k): ka = k
            if kb is None and card.auth(0, "B", k): kb = k
            if ka and kb: break
        P(f"    全字典結果: KeyA={ka.hex().upper() if ka else '----'}  "
          f"KeyB={kb.hex().upper() if kb else '----'}  ({time.time()-t0:.0f}s)")

    if ka is None and kb is None:
        P("\n[結論] 扇區 0 無任何已知金鑰 —— 金鑰已完全自訂化。")
        P("       無法讀取內容，也無法唯讀判定是否魔術卡。")
        P("       （可確定：不是出廠預設狀態的卡）")
        p.close(); return

    # ---- 讀取（唯讀）----
    P(f"\n[3] 讀取內容（唯讀）…")
    res = {s: {"A": ka if s == 0 else None, "B": kb if s == 0 else None}
           for s in range(card.geometry[0])}
    dump, failed = card.read_card(res)
    ok_blocks = 16 - len(failed or [])
    P(f"    可讀塊數: {ok_blocks}/16（扇區 0）")

    b0 = dump[0:16]
    P(f"\n[4] 魔術卡判定（塊 0 比對）")
    P(f"    塊 0 內容 : {b0.hex(' ').upper()}")
    b0_uid = b0[0:4]
    bcc_ok = (b0[4] == (b0[0] ^ b0[1] ^ b0[2] ^ b0[3]))
    match = (b0_uid == uid)
    P(f"    塊0 UID  : {b0_uid.hex().upper()}")
    P(f"    出場 UID : {uid.hex().upper()}")
    P(f"    BCC 檢查 : {'正確' if bcc_ok else '錯誤（人工構造痕跡）'}")
    if match:
        P("    >>> 塊0 UID = 出場 UID。")
        P("        唯讀無法斷定真偽（真卡與 GEN2 魔術卡唯讀時長一樣）。")
        P("        最終確認需要寫入測試——你說先不要，跳過。")
    else:
        P("    >>> 塊0 UID 與出場 UID 不同 → 【魔術卡】鐵證（真卡不可能不同）")
    mfg = b0[8:16]
    P(f"    製造資料 : {mfg.hex(' ').upper()}")

    P(f"\n[5] 資料塊內容（先前寫入痕跡）")
    any_data = False
    for b in range(16):
        if b % 4 == 3: continue
        d = dump[b*16:(b+1)*16]
        if any(x not in (0x00, 0xFF) for x in d):
            any_data = True
            asc = "".join(chr(c) if 32 <= c < 127 else "." for c in d)
            P(f"    塊 {b:2d} (扇區{b//4:2d}): {d.hex(' ')}  |{asc}|")
    if not any_data:
        P("    （資料塊全為 00/FF —— 乾淨卡）")

    out = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                       f"card_{uid.hex().upper()}.dump")
    with open(out, "wb") as f: f.write(dump)
    P(f"\n[已存] {out}")
    P("（全程唯讀）")
    p.close()

if __name__ == "__main__":
    main()
