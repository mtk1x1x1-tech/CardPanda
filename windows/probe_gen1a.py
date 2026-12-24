# -*- coding: utf-8 -*-
"""
probe_gen1a.py — GEN1a 魔術卡後門探測（非破壞性）
原理：GEN1a 卡對特殊敲門序列有固定回應；一般卡不會回應
安全：僅發送偵測指令，不寫入任何資料；解鎖狀態斷電即消失
"""
import sys, os, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from pn532 import PN532, PN532Error

PORT = "COM3"

def P(*a): print(*a, flush=True)

def main():
    p = PN532(PORT, 115200)
    try: p.open()
    except PN532Error as e:
        P("連接失敗:", e); return

    P("=" * 64)
    P("GEN1a 魔術卡後門探測（唯讀，不寫入）")
    P("=" * 64)

    # 偵測卡片
    r = p._send([0xD4, 0x4A, 0x01, 0x00], wait=1.0)
    d = p._find(r, 0xD5, 0x4B)
    if not d or len(d) < 4 or d[2] < 1:
        P("偵測不到卡片"); p.close(); return
    body = d[3:]
    uid = body[5:5+body[4]]
    P(f"卡片: {uid.hex().upper()}  SAK=0x{body[3]:02X}")

    # 停止卡片（HALT），後門序列需在 halt 狀態下敲
    p._send([0xD4, 0x46, 0x01], wait=0.3)     # InRelease
    time.sleep(0.1)

    # 後門敲門序列：0x40(期望 0x43 回應) -> 0x43(期望 0xA2 回應)
    # PN532 InCommunicateThru（D4 42 + 資料）送原始幀
    def raw_send(data, wait=0.3):
        r = p._send([0xD4, 0x42] + list(data), wait=wait)
        d2 = p._find(r, 0xD5, 0x43)
        if d2 and len(d2) >= 3:
            return d2[2], d2[3:]      # (status, data)
        return None, None

    steps = [(b"\x40", "expect43"), (b"\x43", "expectA2")]
    P("\n敲門序列: 0x40 -> 0x43 -> 0xA2")
    ok_seq = True
    for data, expect in steps:
        st, resp = raw_send(data)
        P(f"  送 {data.hex(' ').upper():4s} -> 狀態={hex(st) if st is not None else '無回應'}"
          f"{' 資料=' + resp.hex(' ').upper() if resp else ''}")
        if st is None or st != 0x00:
            ok_seq = False
            break
        time.sleep(0.05)

    # 序列中斷的話，重新喚醒卡片讓它回到正常狀態
    if not ok_seq:
        p._send([0xD4, 0x4A, 0x01, 0x00], wait=0.6)
        p._send([0xD4, 0x46, 0x01], wait=0.3)

    P("\n" + "=" * 64)
    if ok_seq:
        P("結果：此卡完成 GEN1a 後門敲門序列 → 是 GEN1a 魔術卡")
        P("     即使金鑰自訂，塊 0 仍可透過後門寫入 → 可當複製目標！")
        P("     （本探測未寫入任何資料；解鎖狀態已隨後續操作/斷電還原）")
    else:
        P("結果：無 GEN1a 後門回應。")
        P("     可能：GEN2/CUID 魔術卡（需寫入測試才能確認）、一般卡、或強化卡。")
        P("     補充：這張卡金鑰全自訂——若你之前用別的工具寫過它，")
        P("     最合理的解釋是它曾被當作複製目標、金鑰被那次寫入改掉了。")
    P("（全程未寫入）")
    p.close()

if __name__ == "__main__":
    main()
