# -*- coding: utf-8 -*-
"""
gpu_crypto1.py — Crypto1 GPU 統一介面
自動選擇後端：CUDA 原生 kernel（首選，~8 G keys/s）→ torch（備援，~12 M keys/s）
正確性基準：crypto1.py（CPU 參考實作，逐位元一致）
"""
import time

# ---------------- 後端選擇 ----------------
_BACKEND = None      # ("cuda", CudaCrypto1) 或 ("torch", device_str)

def backend_info():
    """回傳 (後端名稱, 描述)；首次呼叫時初始化"""
    global _BACKEND
    if _BACKEND is not None:
        return _BACKEND
    try:
        from cuda_backend import CudaCrypto1
        g = CudaCrypto1()
        globals()["_CUDA"] = g
        _BACKEND = ("cuda", f"{g.device_name} (SM x{g.sm_count})")
    except Exception:
        import torch
        dev = "cuda" if torch.cuda.is_available() else "cpu"
        _BACKEND = ("torch", dev)
    return _BACKEND

def _cuda():
    backend_info()
    return globals().get("_CUDA")

# ---------------- 統一 API ----------------
def keystream_batch(keys, n_words=2, in_words=None):
    """金鑰批次 -> keystream。keys: list[int]；in_words: 對應輸入字組（None=零輸入）"""
    kind, _ = backend_info()
    if kind == "cuda":
        arr = _cuda().keystream(keys, n_words, in_words)
        return [[int(v) for v in row] for row in arr]
    import gpu_torch_impl
    return gpu_torch_impl.keystream_batch(keys, n_words, in_words)

def verify_keys(keys, target_ks, in_words=None):
    """批次驗證候選金鑰。回傳 (mask list[bool], 命中數)"""
    kind, _ = backend_info()
    if kind == "cuda":
        mask, hits = _cuda().verify(keys, target_ks, in_words)
        return mask, hits
    import gpu_torch_impl
    mask_t = gpu_torch_impl.verify_keys_torch(keys, target_ks, in_words)
    return mask_t, int(sum(mask_t))

def brute_range(start, count, target_ks, in_words=None, max_found=64,
                progress=None, stop_flag=None):
    """區間暴力搜尋 [start, start+count)。分段執行，支援進度與停止。
    回傳 (命中數, 金鑰清單)"""
    kind, _ = backend_info()
    found = []
    if kind == "cuda":
        CHUNK = 2 ** 34          # 每段約 2 秒，兼顧進度回報與取消反應
        done = 0
        k = start
        while k < start + count:
            if stop_flag is not None and stop_flag.is_set():
                break
            n = min(CHUNK, start + count - k)
            nf, fk = _cuda().brute(k, n, target_ks, in_words, max_found)
            for x in fk:
                if len(found) < max_found: found.append(x)
            done += n
            if progress: progress(done, count)
            k += n
        return len(found), found[:max_found]
    # torch 備援：分塊 verify（慢，僅小範圍）
    import gpu_torch_impl
    k = start
    while k < start + count:
        if stop_flag is not None and stop_flag.is_set():
            break
        n = min(2_000_000, start + count - k)
        keys = list(range(k, k + n))
        mask, _ = verify_keys(keys, target_ks, in_words)
        for i, m in enumerate(mask):
            if m and len(found) < max_found: found.append(k + i)
        done = k + n - start
        if progress: progress(done, count)
        k += n
    return len(found), found[:max_found]

# ---------------- 自我驗證 ----------------
KNOWN_KEY = 0xA0B1C2D3E4F5
KNOWN_KS  = [0x03E1B18F, 0xC20EE9CC]

def selftest(quick=True):
    """與 CPU 參考實作對照 + 已知金鑰測試"""
    import crypto1 as ref
    import random
    kind, desc = backend_info()
    print(f"後端: {kind} — {desc}")
    rng = random.Random(7)
    n = 2000 if quick else 20000
    keys = [rng.getrandbits(48) for _ in range(n)]
    ks = keystream_batch(keys, 2)
    bad = 0
    for i in range(n):
        exp = ref.keystream(keys[i], 2)
        if (ks[i][0], ks[i][1]) != (exp[0], exp[1]):
            bad += 1
            if bad <= 3:
                print(f"  不一致 key={keys[i]:012X}")
    print(f"CPU 對照 {n} 筆: {'全部一致 [OK]' if bad == 0 else f'{bad} 筆不一致 [FAIL]'}")
    mask, hits = verify_keys([KNOWN_KEY], KNOWN_KS)
    print(f"已知金鑰測試: {'命中 [OK]' if hits == 1 else '未命中 [FAIL]'}")
    return bad == 0 and hits == 1

def benchmark():
    kind, _ = backend_info()
    if kind == "cuda":
        N = 2 ** 33
        t0 = time.time()
        nf, _ = brute_range(KNOWN_KEY - N // 3, N, KNOWN_KS, max_found=8)
        dt = time.time() - t0
        rate = N / dt
        ok = any(x == KNOWN_KEY for x in [KNOWN_KEY] ) and nf >= 1
        print(f"暴力吞吐量: {rate/1e9:.2f} G keys/s  （2^33 / {dt:.2f}s）")
        print(f"2^48 全空間: {2**48/rate/3600:.1f} 小時")
        return rate
    print("torch 後端不建議做暴力搜尋（僅供候選清單驗證）")
    return 0

if __name__ == "__main__":
    print("=== GPU Crypto1 統一介面 ===")
    ok = selftest(quick=True)
    if ok:
        benchmark()
