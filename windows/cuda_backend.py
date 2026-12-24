# -*- coding: utf-8 -*-
"""
cuda_backend.py — Crypto1 CUDA 原生後端（ctypes 橋接 crypto1_cuda.dll v2）
v2: 支援自訂輸入字組序列（in_words）——真實擷取資料的 keystream 帶有已知明文回授
正確性以 crypto1.py（CPU 參考實作）逐位元驗證。
"""
import ctypes, os
import numpy as np

_here = os.path.dirname(os.path.abspath(__file__))
DLL_PATH = os.path.join(_here, "cuda", "crypto1_cuda.dll")

_u64p = ctypes.POINTER(ctypes.c_uint64)
_u32p = ctypes.POINTER(ctypes.c_uint32)
_u8p  = ctypes.POINTER(ctypes.c_uint8)

class CudaCrypto1:
    def __init__(self, dll_path=DLL_PATH):
        if not os.path.exists(dll_path):
            raise FileNotFoundError(f"找不到 {dll_path}，請先執行 cuda\\build_cuda.bat")
        self.dll = ctypes.CDLL(dll_path)
        self.dll.c1_device_info.argtypes = [ctypes.c_char_p, ctypes.c_int, ctypes.POINTER(ctypes.c_int)]
        self.dll.c1_device_info.restype  = ctypes.c_int
        # v2 簽名: (keys, n, in, n_words, out)
        self.dll.c1_keystream.argtypes   = [_u64p, ctypes.c_int, _u32p, ctypes.c_int, _u32p]
        self.dll.c1_keystream.restype    = ctypes.c_int
        # v2 簽名: (keys, n, in, target, n_words, mask)
        self.dll.c1_verify.argtypes      = [_u64p, ctypes.c_int, _u32p, _u32p, ctypes.c_int, _u8p]
        self.dll.c1_verify.restype       = ctypes.c_int
        # v2 簽名: (start, count, in, target, n_words, found, max_found)
        self.dll.c1_brute.argtypes       = [ctypes.c_uint64, ctypes.c_uint64, _u32p,
                                            _u32p, ctypes.c_int, _u64p, ctypes.c_int]
        self.dll.c1_brute.restype        = ctypes.c_int
        name = ctypes.create_string_buffer(256); sm = ctypes.c_int()
        if self.dll.c1_device_info(name, 256, ctypes.byref(sm)) == 0:
            self.device_name = name.value.decode()
            self.sm_count = sm.value
        else:
            self.device_name, self.sm_count = "?", 0

    @staticmethod
    def _in_ptr(in_words):
        """in_words: list[int] 或 None -> ctypes 指標（None = NULL = 零輸入）"""
        if in_words is None:
            return None
        arr = np.array(in_words, dtype=np.uint32)
        return arr.ctypes.data_as(_u32p)

    # ---------- 批次 keystream ----------
    def keystream(self, keys, n_words=2, in_words=None):
        """keys: list[int] -> np.ndarray (n, n_words) uint32"""
        if in_words is not None and len(in_words) != n_words:
            raise ValueError("in_words 長度必須等於 n_words")
        ka = np.array(keys, dtype=np.uint64)
        out = np.zeros((len(keys), n_words), dtype=np.uint32)
        rc = self.dll.c1_keystream(ka.ctypes.data_as(_u64p), len(keys),
                                   self._in_ptr(in_words), n_words,
                                   out.ctypes.data_as(_u32p))
        if rc != 0: raise RuntimeError(f"c1_keystream 失敗 rc={rc}")
        return out

    # ---------- 批次驗證 ----------
    def verify(self, keys, target_ks, in_words=None):
        """keys: list[int], target_ks: list[int] -> (list[bool], 命中數)"""
        ka = np.array(keys, dtype=np.uint64)
        ta = np.array(target_ks, dtype=np.uint32)
        mask = np.zeros(len(keys), dtype=np.uint8)
        rc = self.dll.c1_verify(ka.ctypes.data_as(_u64p), len(keys),
                                self._in_ptr(in_words),
                                ta.ctypes.data_as(_u32p), len(target_ks),
                                mask.ctypes.data_as(_u8p))
        if rc < 0: raise RuntimeError(f"c1_verify 失敗 rc={rc}")
        return mask.astype(bool), rc

    # ---------- 區間暴力 ----------
    def brute(self, start, count, target_ks, in_words=None, max_found=64):
        """搜尋 [start, start+count)。回傳 (命中數, [金鑰...])"""
        ta = np.array(target_ks, dtype=np.uint32)
        found = np.zeros(max_found, dtype=np.uint64)
        nf = self.dll.c1_brute(ctypes.c_uint64(start), ctypes.c_uint64(count),
                               self._in_ptr(in_words),
                               ta.ctypes.data_as(_u32p), len(target_ks),
                               found.ctypes.data_as(_u64p), max_found)
        if nf < 0: raise RuntimeError(f"c1_brute 失敗 rc={nf}")
        return nf, [int(x) for x in found[:min(nf, max_found)]]

# ---------------- 自我驗證與效能測試 ----------------
if __name__ == "__main__":
    import crypto1 as ref
    import random, time

    print("=== CUDA 後端驗證 v2 ===")
    g = CudaCrypto1()
    print(f"裝置: {g.device_name}  (SM x{g.sm_count})")

    rng = random.Random(4242)

    # 1) 零輸入 keystream 對照（回歸測試）
    keys = [rng.getrandbits(48) for _ in range(10000)]
    ks = g.keystream(keys, 2)                      # in_words=None -> 零輸入
    bad = 0
    for i in range(0, 10000, 500):
        exp = ref.keystream(keys[i], 2)
        if (int(ks[i][0]), int(ks[i][1])) != (exp[0], exp[1]): bad += 1
    print(f"1. 零輸入回歸（20 筆抽樣）: {'[OK]' if bad == 0 else f'{bad} 不一致 [FAIL]'}")

    # 2) 非零輸入 keystream 對照（新功能）
    bad = 0
    for i in range(0, 10000, 250):                 # 40 筆，各自隨機 in_words
        iw = [rng.getrandbits(32) for _ in range(3)]
        exp = ref.keystream_seq(keys[i], iw)
        got = g.keystream([keys[i]], 3, in_words=iw)[0]
        if (int(got[0]), int(got[1]), int(got[2])) != (exp[0], exp[1], exp[2]):
            bad += 1
            print(f"  不一致 key={keys[i]:012X} in={[hex(x) for x in iw]}")
    print(f"2. 非零輸入對照（40 筆 x 3 字組）: {'全部一致 [OK]' if bad == 0 else f'{bad} 不一致 [FAIL]'}")

    # 3) 已知金鑰 + 非零輸入的埋入驗證
    K = 0xA0B1C2D3E4F5
    iw = [0x12345678, 0x9ABCDEF0]
    T = ref.keystream_seq(K, iw)
    keys = [rng.getrandbits(48) for _ in range(100000)]
    pos = rng.randrange(100000); keys[pos] = K
    mask, hits = g.verify(keys, T, in_words=iw)
    found_idx = [i for i in range(len(keys)) if mask[i]]
    print(f"3. 非零輸入埋入驗證: {'[OK] 唯一命中且位置正確' if found_idx == [pos] else '[FAIL] ' + str(found_idx[:5])}")

    # 4) 非零輸入區間搜尋
    off = 3_000_000
    nf, fk = g.brute(K - off, 8_000_000, T, in_words=iw, max_found=8)
    ok = nf >= 1 and fk[0] == K
    print(f"4. 非零輸入區間搜尋 8M: {'[OK]' if ok else '[FAIL] ' + str([hex(x) for x in fk[:3]])}")

    # 5) 吞吐量
    N = 2 ** 31
    t0 = time.time()
    nf, _ = g.brute(0, N, T, in_words=iw, max_found=4)
    dt = time.time() - t0
    print(f"5. 暴力吞吐量: {N/dt/1e9:.2f} G keys/s  （{N:,} / {dt:.2f}s）")
    print(f"   2^48 全空間: {2**48/(N/dt)/3600:.1f} 小時")
