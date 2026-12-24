# -*- coding: utf-8 -*-
"""
gpu_torch_impl.py — Crypto1 torch 批次實作（gpu_crypto1 的備援後端）
CUDA DLL 無法使用時啟用；速度約 12 M keys/s（eager 模式）
"""
import torch

DEVICE = "cuda" if torch.cuda.is_available() else "cpu"

LF_POLY_ODD  = 0x29CE5C
LF_POLY_EVEN = 0x870804
FILTER_CONST = 0xEC57E80A
MASK24 = 0xFFFFFF

_T = {}
def _init(device):
    if _T.get("dev") != device:
        _T["dev"] = device
        for name, val in [("F1", 0xF22C0), ("F2", 0x6C9C0), ("F3", 0x3C8B0),
                          ("F4", 0x1E458), ("F5", 0x0D938),
                          ("FC", FILTER_CONST), ("PO", LF_POLY_ODD),
                          ("PE", LF_POLY_EVEN), ("PAR", 0x6996)]:
            _T[name] = torch.tensor(val, dtype=torch.int64, device=device)

def parity_t(x):
    _init(x.device)
    x = x ^ (x >> 16)
    x = x ^ (x >> 8)
    x = x ^ (x >> 4)
    return torch.bitwise_right_shift(_T["PAR"], x & 0xF) & 1

def filter_t(x):
    _init(x.device)
    f  = torch.bitwise_right_shift(_T["F1"], x & 0xF) & 16
    f |= torch.bitwise_right_shift(_T["F2"], (x >> 4) & 0xF) & 8
    f |= torch.bitwise_right_shift(_T["F3"], (x >> 8) & 0xF) & 4
    f |= torch.bitwise_right_shift(_T["F4"], (x >> 12) & 0xF) & 2
    f |= torch.bitwise_right_shift(_T["F5"], (x >> 16) & 0xF) & 1
    return torch.bitwise_right_shift(_T["FC"], f) & 1

def create_batch(keys):
    odd = torch.zeros_like(keys)
    even = torch.zeros_like(keys)
    for i in range(47, 0, -2):
        odd  = (odd << 1) | ((keys >> ((i - 1) ^ 7)) & 1)
        even = (even << 1) | ((keys >> (i ^ 7)) & 1)
    return odd & MASK24, even & MASK24

def keystream_batch(keys, n_words=2, in_words=None):
    """keys: list[int] -> list[list[int]]；in_words: 對應輸入字組（None=零輸入）"""
    kt = torch.tensor(keys, dtype=torch.int64, device=DEVICE)
    odd, even = create_batch(kt)
    out = torch.zeros((kt.shape[0], n_words), dtype=torch.int64, device=kt.device)
    if in_words is None:
        in_words = [0] * n_words
    for w in range(n_words):
        iw = int(in_words[w]) & 0xFFFFFFFF
        word = torch.zeros_like(kt)
        for i in range(32):
            ret = filter_t(odd)
            feedin = (odd & LF_POLY_ODD) ^ (even & LF_POLY_EVEN)
            feedin ^= (iw >> ((i ^ 24) & 31)) & 1
            even = (((even << 1) | parity_t(feedin)) & MASK24)
            odd, even = even, odd
            word = word | (ret << (i ^ 24))
        out[:, w] = word
    return out.cpu().numpy().tolist()

def verify_keys_torch(keys, target_ks, in_words=None):
    """keys: list[int], target_ks: list[int] -> list[bool]"""
    kt = torch.tensor(keys, dtype=torch.int64, device=DEVICE)
    tgt = torch.tensor(target_ks, dtype=torch.int64, device=DEVICE)
    odd, even = create_batch(kt)
    if in_words is None:
        in_words = [0] * len(target_ks)
    ok = torch.ones_like(kt, dtype=torch.bool)
    for w in range(len(target_ks)):
        iw = int(in_words[w]) & 0xFFFFFFFF
        word = torch.zeros_like(kt)
        for i in range(32):
            ret = filter_t(odd)
            feedin = (odd & LF_POLY_ODD) ^ (even & LF_POLY_EVEN)
            feedin ^= (iw >> ((i ^ 24) & 31)) & 1
            even = (((even << 1) | parity_t(feedin)) & MASK24)
            odd, even = even, odd
            word = word | (ret << (i ^ 24))
        ok &= (word == tgt[w])
    return ok.cpu().tolist()
