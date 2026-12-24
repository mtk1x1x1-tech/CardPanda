// ============================================================
// crypto1_kernel.cu - Crypto1 key search CUDA kernel
// Reference: crypto1.py (bit-exact port of official crapto1, GPL)
// Build:     build_cuda.bat  (vcvars64 + nvcc -O3 -arch=sm_86)
// Exports:   batch keystream / candidate verification / ranged brute force
//            all support an optional known-input word sequence
// ============================================================
#include <cstdint>
#include <cstdio>
#include <cuda_runtime.h>

#define LF_POLY_ODD  0x29CE5Cu
#define LF_POLY_EVEN 0x870804u
#define FILTER_CONST 0xEC57E80Au
#define MASK24       0xFFFFFFu

// ---------------- device primitives ----------------
__device__ __forceinline__ uint32_t c1_parity32(uint32_t x) {
    x ^= x >> 16;
    x ^= x >> 8;
    x ^= x >> 4;
    return (0x6996u >> (x & 0xF)) & 1u;
}

__device__ __forceinline__ uint32_t c1_filter(uint32_t x) {
    uint32_t f;
    f  = (0xF22C0u >> (x         & 0xF)) & 16u;
    f |= (0x6C9C0u >> (x >>  4u  & 0xF)) &  8u;
    f |= (0x3C8B0u >> (x >>  8u  & 0xF)) &  4u;
    f |= (0x1E458u >> (x >> 12u  & 0xF)) &  2u;
    f |= (0x0D938u >> (x >> 16u  & 0xF)) &  1u;
    return (FILTER_CONST >> f) & 1u;
}

__device__ __forceinline__ void c1_init(uint64_t key, uint32_t &odd, uint32_t &even) {
    odd = even = 0;
    #pragma unroll
    for (int i = 47; i > 0; i -= 2) {
        odd  = (odd  << 1) | (uint32_t)((key >> ((i - 1) ^ 7)) & 1ull);
        even = (even << 1) | (uint32_t)((key >> (i ^ 7)) & 1ull);
    }
    odd  &= MASK24;
    even &= MASK24;
}

// one cipher step: returns keystream bit, updates odd/even in place
__device__ __forceinline__ uint32_t c1_bit(uint32_t &odd, uint32_t &even,
                                           uint32_t in_bit, uint32_t is_enc) {
    uint32_t ret = c1_filter(odd);
    uint32_t feedin = ret & is_enc;
    feedin ^= in_bit;
    feedin ^= odd  & LF_POLY_ODD;
    feedin ^= even & LF_POLY_EVEN;
    even = ((even << 1) | c1_parity32(feedin)) & MASK24;
    uint32_t t = odd; odd = even; even = t;   // swap
    return ret;
}

// one 32-bit keystream word; input word feeds back into the LFSR
__device__ __forceinline__ uint32_t c1_word(uint32_t &odd, uint32_t &even,
                                            uint32_t in_word, uint32_t is_enc) {
    uint32_t word = 0;
    #pragma unroll
    for (int i = 0; i < 32; i++) {
        uint32_t b = c1_bit(odd, even, (in_word >> (i ^ 24)) & 1u, is_enc);
        word |= b << (i ^ 24);
    }
    return word;
}

// ---------------- kernel 1: batch keystream ----------------
__global__ void ks_kernel(const uint64_t* __restrict__ keys, int n_keys,
                          const uint32_t* __restrict__ in_words, int n_words,
                          uint32_t* __restrict__ out) {
    int idx = blockIdx.x * blockDim.x + threadIdx.x;
    if (idx >= n_keys) return;
    uint32_t odd, even;
    c1_init(keys[idx], odd, even);
    uint32_t* dst = out + (size_t)idx * n_words;
    for (int w = 0; w < n_words; w++) {
        uint32_t iw = in_words ? in_words[w] : 0u;
        dst[w] = c1_word(odd, even, iw, 0u);
    }
}

// ---------------- kernel 2: batch verify (early exit) ----------------
__global__ void verify_kernel(const uint64_t* __restrict__ keys, int n_keys,
                              const uint32_t* __restrict__ in_words,
                              const uint32_t* __restrict__ target, int n_words,
                              uint8_t* __restrict__ mask) {
    int idx = blockIdx.x * blockDim.x + threadIdx.x;
    if (idx >= n_keys) return;
    uint32_t odd, even;
    c1_init(keys[idx], odd, even);
    for (int w = 0; w < n_words; w++) {
        uint32_t iw = in_words ? in_words[w] : 0u;
        uint32_t word = c1_word(odd, even, iw, 0u);
        if (word != target[w]) { mask[idx] = 0; return; }
    }
    mask[idx] = 1;
}

// ---------------- kernel 3: ranged brute force (grid-stride + early exit) ----------------
__global__ void brute_kernel(uint64_t start, uint64_t count,
                             const uint32_t* __restrict__ in_words,
                             const uint32_t* __restrict__ target, int n_words,
                             uint64_t* __restrict__ found, int* __restrict__ n_found,
                             int max_found) {
    uint64_t gid = (uint64_t)blockIdx.x * blockDim.x + threadIdx.x;
    uint64_t stride = (uint64_t)gridDim.x * blockDim.x;
    for (uint64_t k = gid; k < count; k += stride) {
        uint64_t key = start + k;
        uint32_t odd, even;
        c1_init(key, odd, even);
        bool ok = true;
        for (int w = 0; w < n_words; w++) {
            uint32_t iw = in_words ? in_words[w] : 0u;
            uint32_t word = c1_word(odd, even, iw, 0u);
            if (word != target[w]) { ok = false; break; }
        }
        if (ok) {
            int pos = atomicAdd(n_found, 1);
            if (pos < max_found) found[pos] = key;
        }
    }
}

// ---------------- error helper ----------------
static bool chk(cudaError_t e) {
    if (e != cudaSuccess) { printf("CUDA error: %s\n", cudaGetErrorString(e)); return false; }
    return true;
}

// ---------------- C ABI exports ----------------
#define EXPORT extern "C" __declspec(dllexport)

// device info: name into buf, SM count out
EXPORT int c1_device_info(char* buf, int buf_len, int* sm_count) {
    cudaDeviceProp prop;
    if (!chk(cudaGetDeviceProperties(&prop, 0))) return -1;
    snprintf(buf, buf_len, "%s", prop.name);
    *sm_count = prop.multiProcessorCount;
    return 0;
}

// batch keystream: keys[n] -> out[n * n_words]; h_in may be NULL (zero input)
EXPORT int c1_keystream(const uint64_t* h_keys, int n,
                        const uint32_t* h_in, int n_words, uint32_t* h_out) {
    uint64_t* d_keys = nullptr; uint32_t* d_in = nullptr; uint32_t* d_out = nullptr;
    size_t kb = (size_t)n * sizeof(uint64_t), ob = (size_t)n * n_words * sizeof(uint32_t);
    if (!chk(cudaMalloc(&d_keys, kb))) return -1;
    if (!chk(cudaMalloc(&d_out, ob)))  return -1;
    if (!chk(cudaMemcpy(d_keys, h_keys, kb, cudaMemcpyHostToDevice))) return -1;
    if (h_in) {
        if (!chk(cudaMalloc(&d_in, (size_t)n_words * sizeof(uint32_t)))) return -1;
        if (!chk(cudaMemcpy(d_in, h_in, (size_t)n_words * sizeof(uint32_t), cudaMemcpyHostToDevice))) return -1;
    }
    int threads = 256, blocks = (n + threads - 1) / threads;
    ks_kernel<<<blocks, threads>>>(d_keys, n, d_in, n_words, d_out);
    if (!chk(cudaGetLastError())) return -1;
    if (!chk(cudaDeviceSynchronize())) return -1;
    if (!chk(cudaMemcpy(h_out, d_out, ob, cudaMemcpyDeviceToHost))) return -1;
    cudaFree(d_keys); if (d_in) cudaFree(d_in); cudaFree(d_out);
    return 0;
}

// batch verify: returns number of matches, mask[n] = 0/1; h_in may be NULL
EXPORT int c1_verify(const uint64_t* h_keys, int n, const uint32_t* h_in,
                     const uint32_t* h_target, int n_words, uint8_t* h_mask) {
    uint64_t* d_keys = nullptr; uint32_t* d_in = nullptr;
    uint32_t* d_t = nullptr; uint8_t* d_mask = nullptr;
    if (!chk(cudaMalloc(&d_keys, (size_t)n * sizeof(uint64_t)))) return -1;
    if (!chk(cudaMalloc(&d_t, (size_t)n_words * sizeof(uint32_t)))) return -1;
    if (!chk(cudaMalloc(&d_mask, (size_t)n))) return -1;
    if (!chk(cudaMemcpy(d_keys, h_keys, (size_t)n * sizeof(uint64_t), cudaMemcpyHostToDevice))) return -1;
    if (!chk(cudaMemcpy(d_t, h_target, (size_t)n_words * sizeof(uint32_t), cudaMemcpyHostToDevice))) return -1;
    if (h_in) {
        if (!chk(cudaMalloc(&d_in, (size_t)n_words * sizeof(uint32_t)))) return -1;
        if (!chk(cudaMemcpy(d_in, h_in, (size_t)n_words * sizeof(uint32_t), cudaMemcpyHostToDevice))) return -1;
    }
    int threads = 256, blocks = (n + threads - 1) / threads;
    verify_kernel<<<blocks, threads>>>(d_keys, n, d_in, d_t, n_words, d_mask);
    if (!chk(cudaGetLastError())) return -1;
    if (!chk(cudaDeviceSynchronize())) return -1;
    if (!chk(cudaMemcpy(h_mask, d_mask, (size_t)n, cudaMemcpyDeviceToHost))) return -1;
    int hits = 0; for (int i = 0; i < n; i++) hits += h_mask[i];
    cudaFree(d_keys); if (d_in) cudaFree(d_in); cudaFree(d_t); cudaFree(d_mask);
    return hits;
}

// ranged brute force over [start, start+count): returns hit count; h_in may be NULL
EXPORT int c1_brute(uint64_t start, uint64_t count, const uint32_t* h_in,
                    const uint32_t* h_target, int n_words,
                    uint64_t* h_found, int max_found) {
    uint32_t* d_in = nullptr; uint32_t* d_t = nullptr;
    uint64_t* d_found = nullptr; int* d_nf = nullptr;
    if (!chk(cudaMalloc(&d_t, (size_t)n_words * sizeof(uint32_t)))) return -1;
    if (!chk(cudaMalloc(&d_found, (size_t)max_found * sizeof(uint64_t)))) return -1;
    if (!chk(cudaMalloc(&d_nf, sizeof(int)))) return -1;
    if (!chk(cudaMemset(d_nf, 0, sizeof(int)))) return -1;
    if (!chk(cudaMemcpy(d_t, h_target, (size_t)n_words * sizeof(uint32_t), cudaMemcpyHostToDevice))) return -1;
    if (h_in) {
        if (!chk(cudaMalloc(&d_in, (size_t)n_words * sizeof(uint32_t)))) return -1;
        if (!chk(cudaMemcpy(d_in, h_in, (size_t)n_words * sizeof(uint32_t), cudaMemcpyHostToDevice))) return -1;
    }
    int threads = 256;
    uint64_t want = (count + threads - 1) / threads;
    int blocks = (int)(want > 65535u ? 65535u : want);
    if (blocks < 1) blocks = 1;
    brute_kernel<<<blocks, threads>>>(start, count, d_in, d_t, n_words, d_found, d_nf, max_found);
    if (!chk(cudaGetLastError())) return -1;
    if (!chk(cudaDeviceSynchronize())) return -1;
    int nf = 0;
    if (!chk(cudaMemcpy(&nf, d_nf, sizeof(int), cudaMemcpyDeviceToHost))) return -1;
    int copy = nf < max_found ? nf : max_found;
    if (copy > 0 && !chk(cudaMemcpy(h_found, d_found, (size_t)copy * sizeof(uint64_t), cudaMemcpyDeviceToHost))) return -1;
    if (d_in) cudaFree(d_in); cudaFree(d_t); cudaFree(d_found); cudaFree(d_nf);
    return nf;
}
