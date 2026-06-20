# Weak Satoshi Era Mining Key Generator (2009-2012) — ARCHIVED

## ⚠️ Project Status: ARCHIVED — Vulnerability Does Not Exist

This project attempted to scan for Bitcoin private keys generated with weak entropy on Windows systems between 2009-2012. After thorough verification, we concluded that **the assumed vulnerability does not exist in practice**.

## Background

The original scanner (by [ethicbrudhack](https://github.com/ethicbrudhack/Weak-Satoshi-Era-Mining-Key-Generator-2009-2012-2009-2012-)) was based on a 2012 Bitcointalk post by Sergio Demian Lerner:

> "Possible new vulnerability: poor entropy in Windows generated keypairs"
> — https://bitcointalk.org/index.php?topic=113496.msg1228101

The theory: Bitcoin Windows client's `RandAddSeedPerfmon()` could fail silently (QueryPerformanceCounter alignment issues, RegQueryValueExA buffer overflow), leaving only `RAND_Screen()` as entropy source.

## Why It Doesn't Work

**Mike Hearn's response in the same thread**:

> "OpenSSL automatically uses Microsoft's secure random data sources, making the util.cpp pool code unnecessary."

OpenSSL has its own entropy collection via Microsoft CryptoAPI. Even if Bitcoin client's additional entropy sources fail, OpenSSL still generates cryptographically secure random numbers. The `RandAddSeedPerfmon()` was redundant.

## What We Verified

| Component | Status |
|-----------|--------|
| CUDA PRNG (SSLeay) | ✅ Matches real OpenSSL (LD_PRELOAD verified) |
| SHA1 | ✅ Fixed multi-block length encoding |
| SHA256 | ✅ Fixed `__constant__` → `static const` + `__noinline__` |
| RIPEMD160 | ✅ Fixed round functions (left/right line) |
| secp256k1 | ✅ Correct |
| Binary search | ✅ Fixed direction |
| E2E test | ✅ 1000/1000 test addresses found |
| Real address scan | ❌ 0 found (2009: 32K, 2010: 54K, 2012: 33K addresses) |

## Scan Results

- **2009**: 32,076 addresses scanned, ~30 billion seeds, **0 found**
- **2010**: 54,268 addresses scanned, ~51 billion seeds, **0 found**
- **2012**: 33,394 addresses scanned, ~44 billion seeds, **0 found**

## Technical Details

### GPU Scanner (CUDA)
- Full OpenSSL SSLeay PRNG reimplementation in CUDA
- SHA1, SHA256, RIPEMD160, secp256k1 all implemented from scratch
- ~1.75 M seeds/sec on RTX 3070 Mobile
- Supports both uncompressed and compressed addresses

### CPU Scanner
- Uses real OpenSSL via LD_PRELOAD injection
- Verified to produce identical output to CUDA implementation
- ~0.04 M seeds/sec

### Key Files
- `gpu/weak_scanner_cuda.cu` — CUDA GPU scanner (~1139 lines)
- `gpu/compile.bat` — One-click compile script
- `cpu/ssleay_rand_compat.c` — SSLeay PRNG compatibility library
- `cpu/weak_scanner_historical_bilingual.cpp` — Original CPU scanner (unmodified)

## References

- Sergio Demian Lerner's post: https://bitcointalk.org/index.php?topic=113496.msg1228101
- Satoshi's OS discussion: https://bitcoin.stackexchange.com/questions/124794
- Original repo: https://github.com/ethicbrudhack/Weak-Satoshi-Era-Mining-Key-Generator-2009-2012-2009-2012-

## Donation

If this research was useful to you:
BTC: `bc1qsazfanyzwgsd68wns0zaxs4cv6vs7mwc5fnjym`

## License

MIT
