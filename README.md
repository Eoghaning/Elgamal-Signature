# ElGamal Digital Signature

Python 3 implementation of the ElGamal signature scheme (CSC1100, Assignment 2). The program signs its own source file with SHA-256 and writes the key and signature to disk.

## How it works

- **Parameters:** Fixed 1024-bit prime `p` and generator `g`.
- **Key generation:** Secret key `x` is chosen at random from `1 ≤ x ≤ p−2` using `secrets`. The public key is `y = g^x mod p`.
- **Signing:**
  - Pick a random `k` with `2 ≤ k ≤ p−2` and `gcd(k, p−1) = 1`.
  - Compute `r = g^k mod p`.
  - Compute `s = (H(m) − x·r) · k⁻¹ mod (p−1)`, retrying if `s = 0`.
- **Hashing:** `H(m)` is the SHA-256 digest of the file's raw bytes, read as a big-endian integer.
- **Inverse:** `k⁻¹ mod (p−1)` comes from a hand-written extended Euclidean algorithm. No library GCD or inverse is used.
- **Verification:** Accepts if `0 < r < p`, `0 < s < p−1` and `g^H(m) ≡ y^r · r^s (mod p)`.

## Usage

```powershell
py Assignment2.py
```

This reads `Assignment2.py` in binary mode, signs it, verifies the result, and writes `y.txt`, `r.txt` and `s.txt` (single-line hex, no `0x` prefix) next to the script.

## Notes

Each run generates a new random key and signature, so `y.txt`, `r.txt` and `s.txt` must always be kept together as one set.

Editing `Assignment2.py` after a run invalidates the signature. Re-run the script after any change.