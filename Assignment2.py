# ElGamal signature assignment
# Eoghan Sullivan 23338123

import hashlib
import os
import secrets

p = int(
    "b59dd795 68817b4b 9f678982 2d22594f 376e6a9a bc024184 6de426e5 dd8f6edd"
    "ef00b465 f38f509b 2b183510 64704fe7 5f012fa3 46c5e2c4 42d7c99e ac79b2bc"
    "8a202c98 327b9681 6cb80426 98ed3734 643c4c05 164e739c b72fba24 f6156b6f"
    "47a7300e f778c378 ea301e11 41a6b25d 48f19242 68c62ee8 dd313474 5cdf7323"
    .replace(" ", ""),
    16,

)

g = int(

    "44ec9d52 c8f9189e 49cd7c70 253c2eb3 154dd4f0 8467a64a 0267c9de fe4119f2"
    "e373388c fa350a4e 66e432d6 38ccdc58 eb703e31 d4c84e50 398f9f91 677e8864"
    "1a2d2f61 57e2f4ec 538088dc f5940b05 3c622e53 bab0b4e8 4b1465f5 738f5496"
    "64bd7430 961d3e5a 2e7bceb6 2418db74 7386a58f f267a993 9833beef b7a6fd68"
    .replace(" ", ""),
    16,
)


# Extended Euclidean algorithm
def extended_gcd(a, b):
    r0, r1 = a, b
    s0, s1 = 1, 0
    t0, t1 = 0, 1
    while r1 != 0:
        quot = r0 // r1
        r0, r1 = r1, r0 - quot * r1
        s0, s1 = s1, s0 - quot * s1
        t0, t1 = t1, t0 - quot * t1
    return r0, s0, t0


# Modular inverse algorithm
def mod_inverse(a, m):
    gcd, u, _ = extended_gcd(a % m, m)
    if gcd != 1:
        raise ValueError("no inverse: a and m are not coprime")
    return u % m



# SHA-256 conversion
def hash_int(data):
    return int.from_bytes(hashlib.sha256(data).digest(), "big")

# Key generation
def generate_keys():
    x = 1 + secrets.randbelow(p - 2)  # 1 <= x <= p-2
    y = pow(g, x, p)
    assert 0 < x < p - 1 and 0 < y < p
    return x, y



def sign(data, x): # Signature generation function
    n = p - 1
    h = hash_int(data)
    while True:
        k = 2 + secrets.randbelow(p - 3)  # 2 <= k <= p-2
        if extended_gcd(k, n)[0] != 1:
            continue
        r = pow(g, k, p)
        k_inv = mod_inverse(k, n)
        s = (((h - x * r) % n) * k_inv) % n
        if s == 0:
            continue
        return r, s

def verify(data, y, r, s): # Signature verification
    if not (0 < r < p and 0 < s < p - 1):
        return False
    h = hash_int(data)
    left = pow(g, h, p)
    right = (pow(y, r, p) * pow(r, s, p)) % p
    return left == right




# Hexadecimal output
def write_hex(path, value):
    with open(path, "w", newline="") as f:
        f.write(format(value, "x"))



# Main
def main():
    here = os.path.dirname(os.path.abspath(__file__))
    with open(os.path.abspath(__file__), "rb") as f:  # Binary file reading
        code = f.read()

    x, y = generate_keys()
    r, s = sign(code, x)
    del x  # secret key not needed again

    assert verify(code, y, r, s), "signature failed to verify"
    write_hex(os.path.join(here, "y.txt"), y)
    write_hex(os.path.join(here, "r.txt"), r)
    write_hex(os.path.join(here, "s.txt"), s)
    print("Signature verified. y.txt, r.txt and s.txt written.")

if __name__ == "__main__":
    main()