"""
Educational Crypto Learning Lab: RSA, ECC and ML-KEM.

RSA and ECC use tiny, insecure parameters to make the mathematics visible.
They are demonstrations only, never use them to protect real data.

For a REAL ML-KEM demonstration, install:
    python -m pip install liboqs-python

Then run:
    python crypto_learning_lab.py
"""

# ---------- RSA: tiny teaching example ----------

def egcd(a, b):
    if b == 0:
        return a, 1, 0
    g, x, y = egcd(b, a % b)
    return g, y, x - (a // b) * y

def inverse(a, modulus):
    g, x, _ = egcd(a, modulus)
    if g != 1:
        raise ValueError("No modular inverse")
    return x % modulus

def rsa_demo():
    print("\n" + "=" * 58)
    print("1) RSA — tiny prime-number example (NOT SECURE)")
    p, q = 61, 53
    n = p * q
    phi = (p - 1) * (q - 1)
    e = 17
    d = inverse(e, phi)
    message = 65
    encrypted = pow(message, e, n)
    decrypted = pow(encrypted, d, n)
    print(f"p={p}, q={q}")
    print(f"n = p*q = {n}")
    print(f"phi(n) = {phi}")
    print(f"Public key  = (e={e}, n={n})")
    print(f"Private key = (d={d}, n={n})")
    print(f"Message: {message}")
    print(f"Encrypted: {encrypted}")
    print(f"Decrypted: {decrypted}")
    print("Success:", decrypted == message)
    print("Idea: multiplying primes is easy; factoring huge products is hard.")
    print("This is textbook RSA without secure padding.")

# ---------- ECC: tiny curve example ----------

FIELD = 17
CURVE_A = 2
GENERATOR = (5, 1)  # y^2 = x^3 + 2x + 2 (mod 17)

def point_add(left, right):
    if left is None:
        return right
    if right is None:
        return left
    x1, y1 = left
    x2, y2 = right
    if x1 == x2 and (y1 + y2) % FIELD == 0:
        return None
    if left == right:
        slope = ((3*x1*x1 + CURVE_A) * pow(2*y1, -1, FIELD)) % FIELD
    else:
        slope = ((y2-y1) * pow(x2-x1, -1, FIELD)) % FIELD
    x3 = (slope*slope - x1 - x2) % FIELD
    y3 = (slope*(x1-x3) - y1) % FIELD
    return (x3, y3)

def multiply_point(k, point):
    result = None
    addend = point
    while k:
        if k & 1:
            result = point_add(result, addend)
        addend = point_add(addend, addend)
        k >>= 1
    return result

def ecc_demo():
    print("\n" + "=" * 58)
    print("2) ECC — tiny elliptic-curve example (NOT SECURE)")
    print("Curve: y^2 = x^3 + 2x + 2 (mod 17)")
    a, b = 5, 7
    A = multiply_point(a, GENERATOR)
    B = multiply_point(b, GENERATOR)
    alice_secret = multiply_point(a, B)
    bob_secret = multiply_point(b, A)
    print("Generator G:", GENERATOR)
    print("Alice private number:", a, "| public point:", A)
    print("Bob private number:  ", b, "| public point:", B)
    print("Alice computes a*B:", alice_secret)
    print("Bob computes b*A:  ", bob_secret)
    print("Same shared point:", alice_secret == bob_secret)
    print("Idea: both reach the same point without sending their private numbers.")

# ---------- ML-KEM: real PQC, if liboqs is installed ----------

def mlkem_demo():
    print("\n" + "=" * 58)
    print("3) ML-KEM — post-quantum key encapsulation")
    try:
        import oqs
    except ImportError:
        print("Real ML-KEM demo needs the optional liboqs binding.")
        print("Install with: python -m pip install liboqs-python")
        print("Then run this file again.")
        print("Concept: Bob creates keys; Alice encapsulates a secret;")
        print("Bob decapsulates the package; both obtain the same secret.")
        return

    enabled = oqs.get_enabled_kem_mechanisms()
    name = next((n for n in ("ML-KEM-768", "ML-KEM-512", "ML-KEM-1024")
                 if n in enabled), None)
    if name is None:
        print("This liboqs build does not expose standardized ML-KEM.")
        print("Available KEMs:", ", ".join(enabled[:15]))
        return

    print("Algorithm:", name)
    with oqs.KeyEncapsulation(name) as bob:
        public_key = bob.generate_keypair()
        with oqs.KeyEncapsulation(name) as alice:
            encapsulation, alice_secret = alice.encap_secret(public_key)
        bob_secret = bob.decap_secret(encapsulation)

    print("Bob public key bytes:", len(public_key))
    print("Encapsulation bytes:", len(encapsulation))
    print("Shared secret bytes:", len(alice_secret))
    print("Alice and Bob got the same secret:", alice_secret == bob_secret)
    print("Shared secret (hex):", alice_secret.hex())
    print("In practice, a KDF derives an AES-GCM key from this secret.")

if __name__ == "__main__":
    print("CRYPTO LEARNING LAB — educational examples")
    print("RSA and ECC parameters here are deliberately tiny and insecure.")
    rsa_demo()
    ecc_demo()
    mlkem_demo()
    print("\nLab complete.")
