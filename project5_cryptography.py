"""
=============================================================
  PROJECT 1: Cryptography Algorithms Implementation
  Tools: Python stdlib (hashlib, hmac, secrets, struct)
  Covers: AES-like XOR cipher, RSA key gen, SHA-256/SHA-512
=============================================================
"""

import hashlib
import hmac
import secrets
import struct
import base64
import json
import time
from math import gcd


# ─────────────────────────────────────────────
#  SECTION 1: SHA Hashing
# ─────────────────────────────────────────────

class SHADemo:
    """Demonstrates SHA-256 and SHA-512 hashing."""

    @staticmethod
    def sha256(data: str) -> str:
        return hashlib.sha256(data.encode()).hexdigest()

    @staticmethod
    def sha512(data: str) -> str:
        return hashlib.sha512(data.encode()).hexdigest()

    @staticmethod
    def hmac_sha256(key: str, message: str) -> str:
        """HMAC-SHA256 for message authentication."""
        return hmac.new(key.encode(), message.encode(), hashlib.sha256).hexdigest()

    @staticmethod
    def demonstrate():
        print("\n" + "=" * 60)
        print("  SHA HASHING DEMO")
        print("=" * 60)

        msg = "Hello, Cybersecurity World!"
        print(f"\nOriginal message : {msg}")
        print(f"SHA-256          : {SHADemo.sha256(msg)}")
        print(f"SHA-512          : {SHADemo.sha512(msg)}")

        key = "supersecretkey"
        print(f"\nHMAC-SHA256 (key='{key}')")
        print(f"  Tag : {SHADemo.hmac_sha256(key, msg)}")

        # Show avalanche effect
        msg2 = "Hello, Cybersecurity World?"   # one char different
        print(f"\n--- Avalanche Effect ---")
        print(f"Msg1 SHA256: {SHADemo.sha256(msg)}")
        print(f"Msg2 SHA256: {SHADemo.sha256(msg2)}")
        print("(One character difference → completely different hash)")


# ─────────────────────────────────────────────
#  SECTION 2: Simple XOR Stream Cipher (AES concept demo)
# ─────────────────────────────────────────────

class XORCipher:
    """
    Educational XOR stream cipher that illustrates symmetric
    encryption concepts (key expansion, IV, block structure).
    For a production app use Python's 'cryptography' package
    with AES-GCM.
    """

    BLOCK_SIZE = 16  # bytes (same as AES)

    def __init__(self, key: str):
        # Derive a 32-byte key via SHA-256 (key schedule concept)
        self.key_bytes = hashlib.sha256(key.encode()).digest()

    def _keystream(self, iv: bytes, length: int) -> bytes:
        """Generate keystream by repeatedly hashing IV+counter."""
        stream = b""
        counter = 0
        while len(stream) < length:
            block = hashlib.sha256(iv + struct.pack(">Q", counter) + self.key_bytes).digest()
            stream += block
            counter += 1
        return stream[:length]

    def encrypt(self, plaintext: str) -> dict:
        iv = secrets.token_bytes(16)
        pt_bytes = plaintext.encode("utf-8")
        ks = self._keystream(iv, len(pt_bytes))
        ct = bytes(a ^ b for a, b in zip(pt_bytes, ks))
        # Add HMAC tag for integrity (authenticated encryption)
        tag = hmac.new(self.key_bytes, iv + ct, hashlib.sha256).digest()
        return {
            "iv":         base64.b64encode(iv).decode(),
            "ciphertext": base64.b64encode(ct).decode(),
            "tag":        base64.b64encode(tag).decode(),
        }

    def decrypt(self, payload: dict) -> str:
        iv = base64.b64decode(payload["iv"])
        ct = base64.b64decode(payload["ciphertext"])
        tag = base64.b64decode(payload["tag"])
        # Verify integrity first
        expected = hmac.new(self.key_bytes, iv + ct, hashlib.sha256).digest()
        if not hmac.compare_digest(tag, expected):
            raise ValueError("❌ Integrity check FAILED — ciphertext tampered!")
        ks = self._keystream(iv, len(ct))
        pt = bytes(a ^ b for a, b in zip(ct, ks))
        return pt.decode("utf-8")

    @staticmethod
    def demonstrate():
        print("\n" + "=" * 60)
        print("  SYMMETRIC ENCRYPTION DEMO  (XOR Stream Cipher + HMAC)")
        print("=" * 60)

        key = "MySecretKey123"
        cipher = XORCipher(key)

        plaintext = "Sensitive data: user=admin pass=P@ssw0rd"
        print(f"\nPlaintext  : {plaintext}")

        payload = cipher.encrypt(plaintext)
        print(f"\nEncrypted payload:")
        print(f"  IV         : {payload['iv']}")
        print(f"  Ciphertext : {payload['ciphertext']}")
        print(f"  HMAC tag   : {payload['tag']}")

        recovered = cipher.decrypt(payload)
        print(f"\nDecrypted  : {recovered}")
        print(f"Match      : {recovered == plaintext} ✓")

        # Tampering demo
        print("\n--- Tampering Detection ---")
        bad_payload = dict(payload)
        ct_bytes = bytearray(base64.b64decode(bad_payload["ciphertext"]))
        ct_bytes[0] ^= 0xFF   # flip bits in first byte
        bad_payload["ciphertext"] = base64.b64encode(bytes(ct_bytes)).decode()
        try:
            cipher.decrypt(bad_payload)
        except ValueError as e:
            print(f"Tampered ciphertext: {e}")


# ─────────────────────────────────────────────
#  SECTION 3: RSA Implementation (from scratch)
# ─────────────────────────────────────────────

class RSA:
    """
    Minimal RSA implementation for educational purposes.
    Uses small primes for speed — real RSA uses 2048-bit+ primes.
    """

    @staticmethod
    def _is_prime(n: int) -> bool:
        if n < 2: return False
        if n == 2: return True
        if n % 2 == 0: return False
        for i in range(3, int(n**0.5) + 1, 2):
            if n % i == 0: return False
        return True

    @staticmethod
    def _mod_inverse(e: int, phi: int) -> int:
        """Extended Euclidean Algorithm."""
        old_r, r = e, phi
        old_s, s = 1, 0
        while r != 0:
            q = old_r // r
            old_r, r = r, old_r - q * r
            old_s, s = s, old_s - q * s
        return old_s % phi

    @classmethod
    def generate_keypair(cls, bits: int = 10):
        """Generate RSA key pair using small primes (demo only)."""
        # Find two distinct primes
        primes = [p for p in range(50, 200) if cls._is_prime(p)]
        p = secrets.choice(primes)
        q = secrets.choice([x for x in primes if x != p])

        n = p * q
        phi = (p - 1) * (q - 1)

        # Choose e: 1 < e < phi, gcd(e, phi) = 1
        e = 65537 if gcd(65537, phi) == 1 else None
        if e is None:
            for candidate in range(3, phi, 2):
                if gcd(candidate, phi) == 1:
                    e = candidate
                    break

        d = cls._mod_inverse(e, phi)
        return {"public": (e, n), "private": (d, n), "p": p, "q": q}

    @staticmethod
    def encrypt(message: int, public_key: tuple) -> int:
        e, n = public_key
        return pow(message, e, n)

    @staticmethod
    def decrypt(ciphertext: int, private_key: tuple) -> int:
        d, n = private_key
        return pow(ciphertext, d, n)

    @classmethod
    def demonstrate(cls):
        print("\n" + "=" * 60)
        print("  RSA ENCRYPTION DEMO")
        print("=" * 60)

        keys = cls.generate_keypair()
        pub, priv = keys["public"], keys["private"]
        print(f"\nGenerated primes  p={keys['p']}, q={keys['q']}")
        print(f"Modulus n         = {pub[1]}")
        print(f"Public key  (e,n) = {pub}")
        print(f"Private key (d,n) = {priv}")

        # Encrypt a small integer (RSA operates on numbers)
        message = 42
        ct = cls.encrypt(message, pub)
        pt = cls.decrypt(ct, priv)

        print(f"\nOriginal message  : {message}")
        print(f"Encrypted (ct)    : {ct}")
        print(f"Decrypted         : {pt}")
        print(f"Match             : {pt == message} ✓")

        # Digital signature concept
        print("\n--- Digital Signature Demo ---")
        sig = cls.decrypt(message, priv)   # sign with private key
        verified = cls.encrypt(sig, pub)   # verify with public key
        print(f"Signature         : {sig}")
        print(f"Verified message  : {verified}")
        print(f"Signature valid   : {verified == message} ✓")


# ─────────────────────────────────────────────
#  MAIN
# ─────────────────────────────────────────────

def main():
    print("╔══════════════════════════════════════════════════════════╗")
    print("║       PROJECT 1 — CRYPTOGRAPHY ALGORITHMS DEMO          ║")
    print("╚══════════════════════════════════════════════════════════╝")

    SHADemo.demonstrate()
    XORCipher.demonstrate()
    RSA.demonstrate()

    print("\n" + "=" * 60)
    print("  INTERACTIVE MODE")
    print("=" * 60)
    print("Options:")
    print("  1. Hash a custom string (SHA-256)")
    print("  2. Encrypt/decrypt a custom message")
    print("  3. Exit")

    cipher = XORCipher("DemoKey2024")
    while True:
        choice = input("\nChoice [1/2/3]: ").strip()
        if choice == "1":
            text = input("Enter text to hash: ")
            print(f"SHA-256: {SHADemo.sha256(text)}")
        elif choice == "2":
            text = input("Enter message to encrypt: ")
            payload = cipher.encrypt(text)
            print(f"Ciphertext: {payload['ciphertext']}")
            decrypted = cipher.decrypt(payload)
            print(f"Decrypted : {decrypted}")
        elif choice == "3":
            print("Bye!")
            break
        else:
            print("Invalid choice.")


if __name__ == "__main__":
    main()