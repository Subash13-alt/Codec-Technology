"""
=============================================================
  PROJECT 2: Password Cracking and Hashing Algorithms
  Tools: Python stdlib (hashlib, itertools, secrets)
  Covers: MD5/SHA hashing, salting, brute-force & dict attack
=============================================================
"""

import hashlib
import hmac
import secrets
import itertools
import string
import time
import json
import os


# ─────────────────────────────────────────────
#  SECTION 1: Hashing & Salting
# ─────────────────────────────────────────────

class PasswordHasher:
    """
    Demonstrates secure password hashing with salting.
    Compares weak (no salt) vs strong (salted) approaches.
    """

    ALGORITHMS = ["md5", "sha1", "sha256", "sha512"]

    @staticmethod
    def weak_hash(password: str, algo: str = "md5") -> str:
        """Unsalted hash — vulnerable to rainbow tables."""
        h = hashlib.new(algo)
        h.update(password.encode())
        return h.hexdigest()

    @staticmethod
    def salted_hash(password: str, salt: bytes = None, algo: str = "sha256"):
        """Salted hash — resistant to precomputed attacks."""
        if salt is None:
            salt = secrets.token_bytes(16)
        h = hashlib.new(algo)
        h.update(salt + password.encode())
        return h.hexdigest(), salt

    @staticmethod
    def pbkdf2_hash(password: str, salt: bytes = None, iterations: int = 200_000):
        """
        PBKDF2-HMAC-SHA256: the gold standard for password storage.
        High iteration count makes brute-force extremely slow.
        """
        if salt is None:
            salt = secrets.token_bytes(16)
        dk = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, iterations)
        return dk.hex(), salt, iterations

    @staticmethod
    def verify_pbkdf2(password: str, stored_hash: str, salt: bytes, iterations: int) -> bool:
        candidate, _, _ = PasswordHasher.pbkdf2_hash(password, salt, iterations)
        return hmac.compare_digest(candidate, stored_hash)

    @staticmethod
    def demonstrate():
        print("\n" + "=" * 60)
        print("  PASSWORD HASHING & SALTING DEMO")
        print("=" * 60)

        pw = "Password123"
        print(f"\nPassword: '{pw}'")

        print("\n--- Weak hashes (no salt) ---")
        for algo in PasswordHasher.ALGORITHMS:
            print(f"  {algo.upper():8}: {PasswordHasher.weak_hash(pw, algo)}")

        print("\n--- Same password hashed twice WITH salt ---")
        h1, s1 = PasswordHasher.salted_hash(pw)
        h2, s2 = PasswordHasher.salted_hash(pw)
        print(f"  Hash 1: {h1}  salt={s1.hex()}")
        print(f"  Hash 2: {h2}  salt={s2.hex()}")
        print("  (Different every time — rainbow tables useless!)")

        print("\n--- PBKDF2-HMAC-SHA256 (200,000 iterations) ---")
        start = time.time()
        dk, salt, iters = PasswordHasher.pbkdf2_hash(pw)
        elapsed = time.time() - start
        print(f"  Hash    : {dk}")
        print(f"  Salt    : {salt.hex()}")
        print(f"  Time    : {elapsed*1000:.1f}ms  ← slow on purpose!")
        valid = PasswordHasher.verify_pbkdf2(pw, dk, salt, iters)
        print(f"  Verify  : {valid} ✓")


# ─────────────────────────────────────────────
#  SECTION 2: Rainbow Table Simulation
# ─────────────────────────────────────────────

class RainbowTable:
    """Pre-computes hash→password mappings (shows why salting matters)."""

    def __init__(self, algo: str = "md5"):
        self.algo = algo
        self.table: dict[str, str] = {}

    def _hash(self, pw: str) -> str:
        return hashlib.new(self.algo, pw.encode()).hexdigest()

    def build(self, wordlist: list[str]):
        print(f"\n  Building {self.algo.upper()} rainbow table ({len(wordlist)} entries)...")
        for pw in wordlist:
            self.table[self._hash(pw)] = pw
        print(f"  Table built: {len(self.table)} entries")

    def lookup(self, hash_value: str) -> str | None:
        return self.table.get(hash_value)

    @staticmethod
    def demonstrate():
        print("\n" + "=" * 60)
        print("  RAINBOW TABLE DEMO")
        print("=" * 60)

        common_passwords = [
            "password", "123456", "qwerty", "letmein", "admin",
            "welcome", "monkey", "dragon", "master", "sunshine",
            "Password123", "abc123", "iloveyou", "trustno1", "hello",
        ]

        rt = RainbowTable("md5")
        rt.build(common_passwords)

        # Crack an unsalted hash
        target_pw = "admin"
        target_hash = hashlib.md5(target_pw.encode()).hexdigest()
        print(f"\n  Target hash (MD5, no salt): {target_hash}")
        found = rt.lookup(target_hash)
        print(f"  Cracked password          : {found}")

        # Show salting defeats this
        salt = secrets.token_bytes(16)
        salted_hash = hashlib.md5(salt + target_pw.encode()).hexdigest()
        print(f"\n  Salted hash (same password): {salted_hash}")
        found_salted = rt.lookup(salted_hash)
        print(f"  Rainbow table result       : {found_salted}  ← not found!")


# ─────────────────────────────────────────────
#  SECTION 3: Brute-Force Attack (educational)
# ─────────────────────────────────────────────

class BruteForceAttacker:
    """
    Simulates a brute-force cracker against a hash.
    Limited to very short passwords for demo speed.
    """

    def __init__(self, algo: str = "md5"):
        self.algo = algo
        self.attempts = 0

    def _hash(self, pw: str) -> str:
        return hashlib.new(self.algo, pw.encode()).hexdigest()

    def brute_force(self, target_hash: str, charset: str, max_length: int = 4,
                    time_limit: float = 5.0) -> str | None:
        deadline = time.time() + time_limit
        for length in range(1, max_length + 1):
            for combo in itertools.product(charset, repeat=length):
                if time.time() > deadline:
                    return None
                guess = "".join(combo)
                self.attempts += 1
                if self._hash(guess) == target_hash:
                    return guess
        return None

    def dictionary_attack(self, target_hash: str, wordlist: list[str]) -> str | None:
        for word in wordlist:
            self.attempts += 1
            if self._hash(word) == target_hash:
                return word
            # Also try common mutations
            for mutation in [word.capitalize(), word + "1", word + "123", word + "!"]:
                self.attempts += 1
                if self._hash(mutation) == target_hash:
                    return mutation
        return None

    @staticmethod
    def demonstrate():
        print("\n" + "=" * 60)
        print("  BRUTE-FORCE & DICTIONARY ATTACK DEMO")
        print("=" * 60)

        # Brute-force a 3-digit PIN
        attacker = BruteForceAttacker("md5")
        pin = "742"
        pin_hash = hashlib.md5(pin.encode()).hexdigest()
        print(f"\n[Brute-Force] Target: 3-digit PIN  hash={pin_hash}")
        start = time.time()
        cracked = attacker.brute_force(pin_hash, string.digits, max_length=4)
        elapsed = time.time() - start
        print(f"  Cracked   : '{cracked}'  ({attacker.attempts} attempts, {elapsed*1000:.1f}ms)")

        # Dictionary attack
        attacker2 = BruteForceAttacker("sha256")
        target_pw = "sunshine"
        target_hash = hashlib.sha256(target_pw.encode()).hexdigest()
        wordlist = [
            "password", "123456", "qwerty", "letmein", "admin",
            "welcome", "monkey", "dragon", "sunshine", "hello",
        ]
        print(f"\n[Dictionary] Target hash (SHA-256): {target_hash[:32]}...")
        start = time.time()
        cracked2 = attacker2.dictionary_attack(target_hash, wordlist)
        elapsed2 = time.time() - start
        print(f"  Cracked   : '{cracked2}'  ({attacker2.attempts} attempts, {elapsed2*1000:.1f}ms)")


# ─────────────────────────────────────────────
#  SECTION 4: Secure Password Manager (demo)
# ─────────────────────────────────────────────

class SecurePasswordVault:
    """Stores passwords securely using PBKDF2 + salting."""

    def __init__(self):
        self.vault: dict[str, dict] = {}   # {username: {hash, salt, iters}}

    def register(self, username: str, password: str):
        dk, salt, iters = PasswordHasher.pbkdf2_hash(password)
        self.vault[username] = {
            "hash": dk,
            "salt": salt.hex(),
            "iterations": iters,
        }
        print(f"  ✓ Registered '{username}' (hash stored, not plaintext)")

    def login(self, username: str, password: str) -> bool:
        if username not in self.vault:
            return False
        record = self.vault[username]
        salt = bytes.fromhex(record["salt"])
        return PasswordHasher.verify_pbkdf2(
            password, record["hash"], salt, record["iterations"]
        )

    @staticmethod
    def demonstrate():
        print("\n" + "=" * 60)
        print("  SECURE PASSWORD VAULT DEMO")
        print("=" * 60)

        vault = SecurePasswordVault()
        vault.register("alice", "SuperSecret!99")
        vault.register("bob",   "QwertyDragon42")

        tests = [("alice", "SuperSecret!99"), ("alice", "wrongpass"), ("bob", "QwertyDragon42")]
        print()
        for user, pw in tests:
            ok = vault.login(user, pw)
            status = "✓ LOGIN OK" if ok else "✗ DENIED"
            print(f"  {user} / '{pw}' → {status}")


# ─────────────────────────────────────────────
#  MAIN
# ─────────────────────────────────────────────

def main():
    print("╔══════════════════════════════════════════════════════════╗")
    print("║    PROJECT 2 — PASSWORD CRACKING & HASHING ALGORITHMS   ║")
    print("╚══════════════════════════════════════════════════════════╝")

    PasswordHasher.demonstrate()
    RainbowTable.demonstrate()
    BruteForceAttacker.demonstrate()
    SecurePasswordVault.demonstrate()

    print("\n" + "=" * 60)
    print("  INTERACTIVE MODE")
    print("=" * 60)
    print("Options:")
    print("  1. Hash a password (all algorithms)")
    print("  2. Run dictionary attack on a hash")
    print("  3. Exit")

    wordlist = ["password", "123456", "qwerty", "letmein", "admin",
                "welcome", "dragon", "sunshine", "hello", "monkey"]
    while True:
        choice = input("\nChoice [1/2/3]: ").strip()
        if choice == "1":
            pw = input("Password: ")
            for algo in ["md5", "sha1", "sha256", "sha512"]:
                print(f"  {algo.upper():8}: {hashlib.new(algo, pw.encode()).hexdigest()}")
            dk, salt, _ = PasswordHasher.pbkdf2_hash(pw)
            print(f"  PBKDF2  : {dk}")
        elif choice == "2":
            h = input("Enter hash to crack: ").strip()
            algo = input("Algorithm [md5/sha256]: ").strip() or "md5"
            attacker = BruteForceAttacker(algo)
            result = attacker.dictionary_attack(h, wordlist)
            if result:
                print(f"  Cracked: '{result}'  ({attacker.attempts} attempts)")
            else:
                print(f"  Not found in wordlist ({attacker.attempts} attempts)")
        elif choice == "3":
            print("Bye!")
            break


if __name__ == "__main__":
    main()