#!/usr/bin/env python3
"""
Harvest-Now-Decrypt-Later (HNDL) vs Post-Quantum Crypto -- runnable demo.

Scenario
  Bob sends Alice a secret over a network that Eve is recording.
  Years later Eve gets a quantum computer (CRQC) and replays the recording.

Two handshakes are compared:
  1. CLASSICAL : X25519 ECDH                      -> AES-256-GCM
  2. HYBRID    : X25519 + ML-KEM-768 (FIPS 203)   -> AES-256-GCM
                 (same idea as X25519MLKEM768 in TLS 1.3 / Chrome / Cloudflare)

The quantum computer is SIMULATED: Shor's algorithm would recover an X25519
private key from the public key. We fake that with a "cheat table" oracle.
There is no known quantum algorithm that does this for ML-KEM.

NOTE: kyber-py is a pure-Python educational implementation (not constant-time).
For production use liboqs / OpenSSL 3.5+ / a vetted TLS stack.
"""
import os
from dataclasses import dataclass, field
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes, serialization
from kyber_py.ml_kem import ML_KEM_768

RAW = dict(encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw)
RAWPRIV = dict(encoding=serialization.Encoding.Raw, format=serialization.PrivateFormat.Raw,
               encryption_algorithm=serialization.NoEncryption())


def pub_bytes(k): return k.public_key().public_bytes(**RAW)


def kdf(secret: bytes, transcript: bytes, label: bytes) -> bytes:
    return HKDF(hashes.SHA256(), 32, salt=hashlib_sha(transcript), info=label).derive(secret)


def hashlib_sha(b: bytes) -> bytes:
    import hashlib
    return hashlib.sha256(b).digest()


# ---------------------------------------------------------------- Eve & the "quantum computer"
@dataclass
class Eve:
    """Passive network attacker: records everything, decrypts later."""
    tape: list = field(default_factory=list)
    _shor_table: dict = field(default_factory=dict)  # SIMULATION ONLY

    def record(self, label, data): self.tape.append((label, data))

    # --- Simulation of Shor's algorithm on elliptic curves -------------------
    def cheat_register(self, priv: X25519PrivateKey):
        """Stands in for the future: pub -> priv is easy for a CRQC."""
        self._shor_table[pub_bytes(priv)] = priv

    def shor_break_x25519(self, pub: bytes) -> X25519PrivateKey:
        return self._shor_table[pub]


# ---------------------------------------------------------------- handshakes
def classical_session(eve: Eve, message: bytes):
    # Alice: ephemeral X25519
    a = X25519PrivateKey.generate()
    eve.cheat_register(a)
    a_pub = pub_bytes(a)
    # Bob: ephemeral X25519, derives key, encrypts
    b = X25519PrivateKey.generate()
    eve.cheat_register(b)
    b_pub = pub_bytes(b)
    ss = b.exchange(X25519PublicKey.from_public_bytes(a_pub))
    transcript = a_pub + b_pub
    key = kdf(ss, transcript, b"classical-v1")
    nonce = os.urandom(12)
    ct = AESGCM(key).encrypt(nonce, message, transcript)
    # wire: everything Eve can see
    for l, d in [("alice_x25519_pub", a_pub), ("bob_x25519_pub", b_pub), ("nonce", nonce), ("ciphertext", ct)]:
        eve.record(l, d)
    # sanity: Alice can decrypt
    ss_a = a.exchange(X25519PublicKey.from_public_bytes(b_pub))
    assert AESGCM(kdf(ss_a, transcript, b"classical-v1")).decrypt(nonce, ct, transcript) == message


def hybrid_session(eve: Eve, message: bytes):
    # Alice: X25519 + ML-KEM-768 keypairs
    a = X25519PrivateKey.generate()
    eve.cheat_register(a)               # the quantum part of the attack works...
    a_pub = pub_bytes(a)
    ek, dk = ML_KEM_768.keygen()        # ...but ML-KEM dk is never exposed to Eve
    # Bob: X25519 + ML-KEM encapsulation
    b = X25519PrivateKey.generate()
    eve.cheat_register(b)
    b_pub = pub_bytes(b)
    ss_x = b.exchange(X25519PublicKey.from_public_bytes(a_pub))
    ss_k, kem_ct = ML_KEM_768.encaps(ek)
    transcript = a_pub + ek + b_pub + kem_ct
    key = kdf(ss_x + ss_k, transcript, b"hybrid-x25519-mlkem768-v1")   # BOTH secrets feed the KDF
    nonce = os.urandom(12)
    ct = AESGCM(key).encrypt(nonce, message, transcript)
    for l, d in [("alice_x25519_pub", a_pub), ("alice_mlkem_ek", ek), ("bob_x25519_pub", b_pub),
                 ("mlkem_ciphertext", kem_ct), ("nonce", nonce), ("ciphertext", ct)]:
        eve.record(l, d)
    # sanity: Alice can decrypt
    ss_xa = a.exchange(X25519PublicKey.from_public_bytes(b_pub))
    ss_ka = ML_KEM_768.decaps(dk, kem_ct)
    assert AESGCM(kdf(ss_xa + ss_ka, transcript, b"hybrid-x25519-mlkem768-v1")).decrypt(nonce, ct, transcript) == message


# ---------------------------------------------------------------- the attack, years later
def eve_attack(tape, mode: str):
    w = dict(tape)
    a_pub, b_pub = w["alice_x25519_pub"], w["bob_x25519_pub"]
    # Step 1: "quantum computer" recovers Alice's X25519 private key from the recorded public key
    a_priv = eve_ref.shor_break_x25519(a_pub)
    ss_x = a_priv.exchange(X25519PublicKey.from_public_bytes(b_pub))
    if mode == "classical":
        transcript = a_pub + b_pub
        key = kdf(ss_x, transcript, b"classical-v1")
    else:
        # Step 2: Eve has NO way to get the ML-KEM shared secret. Best she can do is guess.
        transcript = a_pub + w["alice_mlkem_ek"] + b_pub + w["mlkem_ciphertext"]
        key = kdf(ss_x + os.urandom(32), transcript, b"hybrid-x25519-mlkem768-v1")
    return AESGCM(key).decrypt(w["nonce"], w["ciphertext"], transcript)


if __name__ == "__main__":
    SECRET = b"Project Atlas: launch codes 7-4-1-9. Keep confidential for 20 years."
    sizes = {}
    for mode, fn in [("classical", classical_session), ("hybrid", hybrid_session)]:
        eve = Eve(); eve_ref = eve
        print(f"\n=== {mode.upper()} handshake ===")
        fn(eve, SECRET)
        total = sum(len(d) for _, d in eve.tape)
        print(f"[2026] Eve harvests {len(eve.tape)} items, {total} bytes of ciphertext+handshake. Can't read it (yet).")
        print("[2026] Eve stores the tape. Waiting for a quantum computer...")
        print("[203x] CRQC online. Eve replays the tape.")
        try:
            pt = eve_attack(eve.tape, mode)
            print(f"  ❌ BROKEN  -> {pt.decode()}")
        except Exception as e:
            print(f"  ✅ SAFE    -> decryption failed ({type(e).__name__}); ML-KEM secret never recoverable")
        sizes[mode] = total
    print(f"\nCost of hybrid: {sizes['hybrid'] - sizes['classical']} extra bytes on the wire "
          f"({sizes['classical']} -> {sizes['hybrid']}).")
