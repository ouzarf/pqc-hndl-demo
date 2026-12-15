#!/usr/bin/env python3
"""
Eve, des annees plus tard : l'ordinateur quantique (SIMULE) retrouve la cle privee
X25519 du serveur (shor_oracle.json) et rejoue tape.json.
"""
import json
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from pqc_chat import derive, pub

m1, m2, m3 = [bytes.fromhex(h) for h in json.load(open("tape.json"))]
mode = "hybrid" if len(m1) > 32 else "classical"
print(f"[Eve 203x] bande analysee : handshake {mode} ({len(m1)+len(m2)} octets)")

# "Shor" : pub -> priv. Ici on lit simplement l'oracle (simulation).
priv = X25519PrivateKey.from_private_bytes(bytes.fromhex(json.load(open("shor_oracle.json"))["x25519_priv"]))
assert pub(priv) == m1[:32], "l'oracle ne correspond pas a cette session"
ss = priv.exchange(X25519PublicKey.from_public_bytes(m2[:32]))
print("[Eve 203x] secret X25519 retrouve grace au quantique.")
if mode == "hybrid":
    print("[Eve 203x] secret ML-KEM : impossible a retrouver. J'essaie avec un secret nul...")
    ss += b"\x00" * 32
try:
    print("  ❌ DECHIFFRE :", AESGCM(derive(ss, m1 + m2, mode)).decrypt(m3[:12], m3[12:], m1 + m2).decode())
except Exception as e:
    print(f"  ✅ ECHEC ({type(e).__name__}) : le message reste secret")
