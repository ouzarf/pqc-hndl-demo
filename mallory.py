#!/usr/bin/env python3
"""
Mallory : FAUX serveur actif (ex. DNS detourne). Il parle le protocole de pqc_auth_chat.py avec ses propres cles
et tente de lire le message du client. Il ne possede PAS la cle privee ML-DSA du vrai serveur :
sa "signature" est donc invalide.
"""
import socket, sys
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from kyber_py.ml_kem import ML_KEM_768
from pqc_auth_chat import HOST, pub, derive, send, recv

port = int(sys.argv[1]) if len(sys.argv) > 1 else 9444
with socket.socket() as ls:
    ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    ls.bind((HOST, port)); ls.listen(1)
    print(f"[Mallory] faux serveur sur {HOST}:{port}", flush=True)
    conn, _ = ls.accept()
    conn.settimeout(8)
    with conn:
        crandom = recv(conn)
        x = X25519PrivateKey.generate(); ek, dk = ML_KEM_768.keygen()
        m1 = pub(x) + ek
        send(conn, m1); send(conn, b"\x00" * 3309)      # fausse signature (taille ML-DSA-65)
        try:
            m2 = recv(conn)
        except (ConnectionError, OSError):
            print("[Mallory] le client a coupe la connexion : attaque ECHOUEE ✅")
            sys.exit(0)
        ss = x.exchange(X25519PublicKey.from_public_bytes(m2[:32])) + ML_KEM_768.decaps(dk, m2[32:])
        key = derive(ss, crandom + m1 + m2)
        m3 = recv(conn)
        print(f"[Mallory] ❌ MESSAGE VOLE : {AESGCM(key).decrypt(m3[:12], m3[12:], crandom + m1 + m2).decode()}")
