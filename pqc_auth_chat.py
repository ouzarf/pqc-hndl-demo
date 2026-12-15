#!/usr/bin/env python3
"""
Client/serveur avec handshake hybride X25519 + ML-KEM-768 ET authentification du serveur par ML-DSA-65.

  python3 pqc_auth_chat.py keygen                       # cree server_sig.key / server_sig.pub
  python3 pqc_auth_chat.py server [--port 9443]
  python3 pqc_auth_chat.py client "message" [--port 9443] [--no-auth]

Protocole (chaque trame = 4 octets de longueur + payload) :
  1. C -> S : client_random (32)
  2. S -> C : x25519_pub (32) || mlkem_ek (1184)
  3. S -> C : signature ML-DSA-65 de ("pqc-auth-v1" || client_random || trame 2)   [vide si --no-auth]
  4. C -> S : x25519_pub (32) || mlkem_ct (1088)
  5. C -> S : nonce (12) || AES-256-GCM(message)
La cle publique ML-DSA du serveur (server_sig.pub) est EPINGLEE cote client (distribuee hors-bande).
Le client_random garantit la fraicheur : une vieille signature ne peut pas etre rejouee.
Demo pedagogique (kyber-py / dilithium-py ne sont pas constant-time).
"""
import argparse, hashlib, os, socket, struct, sys
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes, serialization
from kyber_py.ml_kem import ML_KEM_768
from dilithium_py.ml_dsa import ML_DSA_65

HOST = "127.0.0.1"
RAW = dict(encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw)
CTX = b"pqc-auth-v1"


def pub(k): return k.public_key().public_bytes(**RAW)


def derive(ss, transcript):
    return HKDF(hashes.SHA256(), 32, salt=hashlib.sha256(transcript).digest(), info=b"pqc-auth-chat-v1").derive(ss)


def send(s, d): s.sendall(struct.pack(">I", len(d)) + d)


def recvn(s, n):
    b = b""
    while len(b) < n:
        c = s.recv(n - len(b))
        if not c: raise ConnectionError("connexion fermee")
        b += c
    return b


def recv(s): return recvn(s, struct.unpack(">I", recvn(s, 4))[0])


def keygen():
    pk, sk = ML_DSA_65.keygen()
    open("server_sig.pub", "wb").write(pk); open("server_sig.key", "wb").write(sk)
    print(f"cles ML-DSA-65 creees : server_sig.pub ({len(pk)} o), server_sig.key ({len(sk)} o). Garde .key secrete.")


def server(port):
    sk = open("server_sig.key", "rb").read()
    with socket.socket() as ls:
        ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        ls.bind((HOST, port)); ls.listen(1)
        print(f"[serveur] ecoute sur {HOST}:{port}", flush=True)
        conn, _ = ls.accept()
        with conn:
            crandom = recv(conn)
            x = X25519PrivateKey.generate(); ek, dk = ML_KEM_768.keygen()
            m1 = pub(x) + ek
            sig = ML_DSA_65.sign(sk, CTX + crandom + m1)
            send(conn, m1); send(conn, sig)
            m2 = recv(conn)
            ss = x.exchange(X25519PublicKey.from_public_bytes(m2[:32])) + ML_KEM_768.decaps(dk, m2[32:])
            key = derive(ss, crandom + m1 + m2)
            m3 = recv(conn)
            print(f"[serveur] message dechiffre : {AESGCM(key).decrypt(m3[:12], m3[12:], crandom + m1 + m2).decode()}")


def client(message, port, auth):
    with socket.create_connection((HOST, port)) as s:
        crandom = os.urandom(32); send(s, crandom)
        m1 = recv(s); sig = recv(s)
        if auth:
            pk = open("server_sig.pub", "rb").read()
            if not (sig and ML_DSA_65.verify(pk, CTX + crandom + m1, sig)):
                print("[client] ⛔ SIGNATURE ML-DSA INVALIDE : serveur non authentifie, connexion abandonnee.")
                sys.exit(2)
            print("[client] signature ML-DSA du serveur verifiee ✅")
        else:
            print("[client] ⚠ mode --no-auth : le serveur n'est PAS verifie")
        b = X25519PrivateKey.generate()
        ss_k, kem_ct = ML_KEM_768.encaps(m1[32:])
        ss = b.exchange(X25519PublicKey.from_public_bytes(m1[:32])) + ss_k
        m2 = pub(b) + kem_ct; send(s, m2)
        key = derive(ss, crandom + m1 + m2)
        nonce = os.urandom(12)
        send(s, nonce + AESGCM(key).encrypt(nonce, message.encode(), crandom + m1 + m2))
        print("[client] message chiffre envoye")


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("role", choices=["keygen", "server", "client"])
    p.add_argument("message", nargs="?", default="Bonjour post-quantique")
    p.add_argument("--port", type=int, default=9443)
    p.add_argument("--no-auth", action="store_true")
    a = p.parse_args()
    {"keygen": keygen, "server": lambda: server(a.port),
     "client": lambda: client(a.message, a.port, not a.no_auth)}[a.role]()
