#!/usr/bin/env python3
"""
Client/serveur TCP avec handshake X25519 (classique) ou X25519 + ML-KEM-768 (hybride).

  python3 pqc_chat.py server --mode hybrid  [--port 9443]
  python3 pqc_chat.py client "message" --mode hybrid [--port 9443]

Trames : 4 octets de longueur + payload
  hybrid   : S->C x_pub||ek (1216) ; C->S x_pub||kem_ct (1120) ; C->S nonce||AES-GCM
  classical: S->C x_pub (32)       ; C->S x_pub (32)          ; C->S nonce||AES-GCM

--oracle (serveur) : ecrit la cle privee X25519 dans shor_oracle.json pour SIMULER
un ordinateur quantique (Shor) qui la retrouverait. Pedagogique uniquement.
"""
import argparse, hashlib, json, os, socket, struct
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes, serialization
from kyber_py.ml_kem import ML_KEM_768

HOST = "127.0.0.1"
RAW = dict(encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw)
RAWPRIV = dict(encoding=serialization.Encoding.Raw, format=serialization.PrivateFormat.Raw,
               encryption_algorithm=serialization.NoEncryption())


def pub(k): return k.public_key().public_bytes(**RAW)


def derive(ss: bytes, transcript: bytes, mode: str) -> bytes:
    return HKDF(hashes.SHA256(), 32, salt=hashlib.sha256(transcript).digest(),
                info=f"pqc-chat-{mode}-v1".encode()).derive(ss)


def send(s, data: bytes): s.sendall(struct.pack(">I", len(data)) + data)


def recvn(s, n):
    buf = b""
    while len(buf) < n:
        chunk = s.recv(n - len(buf))
        if not chunk: raise ConnectionError("connexion fermee")
        buf += chunk
    return buf


def recv(s) -> bytes: return recvn(s, struct.unpack(">I", recvn(s, 4))[0])


def server(mode, port, oracle):
    with socket.socket() as ls:
        ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        ls.bind((HOST, port)); ls.listen(1)
        print(f"[serveur:{mode}] ecoute sur {HOST}:{port}")
        conn, _ = ls.accept()
        with conn:
            x = X25519PrivateKey.generate()
            if oracle:
                json.dump({"x25519_priv": x.private_bytes(**RAWPRIV).hex()}, open("shor_oracle.json", "w"))
                print("[serveur] (simulation) cle privee X25519 ecrite dans shor_oracle.json")
            if mode == "hybrid":
                ek, dk = ML_KEM_768.keygen(); m1 = pub(x) + ek
            else:
                m1 = pub(x)
            send(conn, m1)
            m2 = recv(conn)
            ss = x.exchange(X25519PublicKey.from_public_bytes(m2[:32]))
            if mode == "hybrid":
                ss += ML_KEM_768.decaps(dk, m2[32:])
            key = derive(ss, m1 + m2, mode)
            m3 = recv(conn)
            print(f"[serveur] message dechiffre : {AESGCM(key).decrypt(m3[:12], m3[12:], m1 + m2).decode()}")


def client(message, mode, port):
    with socket.create_connection((HOST, port)) as s:
        m1 = recv(s)
        b = X25519PrivateKey.generate()
        ss = b.exchange(X25519PublicKey.from_public_bytes(m1[:32]))
        if mode == "hybrid":
            ss_k, kem_ct = ML_KEM_768.encaps(m1[32:])
            ss += ss_k; m2 = pub(b) + kem_ct
        else:
            m2 = pub(b)
        send(s, m2)
        key = derive(ss, m1 + m2, mode)
        nonce = os.urandom(12)
        send(s, nonce + AESGCM(key).encrypt(nonce, message.encode(), m1 + m2))
        print(f"[client:{mode}] message chiffre envoye ({len(m1)+len(m2)} octets de handshake)")


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("role", choices=["server", "client"])
    p.add_argument("message", nargs="?", default="Bonjour post-quantique")
    p.add_argument("--mode", choices=["classical", "hybrid"], default="hybrid")
    p.add_argument("--port", type=int, default=9443)
    p.add_argument("--oracle", action="store_true", help="(serveur) ecrire shor_oracle.json")
    a = p.parse_args()
    server(a.mode, a.port, a.oracle) if a.role == "server" else client(a.message, a.mode, a.port)
