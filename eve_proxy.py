#!/usr/bin/env python3
"""
Eve : proxy passif. Ecoute sur 9444, relaie vers le vrai serveur (9443),
et enregistre chaque trame dans tape.json ("harvest now").
Utilisation : le client se connecte a --port 9444 au lieu de 9443.
"""
import json, socket, struct, sys
LISTEN, TARGET, HOST = 9444, 9443, "127.0.0.1"


def recvn(s, n):
    buf = b""
    while len(buf) < n:
        c = s.recv(n - len(buf))
        if not c: raise ConnectionError
        buf += c
    return buf


def frame(s): return recvn(s, struct.unpack(">I", recvn(s, 4))[0])


def fwd(dst, data): dst.sendall(struct.pack(">I", len(data)) + data)


tape = []
with socket.socket() as ls:
    ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    ls.bind((HOST, LISTEN)); ls.listen(1)
    print(f"[Eve] j'ecoute sur {LISTEN}, relais vers {TARGET}")
    cli, _ = ls.accept()
    with cli, socket.create_connection((HOST, TARGET)) as srv:
        for src, dst, who in [(srv, cli, "S->C"), (cli, srv, "C->S"), (cli, srv, "C->S")]:
            d = frame(src); fwd(dst, d); tape.append(d.hex())
            print(f"[Eve] recolte {who} : {len(d)} octets")
json.dump(tape, open("tape.json", "w"))
print("[Eve] tape.json sauvegarde. Je n'ai rien compris... pour l'instant.")
