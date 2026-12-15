# Security notice / Avis de sécurité

**EN** — This repository is an **educational demonstration**. Do not use it to protect real data.
- `kyber-py` and `dilithium-py` are pure-Python educational implementations, **not constant-time**.
- The quantum computer is **simulated** (a lookup table stands in for Shor's algorithm).
- The handshakes in `pqc_chat.py` / `pqc_auth_chat.py` are simplified and have **not been audited**.
- For production, use OpenSSL 3.5+, liboqs, or a vetted TLS stack with `X25519MLKEM768`.

**FR** — Ce dépôt est une **démonstration pédagogique**. Ne l'utilisez pas pour protéger des données réelles.
- `kyber-py` et `dilithium-py` sont des implémentations pédagogiques en Python pur, **non constantes en temps**.
- L'ordinateur quantique est **simulé** (une table de correspondance remplace l'algorithme de Shor).
- Les handshakes de `pqc_chat.py` / `pqc_auth_chat.py` sont simplifiés et **non audités**.
- En production : OpenSSL 3.5+, liboqs ou une pile TLS reconnue avec `X25519MLKEM768`.

Report a vulnerability / Signaler une faille : open a private security advisory on GitHub or contact the maintainer.
