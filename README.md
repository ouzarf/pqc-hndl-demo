# pqc-hndl-demo

**🇫🇷 Français** · [🇬🇧 English below](#-english)

Démonstration exécutable de la cryptographie post-quantique contre l'attaque **« Harvest Now, Decrypt Later »** (récolter maintenant, déchiffrer plus tard) : échange de clés hybride **X25519 + ML-KEM-768** (FIPS 203) et authentification du serveur par **ML-DSA-65** (FIPS 204).

> ⚠️ Démonstration pédagogique. L'ordinateur quantique est **simulé**. Voir [SECURITY.md](SECURITY.md).

## Le problème

Un attaquant enregistre aujourd'hui du trafic chiffré qu'il ne sait pas lire. Le jour où il dispose d'un ordinateur quantique (algorithme de Shor), il retrouve les clés privées des échanges X25519 / ECDH / RSA et lit tout l'historique. Les données qui doivent rester secrètes plus de 10 ans sont donc déjà exposées.

**La défense :** combiner X25519 et ML-KEM-768 dans la dérivation de clé. Il faut casser *les deux* pour lire le message.

## Démarrage rapide

```bash
git clone https://github.com/<ton-compte>/pqc-hndl-demo && cd pqc-hndl-demo
pip install -r requirements.txt
python run_all.py demo scenarios auth      # ~1 minute, aucune dépendance système
```

Windows : `.\run_all.ps1` (crée un environnement virtuel, installe, lance). Linux/macOS : `./run_all.sh`.
Chaque étape peut aussi se lancer seule : `python run_all.py demo|scenarios|auth|openssl|sizes`.

## Ce que chaque étape démontre

| Commande | Fichiers | Résultat attendu |
|---|---|---|
| `demo` | `pqc_hndl_demo.py` | Eve lit le message en classique ; échec (`InvalidTag`) en hybride. |
| `scenarios` | `pqc_chat.py`, `eve_proxy.py`, `eve_replay.py` | Même chose sur de vraies connexions TCP : Eve enregistre (`tape.json`) puis rejoue. |
| `auth` | `pqc_auth_chat.py`, `mallory.py` | Un faux serveur vole le message sans vérification ; avec la signature ML-DSA, le client coupe la connexion. |
| `openssl` | OpenSSL ≥ 3.5 | TLS 1.3 : négociation `X25519MLKEM768`, repli classique, hybride imposé. |
| `sizes` | OpenSSL ≥ 3.5 | Surcoût réel du handshake. |

`openssl` et `sizes` exigent **OpenSSL 3.5 ou plus** (ML-KEM n'existe pas avant). Si besoin : `OPENSSL_BIN=/chemin/vers/openssl` (Windows : `$env:OPENSSL_BIN = "C:\Program Files\OpenSSL-Win64\bin\openssl.exe"`).

## Résultats mesurés

TLS 1.3, OpenSSL 3.5+, handshake complet (octets) :

| Message | Classique X25519 | Hybride X25519MLKEM768 | Écart |
|---|---|---|---|
| ClientHello | 309 | 1 487 | +1 178 |
| ServerHello | 122 | 1 210 | +1 088 |
| **Total** | **431** | **2 697** | **+2 266** |

Mesures faites sous Windows avec `openssl s_client -msg` ; elles varient de quelques octets selon les extensions TLS. Le ClientHello hybride dépasse la taille utile d'un paquet TCP (~1 460 octets) et est donc découpé en deux paquets, ce qui peut gêner de vieux pare-feu. Côté signatures, ML-DSA-65 ajoute une clé publique de 1 952 octets et une signature de 3 309 octets.

## Structure

```
pqc-hndl-demo/
├── run_all.py            # orchestrateur : lance et vérifie toutes les étapes
├── run_all.ps1 / .sh     # lanceurs Windows / Linux-macOS
├── pqc_hndl_demo.py      # démo « tout-en-un » de l'attaque
├── pqc_chat.py           # client/serveur TCP (classique ou hybride)
├── pqc_auth_chat.py      # client/serveur hybride + signature ML-DSA
├── eve_proxy.py          # attaquant passif : enregistre le trafic
├── eve_replay.py         # attaquant « du futur » : rejoue l'enregistrement
├── mallory.py            # attaquant actif : faux serveur
├── docs/Recap_PQC_HNDL.pdf
├── SECURITY.md · LICENSE (MIT)
└── .github/workflows/ci.yml
```

## Pour passer en production

1. Inventorier les données à confidentialité longue (> 10 ans).
2. OpenSSL 3.5+ (ou CDN / reverse proxy compatible) ; activer `X25519MLKEM768:X25519`.
3. Mesurer la part des clients restés en classique, puis imposer l'hybride seul sur les services sensibles.
4. Tester pare-feu et équipements avec un ClientHello > 1 460 octets.
5. Prévoir ML-DSA (FIPS 204) pour les certificats et rester crypto-agile.

## Références

NIST FIPS 203 (ML-KEM) · NIST FIPS 204 (ML-DSA) · [recommandations de l'ANSSI sur la transition post-quantique](https://cyber.gouv.fr/enjeux-technologiques/cryptographie-post-quantique/) (l'hybridation y est fortement recommandée).

## Contribuer & contact

Issues et pull requests bienvenues. Pour un diagnostic « Harvest Now, Decrypt Later » de votre infrastructure : **<ton-contact>**.

Licence : [MIT](LICENSE).

---

# 🇬🇧 English

Runnable demo of post-quantum cryptography against **“Harvest Now, Decrypt Later”**: hybrid **X25519 + ML-KEM-768** key exchange (FIPS 203) with server authentication via **ML-DSA-65** (FIPS 204).

> ⚠️ Educational demo. The quantum computer is **simulated**. See [SECURITY.md](SECURITY.md).

## The problem

An attacker records encrypted traffic today and decrypts it once a quantum computer can break X25519 / ECDH / RSA (Shor's algorithm). Data that must stay confidential for 10+ years is already exposed.

**The defense:** feed both X25519 and ML-KEM-768 secrets into the key derivation. An attacker must break *both*.

## Quick start

```bash
git clone https://github.com/<your-account>/pqc-hndl-demo && cd pqc-hndl-demo
pip install -r requirements.txt
python run_all.py demo scenarios auth      # ~1 minute, no system dependencies
```

Windows: `.\run_all.ps1`. Linux/macOS: `./run_all.sh`. Single step: `python run_all.py demo|scenarios|auth|openssl|sizes`.

## What each step shows

| Command | Files | Expected result |
|---|---|---|
| `demo` | `pqc_hndl_demo.py` | Eve reads the classical message; fails (`InvalidTag`) against the hybrid one. |
| `scenarios` | `pqc_chat.py`, `eve_proxy.py`, `eve_replay.py` | Same over real TCP connections: Eve records (`tape.json`), replays later. |
| `auth` | `pqc_auth_chat.py`, `mallory.py` | A fake server steals the message without verification; with the ML-DSA signature the client aborts. |
| `openssl` | OpenSSL ≥ 3.5 | TLS 1.3: `X25519MLKEM768` negotiation, classical fallback, hybrid-only enforcement. |
| `sizes` | OpenSSL ≥ 3.5 | Real handshake overhead. |

`openssl` and `sizes` require **OpenSSL 3.5+**. Point `OPENSSL_BIN` to the binary if it is not in your PATH.

## Measured results

TLS 1.3 handshake, bytes: ClientHello 309 → 1,487 (+1,178), ServerHello 122 → 1,210 (+1,088), total 431 → 2,697 (**+2,266**). Measured on Windows with `openssl s_client -msg`; values vary by a few bytes depending on TLS extensions. The hybrid ClientHello exceeds a typical TCP packet (~1,460 bytes) and is split in two, which can trip old middleboxes. ML-DSA-65 adds a 1,952-byte public key and a 3,309-byte signature.

## Moving to production

1. Inventory data with long-term confidentiality needs (> 10 years).
2. OpenSSL 3.5+ (or a compatible CDN / reverse proxy); enable `X25519MLKEM768:X25519`.
3. Measure the share of clients still on classical, then enforce hybrid-only on sensitive services.
4. Test firewalls and middleboxes with a ClientHello > 1,460 bytes.
5. Plan for ML-DSA (FIPS 204) in certificates and stay crypto-agile.

## References

NIST FIPS 203 (ML-KEM) · NIST FIPS 204 (ML-DSA) · [ANSSI post-quantum transition guidance](https://cyber.gouv.fr/enjeux-technologiques/cryptographie-post-quantique/).

## Contributing & contact

Issues and pull requests welcome. License: [MIT](LICENSE). Contact: **<your-contact>**.
