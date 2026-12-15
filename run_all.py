#!/usr/bin/env python3
"""
Automatisation de toutes les etapes du projet PQC / HNDL.

  python run_all.py              # tout lancer
  python run_all.py demo         # etape 1 : demo Python (classique vs hybride)
  python run_all.py scenarios    # etape 4 : serveur + Eve + client + replay (A et B)
  python run_all.py auth         # etape 6 : authentification ML-DSA + faux serveur
  python run_all.py openssl      # etape 5 : version, ML-KEM, Cloudflare, serveur local
  python run_all.py sizes        # etape 5.5 : tailles ClientHello/ServerHello

Variable optionnelle : OPENSSL_BIN pour donner le chemin complet de openssl.exe.
Un rapport est ecrit dans report.txt.
"""
import os, re, shutil, subprocess, sys, time

ROOT = os.path.dirname(os.path.abspath(__file__))
os.chdir(ROOT)
PY = sys.executable
OPENSSL = os.environ.get("OPENSSL_BIN") or shutil.which("openssl")
if not OPENSSL and os.name == "nt":
    for p in (r"C:\Program Files\OpenSSL-Win64\bin\openssl.exe", r"C:\Program Files\OpenSSL\bin\openssl.exe"):
        if os.path.exists(p): OPENSSL = p
REPORT = []
SPAWN = {"creationflags": subprocess.CREATE_NEW_PROCESS_GROUP} if os.name == "nt" else {}


def log(msg=""):
    print(msg, flush=True); REPORT.append(msg)


def run(cmd, **kw):
    return subprocess.run(cmd, capture_output=True, text=True, timeout=kw.pop("timeout", 90), **kw)


def spawn(cmd):
    return subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, **SPAWN)


def stop(p):
    if p.poll() is None:
        p.terminate()
        try: p.wait(5)
        except subprocess.TimeoutExpired: p.kill()


def clean():
    for f in ("tape.json", "shor_oracle.json"):
        if os.path.exists(f): os.remove(f)



REQUIRED = ["pqc_hndl_demo.py", "pqc_chat.py", "eve_proxy.py", "eve_replay.py", "requirements.txt"]


def preflight(need_python_libs=True, extra=(), libs="kyber_py, cryptography"):
    """Verifie que tous les fichiers sont dans le meme dossier et que les libs sont installees."""
    missing = [f for f in list(REQUIRED) + list(extra) if not os.path.exists(f)]
    if missing:
        log(f"Fichiers manquants dans {ROOT} : {', '.join(missing)}")
        log("-> Mets TOUS les fichiers du projet dans le meme dossier, puis relance.")
        return False
    if need_python_libs:
        r = run([PY, "-c", "import " + libs])
        if r.returncode != 0:
            log(f"Bibliotheques Python manquantes ({libs}) pour : " + PY)
            log("-> Lance :  \"" + PY + "\" -m pip install -r requirements.txt")
            return False
    return True


class Proc:
    """Sous-processus dont on lit la sortie en continu (sans toucher au port) et qui signale quand il est pret."""
    def __init__(self, args, marker):
        import threading
        self.p = subprocess.Popen([PY, "-u"] + args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                  text=True, **SPAWN)
        self.lines, self.marker, self.ready = [], marker, threading.Event()
        self.t = threading.Thread(target=self._read, daemon=True); self.t.start()

    def _read(self):
        for line in self.p.stdout:
            self.lines.append(line)
            if self.marker in line: self.ready.set()

    def wait_ready(self, timeout=25):
        end = time.time() + timeout
        while time.time() < end:
            if self.ready.wait(0.2): return True
            if self.p.poll() is not None and not self.t.is_alive(): return False
        return False

    def finish(self, timeout=15):
        self.p.wait(timeout); self.t.join(3); return self.output()

    def output(self): return "".join(self.lines).strip() or "(aucune sortie)"

    def stop(self):
        stop(self.p); self.t.join(2)


def free_ports(*ports):
    import socket
    for p in ports:
        with socket.socket() as s:
            if s.connect_ex(("127.0.0.1", p)) == 0:
                log(f"Le port {p} est deja utilise (ancien processus ?). Ferme-le puis relance.")
                return False
    return True

# ---------------------------------------------------------------- etape 1
def step_demo():
    log("\n=== ETAPE 1 : demo Python (attaque HNDL simulee) ===")
    if not preflight(): return False
    r = run([PY, "pqc_hndl_demo.py"])
    log(r.stdout.strip() or r.stderr.strip())
    ok = "BROKEN" in r.stdout and "SAFE" in r.stdout
    log(f"-> {'OK' if ok else 'ECHEC'}"); return ok


# ---------------------------------------------------------------- etape 4
def scenario(mode):
    clean()
    srv = eve = None
    try:
        srv = Proc(["pqc_chat.py", "server", "--mode", mode, "--oracle"], "ecoute sur")
        if not srv.wait_ready():
            raise RuntimeError("le serveur ne demarre pas :\n" + (srv.stop() or srv.output()))
        eve = Proc(["eve_proxy.py"], "j'ecoute")
        if not eve.wait_ready():
            raise RuntimeError("Eve ne demarre pas :\n" + (eve.stop() or eve.output()))
        cli = run([PY, "pqc_chat.py", "client", "Projet Atlas: code 7419", "--mode", mode, "--port", "9444"])
        if cli.returncode != 0:
            raise RuntimeError("le client a echoue :\n" + (cli.stderr or cli.stdout))
        try:
            srv_out = srv.finish(); eve.finish()
        except subprocess.TimeoutExpired:
            raise RuntimeError("serveur/Eve n'ont pas termine apres le client.\n--- serveur ---\n"
                               + srv.output() + "\n--- Eve ---\n" + eve.output())
        rep = run([PY, "eve_replay.py"])
        if rep.returncode != 0:
            raise RuntimeError("eve_replay a echoue :\n" + (rep.stderr or rep.stdout))
        return cli.stdout.strip(), srv_out, rep.stdout.strip()
    finally:
        for p in (srv, eve):
            if p: p.stop()
        clean()


def step_scenarios():
    log("\n=== ETAPE 4 : Eve sur le reseau (recolter, puis dechiffrer plus tard) ===")
    if not preflight() or not free_ports(9443, 9444): return False
    good = True
    for mode, expect in (("classical", "DECHIFFRE"), ("hybrid", "ECHEC")):
        log(f"\n--- Scenario {'A' if mode == 'classical' else 'B'} : {mode} ---")
        try:
            cli, srv, rep = scenario(mode)
        except Exception as e:
            log(f"erreur : {e}"); good = False; continue
        log(cli); log(srv.splitlines()[-1] if srv else ""); log(rep)
        ok = expect in rep; good &= ok
        log(f"-> {'OK' if ok else 'ECHEC'} (attendu : {expect})")
    return good


# ---------------------------------------------------------------- etape 5
def ossl_version():
    r = run([OPENSSL, "version"]).stdout.strip()
    m = re.search(r"OpenSSL (\d+)\.(\d+)", r)
    return r, (int(m.group(1)), int(m.group(2))) if m else (0, 0)


def need_openssl():
    if not OPENSSL:
        log("openssl introuvable. Donne son chemin : set OPENSSL_BIN=C:\\...\\openssl.exe"); return False
    v, ver = ossl_version(); log(f"Version : {v}")
    if ver < (3, 5):
        log("-> OpenSSL < 3.5 : pas de ML-KEM. Installe OpenSSL 3.5+ puis relance."); return False
    return True


def step_openssl():
    log("\n=== ETAPE 5 : OpenSSL / TLS 1.3 hybride ===")
    if not need_openssl(): return False
    kem = run([OPENSSL, "list", "-kem-algorithms"]).stdout
    has = "X25519MLKEM768" in kem; log(f"X25519MLKEM768 disponible : {has}")
    ok = has
    try:
        r = run([OPENSSL, "s_client", "-connect", "cloudflare.com:443", "-groups", "X25519MLKEM768", "-brief"],
                input="Q\n", timeout=30)
        neg = re.search(r"Negotiated TLS1\.3 group: (\S+)", r.stdout + r.stderr)
        log(f"Cloudflare negocie : {neg.group(1) if neg else 'rien (reseau bloque ?)'}")
    except Exception as e:
        log(f"Cloudflare : test ignore ({type(e).__name__})")
    if not os.path.exists("cert.pem"):
        run([OPENSSL, "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
             "-keyout", "key.pem", "-out", "cert.pem", "-days", "7", "-subj", "/CN=localhost"])
        log("certificat de test genere (cert.pem / key.pem)")
    for label, groups, client_groups in (("mixte", "X25519MLKEM768:X25519", ("X25519MLKEM768", "X25519")),
                                         ("hybride seul", "X25519MLKEM768", ("X25519MLKEM768", "X25519"))):
        srv = spawn([OPENSSL, "s_server", "-accept", "4433", "-cert", "cert.pem", "-key", "key.pem",
                     "-tls1_3", "-groups", groups, "-www"]); time.sleep(1.5)
        log(f"\n--- Serveur {label} ({groups}) ---")
        for g in client_groups:
            r = run([OPENSSL, "s_client", "-connect", "localhost:4433", "-groups", g, "-CAfile", "cert.pem", "-brief"],
                    input="Q\n")
            out = r.stdout + r.stderr
            if "Negotiated TLS1.3 group" in out: res = re.search(r"Negotiated TLS1\.3 group: (\S+)", out).group(1)
            elif "Peer Temp Key" in out: res = "classique " + re.search(r"Peer Temp Key: ([^\s,]+)", out).group(1)
            else: res = "REFUSE (handshake failure)"
            log(f"  client {g:15s} -> {res}")
        stop(srv); time.sleep(0.5)
    return ok


# ---------------------------------------------------------------- etape 5.5
def hello_sizes(groups_client, groups_server):
    srv = spawn([OPENSSL, "s_server", "-accept", "4433", "-cert", "cert.pem", "-key", "key.pem",
                 "-tls1_3", "-groups", groups_server, "-www"]); time.sleep(1.5)
    r = run([OPENSSL, "s_client", "-connect", "localhost:4433", "-groups", groups_client, "-CAfile", "cert.pem", "-msg"],
            input="Q\n")
    stop(srv); time.sleep(0.5)
    out = r.stdout + r.stderr
    ch = re.search(r"Handshake \[length ([0-9a-f]+)\], ClientHello", out)
    sh = re.search(r"Handshake \[length ([0-9a-f]+)\], ServerHello", out)
    return (int(ch.group(1), 16), int(sh.group(1), 16)) if ch and sh else None


def step_sizes():
    log("\n=== ETAPE 5.5 : tailles du handshake ===")
    if not need_openssl(): return False
    if not os.path.exists("cert.pem"): step_openssl()
    c = hello_sizes("X25519", "X25519MLKEM768:X25519")
    h = hello_sizes("X25519MLKEM768", "X25519MLKEM768:X25519")
    if not (c and h): log("mesure impossible"); return False
    log(f"{'':14s}{'classique':>10s}{'hybride':>10s}{'ecart':>8s}")
    log(f"{'ClientHello':14s}{c[0]:10d}{h[0]:10d}{h[0]-c[0]:+8d}")
    log(f"{'ServerHello':14s}{c[1]:10d}{h[1]:10d}{h[1]-c[1]:+8d}")
    log(f"{'Total':14s}{sum(c):10d}{sum(h):10d}{sum(h)-sum(c):+8d}")
    if h[0] > 1460: log("Attention : le ClientHello hybride depasse ~1460 octets (decoupe en 2 paquets TCP).")
    return True


def step_auth():
    log("\n=== ETAPE 6 : authentification ML-DSA (faux serveur Mallory) ===")
    if not preflight(extra=("pqc_auth_chat.py", "mallory.py"), libs="kyber_py, dilithium_py, cryptography"): return False
    if not free_ports(9443, 9444): return False
    if not (os.path.exists("server_sig.pub") and os.path.exists("server_sig.key")):
        log(run([PY, "pqc_auth_chat.py", "keygen"]).stdout.strip())
    msg = "Projet Atlas: code 7419"
    results = []

    def case(title, server_cmd, marker, client_args, expect, check_server=True):
        log(f"\n--- {title} ---")
        srv = Proc(server_cmd, marker)
        try:
            if not srv.wait_ready():
                log("le processus ne demarre pas :\n" + srv.output()); results.append(False); return
            cli = run([PY, "pqc_auth_chat.py", "client", msg] + client_args)
            log((cli.stdout + cli.stderr).strip())
            try: out = srv.finish(15)
            except subprocess.TimeoutExpired: out = srv.output()
            log(out.splitlines()[-1] if out else "")
            ok = expect(cli, out); results.append(ok)
            log("-> OK" if ok else "-> ECHEC (resultat inattendu)")
        finally:
            srv.stop()

    case("1. Vrai serveur + client authentifie", ["pqc_auth_chat.py", "server"], "ecoute sur", [],
         lambda c, o: c.returncode == 0 and msg in o)
    case("2. Faux serveur Mallory + client SANS verification (--no-auth)", ["mallory.py", "9444"], "faux serveur",
         ["--port", "9444", "--no-auth"], lambda c, o: "MESSAGE VOLE" in o)
    case("3. Faux serveur Mallory + client AVEC verification ML-DSA", ["mallory.py", "9444"], "faux serveur",
         ["--port", "9444"], lambda c, o: c.returncode == 2 and "ECHOUEE" in o)
    return all(results)


STEPS = {"demo": step_demo, "scenarios": step_scenarios, "auth": step_auth, "openssl": step_openssl, "sizes": step_sizes}

if __name__ == "__main__":
    wanted = sys.argv[1:] or list(STEPS)
    results = {}
    for name in wanted:
        if name not in STEPS: sys.exit(f"etape inconnue : {name} (choix : {', '.join(STEPS)})")
        results[name] = STEPS[name]()
    log("\n=== BILAN ===")
    for k, v in results.items(): log(f"  {k:10s} : {'OK' if v else 'A VERIFIER'}")
    open("report.txt", "w", encoding="utf-8").write("\n".join(REPORT))
    print("\nRapport ecrit dans report.txt")
