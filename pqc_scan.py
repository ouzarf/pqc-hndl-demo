#!/usr/bin/env python3
"""
pqc_scan.py - Scanner « Harvest Now, Decrypt Later » : teste si des services TLS negocient un echange de cles
post-quantique (X25519MLKEM768) et genere un rapport PDF + JSON.

  python pqc_scan.py cloudflare.com example.org:8443 --authorized
  python pqc_scan.py targets.txt --client "ACME SA" --consultant "Ton nom" --contact "mail" --authorized

IMPORTANT : ne scanner que des systemes dont vous etes proprietaire ou pour lesquels vous avez une autorisation ecrite
(--authorized = vous confirmez l'avoir). Le scanner n'effectue que quelques poignees de main TLS ordinaires par service.

Pre-requis : OpenSSL >= 3.5 (variable OPENSSL_BIN si absent du PATH) et  pip install -r requirements-scan.txt
"""
import argparse, concurrent.futures as cf, datetime as dt, json, os, re, shutil, subprocess, sys

HOST_RE = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9.\-]*[A-Za-z0-9])?$")
IP_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")
PQ_GROUP, CLASSICAL_GROUPS = "X25519MLKEM768", "X25519:P-256:P-384"


# ----------------------------------------------------------------------------- openssl
def find_openssl():
    cand = os.environ.get("OPENSSL_BIN") or shutil.which("openssl")
    if not cand and os.name == "nt":
        for p in (r"C:\Program Files\OpenSSL-Win64\bin\openssl.exe", r"C:\Program Files\OpenSSL\bin\openssl.exe"):
            if os.path.exists(p): cand = p
    if not cand: sys.exit("openssl introuvable. Definir OPENSSL_BIN (ex. C:\\Program Files\\OpenSSL-Win64\\bin\\openssl.exe).")
    v = subprocess.run([cand, "version"], capture_output=True, text=True).stdout.strip()
    m = re.search(r"OpenSSL (\d+)\.(\d+)", v)
    if not m or (int(m.group(1)), int(m.group(2))) < (3, 5):
        sys.exit(f"OpenSSL >= 3.5 requis (ML-KEM). Trouve : {v or 'inconnu'}")
    return cand, v


OPENSSL = None


def sc(host, port, extra, timeout=12, stdin="Q\n"):
    cmd = [OPENSSL, "s_client", "-connect", f"{host}:{port}"] + ([] if IP_RE.match(host) else ["-servername", host]) + extra
    try:
        r = subprocess.run(cmd, input=stdin, capture_output=True, text=True, timeout=timeout, errors="replace")
        return r.stdout + r.stderr
    except subprocess.TimeoutExpired:
        return "TIMEOUT"


def handshake(host, port, proto, groups=None):
    out = sc(host, port, [proto, "-brief"] + (["-groups", groups] if groups else []))
    ok = "CONNECTION ESTABLISHED" in out and "Protocol version" in out
    g = re.search(r"Negotiated TLS1\.3 group: (\S+)", out) or re.search(r"Peer Temp Key: ([^\s,]+)", out)
    f = lambda p: (re.search(p, out).group(1) if re.search(p, out) else None)
    err = None
    if not ok:
        e = [l.strip() for l in out.splitlines() if re.search(r"error|refused|timed? ?out|TIMEOUT|unknown|no route", l, re.I)]
        raw = e[0] if e else out.strip().splitlines()[-1] if out.strip() else ""
        err = ("connexion refusee (port ferme ou filtre)" if re.search(r"refused", out, re.I)
               else "delai depasse" if re.search(r"TIMEOUT|timed? ?out", out, re.I)
               else "nom introuvable" if re.search(r"getaddrinfo|Name or service|nodename|resolution|No address", out, re.I)
               else "alerte TLS / protocole non accepte" if re.search(r"alert|handshake failure|no protocols|wrong version", out, re.I)
               else (raw[:100] or "pas de reponse"))
    return dict(ok=ok, protocol=f(r"Protocol version: (\S+)"), group=g.group(1) if g else None,
                cipher=f(r"Ciphersuite: (\S+)"), sigtype=f(r"Signature type: (\S+)"), error=err)


def cert_info(host, port):
    out = sc(host, port, ["-showcerts", "-groups", f"{PQ_GROUP}:{CLASSICAL_GROUPS}"])
    m = re.search(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", out, re.S)
    if not m: return None
    t = subprocess.run([OPENSSL, "x509", "-noout", "-subject", "-issuer", "-enddate", "-text"],
                       input=m.group(0), capture_output=True, text=True).stdout
    def g(p):
        m = re.search(p, t, re.M)
        return next((x.strip() for x in m.groups() if x), None) if m else None
    iss_line = g(r"issuer=(.+)") or ""
    issuer = (re.search(r"\bO\s*=\s*([^,/\n]+)", iss_line) or re.search(r"\bCN\s*=\s*([^,/\n]+)", iss_line))
    end = g(r"notAfter=(.+)")
    days = None
    if end:
        try: days = (dt.datetime.strptime(re.sub(r"\s+", " ", end), "%b %d %H:%M:%S %Y GMT") - dt.datetime.now(dt.timezone.utc).replace(tzinfo=None)).days
        except ValueError: pass
    key = g(r"Public Key Algorithm: (\S+)"); bits = g(r"Public-Key: \((\d+) bit\)")
    curve = g(r"ASN1 OID: (\S+)") or g(r"NIST CURVE: (\S+)")
    return dict(subject=g(r"subject=.*?CN\s*=\s*([^,\n]+)") or g(r"subject=(.+)"),
                issuer=(issuer.group(1).strip() if issuer else iss_line or None),
                not_after=end, days_left=days, sig_algo=g(r"Signature Algorithm: (\S+)"),
                key=(("RSA" if key and "rsa" in key.lower() else "EC " + (curve or "")) + (f" {bits} bits" if bits else "")).strip())


# ----------------------------------------------------------------------------- analyse
def scan_target(spec):
    host, port = spec
    pq = handshake(host, port, "-tls1_3", PQ_GROUP)
    cl = handshake(host, port, "-tls1_3", CLASSICAL_GROUPS)
    t12 = handshake(host, port, "-tls1_2")
    if pq["ok"]: verdict = "PQ_MIXED" if (cl["ok"] or t12["ok"]) else "PQ_ONLY"
    elif cl["ok"]: verdict = "CLASSICAL_TLS13"
    elif t12["ok"]: verdict = "TLS12_ONLY"
    else: verdict = "UNREACHABLE"
    r = dict(host=host, port=port, verdict=verdict, pq=pq, classical_tls13=cl, tls12=t12,
             group=(pq["group"] if pq["ok"] else cl["group"] if cl["ok"] else None),
             accepts_classical_fallback=bool(cl["ok"] or t12["ok"]), cert=None,
             error=(None if verdict != "UNREACHABLE" else (pq["error"] or cl["error"] or t12["error"])))
    if verdict != "UNREACHABLE": r["cert"] = cert_info(host, port)
    return r


def safe_scan(spec):
    try:
        return scan_target(spec)
    except Exception as e:                      # une erreur sur un service ne doit pas arreter tout le scan
        e_ = f"erreur interne : {type(e).__name__}: {e}"[:140]
        no = dict(ok=False, protocol=None, group=None, cipher=None, sigtype=None, error=e_)
        return dict(host=spec[0], port=spec[1], verdict="UNREACHABLE", pq=no, classical_tls13=no, tls12=no, group=None,
                    accepts_classical_fallback=False, cert=None, error=e_)


def parse_targets(items):
    specs, bad = [], []
    for it in items:
        lines = open(it, encoding="utf-8").read().splitlines() if os.path.isfile(it) else it.split(",")
        for l in lines:
            l = l.split("#")[0].strip()
            if not l: continue
            l = re.sub(r"^https?://", "", l).split("/")[0]
            h, _, p = l.partition(":")
            if HOST_RE.match(h) and (not p or p.isdigit()): specs.append((h.lower(), int(p) if p else 443))
            else: bad.append(l)
    return list(dict.fromkeys(specs)), bad


# ----------------------------------------------------------------------------- rapport
VERD = {  # libelle, priorite, couleur
    "PQ_ONLY": ("Hybride impose", "OK", "#16A34A"),
    "PQ_MIXED": ("Hybride actif, repli classique autorise", "Faible", "#65A30D"),
    "CLASSICAL_TLS13": ("Classique seulement (exposé HNDL)", "Moyenne", "#D97706"),
    "TLS12_ONLY": ("TLS 1.2 seulement", "Élevée", "#DC2626"),
    "UNREACHABLE": ("Injoignable", "N/A", "#6B7280"),
}
RECO = {
    "TLS12_ONLY": ("TLS 1.2 uniquement - priorité élevée",
        "Ces services ne peuvent pas négocier d'échange de clés post-quantique : TLS 1.2 ne le prévoit pas. Il faut d'abord "
        "activer TLS 1.3 (mise à jour du serveur web, du reverse proxy ou de la bibliothèque TLS), puis le groupe hybride.",
        "ssl_protocols TLSv1.2 TLSv1.3;   # nginx : ajouter TLSv1.3"),
    "CLASSICAL_TLS13": ("TLS 1.3 classique - priorité moyenne",
        "TLS 1.3 est actif mais l'échange de clés reste classique : un attaquant qui enregistre le trafic aujourd'hui pourra le "
        "déchiffrer avec un ordinateur quantique. Passer à OpenSSL 3.5 ou plus (ou à un proxy / CDN compatible) et activer le "
        "groupe hybride. La priorité réelle dépend de la durée de confidentialité des données échangées.",
        "# nginx (construit avec OpenSSL 3.5+)\nssl_ecdh_curve X25519MLKEM768:X25519;\n\n"
        "# Apache httpd (a verifier selon la version)\nSSLOpenSSLConfCmd Curves X25519MLKEM768:X25519"),
    "PQ_MIXED": ("Hybride actif avec repli classique - priorité faible",
        "Les clients récents négocient l'hybride, mais les anciens clients (ou un attaquant qui force le repli) restent en "
        "classique. Mesurer la part de trafic classique dans les journaux, puis imposer l'hybride seul sur les services "
        "sensibles quand elle devient négligeable.",
        "ssl_ecdh_curve X25519MLKEM768;   # hybride seul (nginx) - refuse les clients sans ML-KEM"),
    "PQ_ONLY": ("Hybride imposé - aucune action",
        "Aucun repli classique n'a été détecté. Surveiller la compatibilité des clients et prévoir la migration des "
        "certificats (ML-DSA) à moyen terme.", None),
    "UNREACHABLE": ("Services injoignables",
        "Vérifier le nom, le port, le pare-feu ou l'ouverture depuis l'extérieur, puis relancer le scan.", None),
}


def build_pdf(results, meta, path):
    from reportlab.lib.pagesizes import A4
    from reportlab.lib import colors
    from reportlab.lib.units import cm
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, Preformatted, PageBreak, KeepTogether
    ss = getSampleStyleSheet(); INK, ACC, LIGHT = colors.HexColor("#1F2937"), colors.HexColor("#0F766E"), colors.HexColor("#F0FDFA")
    T = ParagraphStyle("T", parent=ss["Title"], fontSize=24, leading=30, textColor=ACC, alignment=0, spaceAfter=6)
    ST = ParagraphStyle("ST", parent=ss["Normal"], fontSize=11, textColor=colors.HexColor("#6B7280"), spaceAfter=12)
    H = ParagraphStyle("H", parent=ss["Heading1"], fontSize=14, textColor=ACC, spaceBefore=12, spaceAfter=6)
    H2 = ParagraphStyle("H2", parent=ss["Heading2"], fontSize=11, textColor=INK, spaceBefore=8, spaceAfter=3)
    B = ParagraphStyle("B", parent=ss["Normal"], fontSize=9.5, leading=13.5, textColor=INK, spaceAfter=5)
    CELL = ParagraphStyle("CELL", parent=B, fontSize=8, leading=10.5, spaceAfter=0)
    CELLH = ParagraphStyle("CELLH", parent=CELL, fontName="Helvetica-Bold", textColor=colors.white)
    CODE = ParagraphStyle("CODE", fontName="Courier", fontSize=8, leading=10.5, backColor=LIGHT, borderPadding=5, leftIndent=4, spaceBefore=3, spaceAfter=8)
    esc = lambda s: str(s if s is not None else "-").replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    P = lambda s, st=B: Paragraph(s, st)

    def table(rows, widths, head=True, zebra=True):
        data = [[c if not isinstance(c, str) else Paragraph(c, CELLH if (head and i == 0) else CELL) for c in r] for i, r in enumerate(rows)]
        t = Table(data, colWidths=widths, repeatRows=1 if head else 0)
        st = [("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#D1D5DB")), ("VALIGN", (0, 0), (-1, -1), "TOP"),
              ("TOPPADDING", (0, 0), (-1, -1), 3), ("BOTTOMPADDING", (0, 0), (-1, -1), 3)]
        if head: st.append(("BACKGROUND", (0, 0), (-1, 0), ACC))
        if zebra: st.append(("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, LIGHT]))
        t.setStyle(TableStyle(st)); return t

    n = len(results); cnt = {k: sum(r["verdict"] == k for r in results) for k in VERD}
    pq = cnt["PQ_ONLY"] + cnt["PQ_MIXED"]; reach = n - cnt["UNREACHABLE"]
    s = [P("Diagnostic Harvest Now, Decrypt Later", T),
         P(f"Préparation à la cryptographie post-quantique - {esc(meta['client'])}", ST),
         table([["Client", esc(meta["client"])], ["Date du scan", meta["date"]], ["Réalisé par", esc(meta["consultant"])],
                ["Contact", esc(meta["contact"])], ["Périmètre", f"{n} service(s) TLS testé(s) depuis l'extérieur"],
                ["Outil", f"pqc_scan.py - {esc(meta['openssl'])}"]], [3.5*cm, 13.5*cm], head=False)]
    s += [P("1. Synthèse", H)]
    if reach:
        s.append(P(f"<b>{pq} service(s) sur {reach} joignable(s)</b> négocient déjà un échange de clés hybride post-quantique "
                   f"(X25519MLKEM768). <b>{cnt['CLASSICAL_TLS13'] + cnt['TLS12_ONLY']}</b> restent exposés à l'attaque "
                   "« récolter maintenant, déchiffrer plus tard » : le trafic enregistré aujourd'hui pourra être lu quand un "
                   "ordinateur quantique existera."))
    else:
        s.append(P("Aucun service n'a pu être joint : vérifier les noms, ports et pare-feu."))
    s.append(table([["Verdict", "Services"]] + [[f'<font color="{VERD[k][2]}"><b>{VERD[k][0]}</b></font>', str(cnt[k])] for k in VERD if cnt[k]],
                   [11*cm, 6*cm]))
    s += [Spacer(1, 6), P("2. Résultats par service", H)]
    rows = [["Service", "Verdict", "Groupe négocié", "TLS 1.2", "Certificat", "Priorité"]]
    for r in results:
        c = r["cert"] or {}
        cert = esc(f"{c.get('key', '-')}") + (f"<br/>expire dans {c['days_left']} j" if c.get("days_left") is not None else "")
        if c.get("days_left") is not None and c["days_left"] < 30: cert = f'<font color="#DC2626">{cert}</font>'
        lab, prio, col = VERD[r["verdict"]]
        rows.append([esc(f"{r['host']}:{r['port']}"), f'<font color="{col}"><b>{lab}</b></font>', esc(r["group"] or "-"),
                     "oui" if r["tls12"]["ok"] else "non", cert, f'<font color="{col}"><b>{prio}</b></font>'])
    s.append(table(rows, [3.4*cm, 4.0*cm, 3.2*cm, 1.2*cm, 3.4*cm, 1.8*cm]))
    s.append(P("Priorité : indicateur technique. La priorité réelle dépend de la durée pendant laquelle les données échangées "
               "doivent rester confidentielles.", ParagraphStyle("n", parent=B, fontSize=8, textColor=colors.HexColor("#6B7280"), spaceBefore=4)))
    unreachable = [r for r in results if r["verdict"] == "UNREACHABLE"]
    if unreachable:
        s.append(P("Services injoignables : " + "; ".join(esc(f"{r['host']}:{r['port']} ({r['error']})") for r in unreachable), B))

    s += [PageBreak(), P("3. Recommandations", H)]
    for k in ("TLS12_ONLY", "CLASSICAL_TLS13", "PQ_MIXED", "PQ_ONLY", "UNREACHABLE"):
        if not cnt[k]: continue
        title, text, snippet = RECO[k]
        hosts = ", ".join(esc(f"{r['host']}:{r['port']}") for r in results if r["verdict"] == k)
        blk = [P(f'<font color="{VERD[k][2]}">{esc(title)}</font>', H2), P(f"<b>Concerné :</b> {hosts}"), P(esc(text))]
        if snippet: blk.append(Preformatted(snippet, CODE))
        s.append(KeepTogether(blk))
    s += [P("Au-delà du web", H2),
          P("Ce scan ne couvre que les services TLS publics. Les VPN, SSH, messageries, API internes, sauvegardes et le "
            "chiffrement des données au repos doivent être inventoriés séparément. AES-256 reste suffisant pour les données "
            "au repos ; le risque porte sur l'échange de clés.")]
    s += [KeepTogether([P("4. Plan d'action proposé", H),
          table([["#", "Action"],
                 ["1", "Inventorier les données à confidentialité longue durée (plus de 10 ans) et les services qui les transportent."],
                 ["2", "Mettre à jour les serveurs / proxys vers OpenSSL 3.5+ ou activer l'option du CDN."],
                 ["3", "Activer X25519MLKEM768:X25519, puis mesurer la part de clients encore en classique."],
                 ["4", "Imposer l'hybride seul sur les services sensibles ; tester pare-feu et équipements (ClientHello plus gros, environ 1 500 octets)."],
                 ["5", "Planifier la migration des certificats vers ML-DSA (moins urgent : une signature ne se récolte pas pour être cassée plus tard)."],
                 ["6", "Relancer ce scan après chaque changement pour suivre l'avancement."]], [0.8*cm, 16.2*cm])])]
    s += [P("5. Méthode et limites", H),
          P("Pour chaque service, trois poignées de main TLS ordinaires sont effectuées avec OpenSSL : (a) TLS 1.3 en proposant "
            "uniquement X25519MLKEM768, (b) TLS 1.3 avec des groupes classiques (X25519, P-256, P-384), (c) TLS 1.2. Le certificat "
            "présenté est lu pour information. Aucune donnée n'est envoyée ni extraite."),
          P("<b>Limites.</b> Résultats valables à la date du scan et depuis le point de mesure utilisé. Un CDN ou un répartiteur de "
            "charge peut répondre différemment selon la région ou le client. Un service qui n'accepte pas le hybride est "
            "classé « classique » même si une évolution est prévue. Le scan n'évalue pas la sécurité globale des systèmes et ne "
            "remplace pas un audit complet."),
          P("<b>Cadre.</b> Scan réalisé avec l'autorisation du propriétaire des systèmes testés.")]

    def footer(c, d):
        c.saveState(); c.setFont("Helvetica", 8); c.setFillColor(colors.HexColor("#9CA3AF"))
        c.drawString(2*cm, 1.2*cm, f"Diagnostic HNDL - {meta['client']} - {meta['date']}"); c.drawRightString(A4[0]-2*cm, 1.2*cm, f"Page {d.page}"); c.restoreState()
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    SimpleDocTemplate(path, pagesize=A4, leftMargin=2*cm, rightMargin=2*cm, topMargin=2*cm, bottomMargin=2*cm,
                      title=f"Diagnostic HNDL - {meta['client']}", author=meta["consultant"]).build(s, onFirstPage=footer, onLaterPages=footer)


# ----------------------------------------------------------------------------- main
def main():
    global OPENSSL
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("targets", nargs="+", help="hotes (host[:port]), liste separee par des virgules, ou fichier texte (un hote par ligne)")
    ap.add_argument("--client", default="Client"); ap.add_argument("--consultant", default="")
    ap.add_argument("--contact", default=""); ap.add_argument("--out", help="prefixe de sortie (sans extension)")
    ap.add_argument("--workers", type=int, default=6)
    ap.add_argument("--authorized", action="store_true", help="je confirme avoir l'autorisation de tester ces systemes")
    a = ap.parse_args()
    if not a.authorized:
        sys.exit("Confirmez que vous avez l'autorisation du proprietaire des systemes en ajoutant --authorized.")
    OPENSSL, ver = find_openssl()
    specs, bad = parse_targets(a.targets)
    if bad: print("Cibles ignorees (format invalide) :", ", ".join(bad))
    if not specs: sys.exit("Aucune cible valide.")
    print(f"{ver}\nScan de {len(specs)} service(s)...")
    with cf.ThreadPoolExecutor(max_workers=max(1, a.workers)) as ex: results = list(ex.map(safe_scan, specs))
    order = {"TLS12_ONLY": 0, "CLASSICAL_TLS13": 1, "PQ_MIXED": 2, "PQ_ONLY": 3, "UNREACHABLE": 4}
    results.sort(key=lambda r: (order[r["verdict"]], r["host"]))
    for r in results: print(f"  {r['host']}:{r['port']:<5} {VERD[r['verdict']][0]:45s} groupe={r['group'] or '-'}")
    today = dt.date.today().isoformat()
    slug = re.sub(r"[^a-z0-9]+", "-", a.client.lower()).strip("-") or "client"
    base = a.out or os.path.join("reports", f"{slug}-{today}")
    meta = dict(client=a.client, consultant=a.consultant or "-", contact=a.contact or "-", date=today, openssl=ver.split(" (")[0])
    os.makedirs(os.path.dirname(os.path.abspath(base)), exist_ok=True)
    json.dump(dict(meta=meta, results=results), open(base + ".json", "w", encoding="utf-8"), indent=2, ensure_ascii=False)
    try:
        build_pdf(results, meta, base + ".pdf"); print(f"\nRapport PDF : {base}.pdf\nDonnees     : {base}.json")
    except ImportError:
        print(f"\nreportlab manquant : pip install -r requirements-scan.txt   (JSON ecrit : {base}.json)")


if __name__ == "__main__":
    main()
