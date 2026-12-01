#!/usr/bin/env python
"""Étude DMARC / SPF / certificats : lectures DNS et TLS publiques uniquement.

NOTE : le script d'origine de l'étude .fr/.co.uk est introuvable dans le dépôt ; celui-ci le réécrit d'après la méthode publiée (docs/contenu/etudes/dmarc-2026-11.md).
Usage : python -I etude_dmarc.py list.csv output.json  (500 premiers .fr + 500 premiers .co.uk ; option --suffixe .es --n 1000 pour un autre pays)
 - liste.csv : classement Tranco (rang,domaine), lu dans l'ordre des rangs.
 - sortie.json : totaux agrégés, aucun nom de domaine.
 - --brut : une ligne par domaine, SANS nom (numéro d'ordre seulement), pour contrôle.
Un domaine à la fois, pause entre deux. Rien d'autre que : TXT _dmarc, TXT (SPF), MX,
et une connexion TLS ordinaire sur 443 pour lire la date d'expiration.
"""
import argparse, csv, datetime, json, socket, ssl, sys, time
import dns.resolver, dns.exception
from cryptography import x509

MECA = {"all", "include", "a", "mx", "ptr", "ip4", "ip6", "exists", "redirect", "exp"}
AVEC_REQUETE = {"include", "a", "mx", "ptr", "exists", "redirect"}

res = dns.resolver.Resolver(configure=False)
res.nameservers = ["1.1.1.1", "9.9.9.9"]
res.timeout, res.lifetime = 4, 8

def txt(nom):
    """(statut, [textes]) ; statut ok | vide | erreur"""
    try:
        r = res.resolve(nom, "TXT")
        return "ok", ["".join(s.decode("utf-8", "replace") for s in x.strings) for x in r]
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return "vide", []
    except (dns.exception.Timeout, dns.resolver.NoNameservers, dns.resolver.YXDOMAIN, dns.name.LabelTooLong, dns.name.EmptyLabel):
        return "erreur", []

def mx(nom):
    try:
        res.resolve(nom, "MX"); return True
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return False
    except Exception:
        return None

def spf_etat(textes):
    spf = [t for t in textes if t.lower().startswith("v=spf1")]
    if not spf: return "absent"
    if len(spf) > 1: return "invalide"
    termes = spf[0].split()[1:]
    n = 0
    for t in termes:
        t = t.lstrip("+-~?")
        if t.startswith("redirect="): m, n = "redirect", n + 1; continue
        if t.startswith("exp="): continue
        m = t.split(":")[0].split("/")[0].split("=")[0].lower()
        if m not in MECA: return "invalide"
        if m in AVEC_REQUETE: n += 1
    return "invalide" if n > 10 else "ok"

def dmarc_pol(textes):
    d = [t for t in textes if t.lower().replace(" ", "").startswith("v=dmarc1")]
    if not d: return "aucun"
    for part in d[0].split(";"):
        k, _, v = part.strip().partition("=")
        if k.strip().lower() == "p":
            v = v.strip().lower()
            return v if v in ("none", "quarantine", "reject") else "aucun"
    return "aucun"

def cert(nom):
    """jours restants, ou None si injoignable"""
    try:
        ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection((nom, 443), timeout=6) as s:
            with ctx.wrap_socket(s, server_hostname=nom) as t:
                der = t.getpeercert(True)
        fin = x509.load_der_x509_certificate(der).not_valid_after_utc
        return (fin - datetime.datetime.now(datetime.timezone.utc)).total_seconds() / 86400
    except Exception:
        return None

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("liste"); ap.add_argument("sortie")
    ap.add_argument("--suffixe", help="une seule extension (ex. .es) au lieu de .fr + .co.uk")
    ap.add_argument("--n", type=int, default=500, help="domaines gardés par extension (500 par défaut)")
    ap.add_argument("--pause", type=float, default=0.3); ap.add_argument("--brut")
    a = ap.parse_args()
    suffixes = [a.suffixe] if a.suffixe else [".fr", ".co.uk"]
    gardes = {s: [] for s in suffixes}
    with open(a.liste, encoding="utf-8") as f:
        for rang, d in csv.reader(f):
            for s in suffixes:
                if d.endswith(s) and len(gardes[s]) < a.n:
                    gardes[s].append(d)
            if all(len(v) >= a.n for v in gardes.values()): break
    doms = [(s, d) for s in suffixes for d in gardes[s]]
    brut = open(a.brut, "w", encoding="utf-8") if a.brut else None
    cles = dict(dns_exploitable=0, dns_erreur=0, dmarc_aucun=0, dmarc_none=0, dmarc_quarantine=0, dmarc_reject=0,
                spf_absent=0, spf_invalide=0, mx_present=0, joignables_443=0, cert_moins_30j=0, cert_expire=0)
    par = {s: dict(echantillon=len(gardes[s]), **cles) for s in suffixes}
    for i, (s, d) in enumerate(doms, 1):
        c = par[s]
        st, tx = txt("_dmarc." + d)
        st2, tx2 = txt(d)
        ligne = {"i": i, "ext": s}
        if st == "erreur" or st2 == "erreur":
            c["dns_erreur"] += 1; ligne["dns"] = "erreur"
        else:
            c["dns_exploitable"] += 1
            p = dmarc_pol(tx); c["dmarc_" + p] += 1; ligne["dmarc"] = p
            e = spf_etat(tx2); ligne["spf"] = e
            if e != "ok": c["spf_" + e] += 1
            m = mx(d); ligne["mx"] = m
            if m: c["mx_present"] += 1
        j = cert(d); ligne["cert_jours"] = None if j is None else round(j, 1)
        if j is not None:
            c["joignables_443"] += 1
            if j < 0: c["cert_expire"] += 1
            elif j < 30: c["cert_moins_30j"] += 1
        if brut: brut.write(json.dumps(ligne) + chr(10)); brut.flush()
        time.sleep(a.pause)
    total = {k: sum(c[k] for c in par.values()) for k in ["echantillon"] + list(cles)}
    total["par_extension"] = par
    total["date"] = datetime.date.today().isoformat()
    total["source"] = "Tranco " + a.liste.replace(chr(92), "/").split("/")[-1]
    json.dump(total, open(a.sortie, "w"), indent=2)
    print(json.dumps(total))

if __name__ == "__main__":
    main()
