"""Relevé DNS passif (TXT seulement) : SPF, DMARC, MTA-STS, BIMI.
Usage : python -I releve_dns.py liste-brute.txt releve.csv
Au plus 4 requêtes par seconde, une à la fois, résolveurs publics."""
import csv, sys, time, datetime
import dns.resolver

res = dns.resolver.Resolver(configure=False)
res.nameservers = ["9.9.9.9", "1.1.1.1"]
res.timeout = 4; res.lifetime = 8

def txt(name):
    time.sleep(0.25)
    try:
        ans = res.resolve(name, "TXT")
        return "ok", [b"".join(r.strings).decode("utf-8", "replace") for r in ans]
    except dns.resolver.NXDOMAIN:
        return "nxdomain", []
    except dns.resolver.NoAnswer:
        return "noanswer", []
    except Exception as e:
        return "erreur:" + type(e).__name__, []

def tags(rec):
    d = {}
    for part in rec.split(";"):
        if "=" in part:
            k, v = part.split("=", 1)
            d[k.strip().lower()] = v.strip()
    return d

rows = []
for line in open(sys.argv[1], encoding="utf-8"):
    p = line.split()
    if not p: continue
    for dom in p[1:]:
        rows.append((p[0], dom))

out = open(sys.argv[2], "w", newline="", encoding="utf-8")
w = csv.writer(out)
w.writerow(["pays","domaine","releve_utc","statut_domaine","spf","spf_all","nb_spf","statut_dmarc","nb_dmarc","dmarc_p","dmarc_sp","dmarc_pct","dmarc_rua","mta_sts","bimi","dmarc_brut"])
for pays, dom in rows:
    t = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    st, recs = txt(dom)
    spfs = [r for r in recs if r.lower().startswith("v=spf1")]
    spf_all = ""
    if len(spfs) == 1:
        toks = spfs[0].lower().split()
        for tk in toks:
            if tk.endswith("all"): spf_all = tk
        if not spf_all and any(tk.startswith("redirect=") for tk in toks): spf_all = "redirect"
    dst, drecs = txt("_dmarc." + dom)
    dm = [r for r in drecs if r.lower().replace(" ", "").startswith("v=dmarc1")]
    p = sp = pct = rua = ""
    if len(dm) == 1:
        tg = tags(dm[0]); p = tg.get("p", "").lower(); sp = tg.get("sp", "").lower(); pct = tg.get("pct", ""); rua = "oui" if tg.get("rua") else "non"
    mst, mrecs = txt("_mta-sts." + dom)
    mta = "oui" if any(r.lower().startswith("v=stsv1") for r in mrecs) else "non"
    bst, brecs = txt("default._bimi." + dom)
    bimi = "oui" if any(r.lower().replace(" ", "").startswith("v=bimi1") for r in brecs) else "non"
    w.writerow([pays, dom, t, st, "oui" if spfs else "non", spf_all, len(spfs), dst, len(dm), p, sp, pct, rua, mta, bimi, dm[0] if len(dm)==1 else ""])
    out.flush()
out.close()
