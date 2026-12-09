"""Agrégats depuis le CSV brut. Usage : python -I agregats.py releve.csv agregats.json"""
import csv, sys, json
rows = list(csv.DictReader(open(sys.argv[1], encoding="utf-8")))
def classe(r):
    # Règle : "absent" = aucun TXT sous _dmarc (nxdomain/noanswer) ;
    # "invalide" = TXT présent mais aucun enregistrement commençant par v=DMARC1
    # (ignoré par les messageries, RFC 7489), ou plusieurs, ou p= inconnu.
    if r["nb_dmarc"] == "0" and r["statut_dmarc"] in ("nxdomain", "noanswer"): return "absent"
    if r["nb_dmarc"] != "1" or r["dmarc_p"] not in ("none","quarantine","reject"): return "invalide"
    return r["dmarc_p"]
def stats(rs):
    excl = [r for r in rs if r["statut_domaine"] == "nxdomain" or r["statut_domaine"].startswith("erreur") or r["statut_dmarc"].startswith("erreur")]
    ok = [r for r in rs if r not in excl]
    n = len(ok); c = {}
    for k in ("absent","invalide","none","quarantine","reject"): c[k] = sum(classe(r)==k for r in ok)
    c["applique"] = c["quarantine"] + c["reject"]
    c["non_applique"] = c["absent"] + c["invalide"] + c["none"]
    c["applique_pct_partiel"] = sum(classe(r) in ("quarantine","reject") and r["dmarc_pct"] not in ("","100") for r in ok)
    c["reject_100"] = sum(classe(r)=="reject" and r["dmarc_pct"] in ("","100") for r in ok)
    c["spf_absent"] = sum(r["spf"]=="non" for r in ok)
    c["spf_multiple"] = sum(int(r["nb_spf"])>1 for r in ok)
    c["spf_moins_all"] = sum(r["spf_all"]=="-all" for r in ok)
    c["mta_sts"] = sum(r["mta_sts"]=="oui" for r in ok)
    c["bimi"] = sum(r["bimi"]=="oui" for r in ok)
    c["ni_spf_ni_dmarc"] = sum(r["spf"]=="non" and classe(r)=="absent" for r in ok)
    c["sans_dmarc_valide"] = c["absent"] + c["invalide"]
    pct = {k: round(100*v/n, 1) for k, v in c.items()} if n else {}
    return {"liste": len(rs), "exclus": [r["domaine"]+":"+r["statut_domaine"]+"/"+r["statut_dmarc"] for r in excl], "n": n, "effectifs": c, "pourcentages": pct}
out = {"source": sys.argv[1], "debut": min(r["releve_utc"] for r in rows), "fin": max(r["releve_utc"] for r in rows)}
for p in ("FR","ES","DE","UK","US"): out[p] = stats([r for r in rows if r["pays"]==p])
seen = {}; 
for r in rows: seen.setdefault(r["domaine"], r)
out["TOTAL_domaines_uniques"] = stats(list(seen.values()))
json.dump(out, open(sys.argv[2], "w", encoding="utf-8"), indent=1, ensure_ascii=False)
for k in ("FR","ES","DE","UK","US","TOTAL_domaines_uniques"):
    s = out[k]; print(k, s["n"], s["effectifs"], s["pourcentages"].get("applique"), s["pourcentages"].get("non_applique"))
