# DMARC, SPF and certificate study script

Reproduces the AttackScout study "DMARC, SPF and certificates on 1,000 well-known domains".
Only public DNS lookups and one ordinary TLS handshake per domain. No crawling, no port scan, no login.

## Run

```
pip install dnspython cryptography
python -I etude_dmarc.py list.csv output.json
```

- `list.csv`: the Tranco ranking (`rank,domain` per line, e.g. `top-1m.csv`). Study source: the list downloaded on 26 November 2026 from https://tranco-list.eu
- `output.json`: aggregated counts only, no domain name.
- Default sample: the first 500 `.fr` and the first 500 `.co.uk` domains in rank order (the published study).
- Other countries: `--suffixe .es --n 1000` (first 1,000 `.es` domains). Other options: `--pause 0.3` (seconds between domains), `--brut file.jsonl` (one line per domain, numbered, without the name).

## Method

For each domain, one at a time, with a pause between domains:

1. TXT `_dmarc.<domain>`: the DMARC policy is the `p=` tag (`none`, `quarantine`, `reject`); no record or no valid `p=` counts as "no record".
2. TXT `<domain>`: SPF is "absent" without a `v=spf1` record, "invalid" with several `v=spf1` records, a term that is not a valid SPF mechanism, or more than 10 lookup-causing terms (`include`, `a`, `mx`, `ptr`, `exists`, `redirect`) counted on the record itself.
3. MX `<domain>`: present or not.
4. One TLS connection on port 443 to the bare domain name (6 s timeout, certificate not validated) to read the expiry date: "expiring" under 30 days, "expired" below 0.
5. A domain whose TXT lookups return a timeout or SERVFAIL is counted as a DNS error and excluded from the DMARC and SPF percentages. Certificate percentages use the sites that answered on port 443.

Resolvers: 1.1.1.1 and 9.9.9.9. Percentages in the study are rounded to one decimal.

## Limits

- Popular domains are better managed than the typical small business; the real picture for small companies is probably worse.
- Ranking measures traffic, not company size; a country extension is only a proxy for that country's sites.
- The sending domain can differ from the website domain; a missing record on the web domain is not always a problem.
- The SPF check is syntactic and does not follow `include` chains recursively.
- The certificate is read on the bare domain name only; sites that answer only on `www`, or not at all, count as unreachable; a CDN can serve another certificate to a browser.
- One measurement on one day: an expiring certificate may be renewed automatically the next day.
- This script is a rewrite from the published method: the original script was not kept. See "Verification" for the comparison with the published figures.

## Verification

Re-run on 1 December 2026 with the exact command above on the same Tranco list (26 November), 500 `.fr` + 500 `.co.uk`, against the figures published on 26 November (995 domains with a usable DNS answer, 5 DNS errors, both identical):

| Figure | Published | Re-run | Gap |
|---|---|---|---|
| Enforcing DMARC (`quarantine` + `reject`) | 59.3% | 59.6% | 0.3 pt |
| No enforcing DMARC | 40.7% | 40.4% | 0.3 pt |
| No record | 17.0% | 16.8% | 0.2 pt |
| `p=none` | 23.7% | 23.6% | 0.1 pt |
| `p=quarantine` | 20.6% | 20.7% | 0.1 pt |
| `p=reject` | 38.7% | 38.9% | 0.2 pt |
| SPF absent | 10.1% | 10.1% | 0.0 pt |
| SPF invalid | 1.0% | 0.5% | 0.5 pt |
| MX present | 83.1% | 83.6% | 0.5 pt |
| Certificate under 30 days (816 reachable sites; published: 818) | 5.6% | 5.6% | 0.0 pt |
| Certificate expired | 0.6% | 0.6% | 0.0 pt |

All gaps are under 2 points. The remaining differences are consistent with a measurement taken five days later (DNS records and certificates change) and with the original script not being kept. The raw totals are in `verif-fr-couk-2026-12.json`.
