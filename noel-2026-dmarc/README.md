# Christmas 2026: DMARC of 488 large online shops

On 9 December 2026, between 15:09:53 and 15:32:43 UTC, we read the public DNS of about 100 well-known online shops in each of five countries (France, Spain, Germany, the United Kingdom, the United States).

**Headline: 125 of 488 shops (25.6%) did not ask mailbox providers to block fake emails sent in their name** (no valid DMARC record, or `p=none`). France: 35 of 98 (35.7%). United States: 11 of 104 (10.6%).

This folder holds everything needed to check the figures and to run the measurement again: the domain list, the two scripts and the aggregated results.

## Files

| File | Content |
|---|---|
| `liste-brute.txt` | One line per country: the country code, then the domains (FR 98, ES 95, DE 99, UK 102, US 104; 498 entries, 489 unique domains). |
| `releve_dns.py` | DNS measurement script (TXT queries only). Writes one CSV row per country and domain. |
| `agregats.py` | Builds the aggregated JSON from that CSV. |
| `agregats-2026-12-09.json` | Aggregated counts and percentages per country and for all unique domains, as measured on 9 December 2026. |
| `visuels/en/`, `visuels/fr/` | Five 1080 x 1080 charts in English and French, built only from the aggregated JSON. |

The raw per-domain CSV of 9 December is **not published**, on purpose: it would name individual shops whose email protection is weak, at the busiest phishing season of the year. Only aggregates are released. Anyone can rebuild a per-domain view of today's DNS with the script, since the data is public.

## Method

- **Lists.** About 100 well-known online shops per country, chosen by us from public rankings and household names. The French list is guided by the ECDB Top 100 France 2025 (only its top 10 is public). This is an editorial selection, not an official ranking. No free and complete ranking of 100 shops per country was found for Spain, Germany, the UK or the US.
- **Data.** Public DNS TXT queries only, for each domain: the domain itself (SPF), `_dmarc.<domain>`, `_mta-sts.<domain>` and `default._bimi.<domain>`. Resolvers: Quad9 (9.9.9.9) and Cloudflare (1.1.1.1). One query at a time, 0.25 s pause before each query (at most 4 per second). No request to any shop's website or mail server, no port scan, no test email.
- **Counting rule.** A domain counts as "no blocking asked" (`non_applique`) if:
  - its `_dmarc` name has no TXT record (`absent`: NXDOMAIN or no answer), or
  - TXT records exist there, but not exactly one record starting with `v=DMARC1` with a known `p=` value (`invalide`; mailbox providers ignore such records, RFC 7489), or
  - its policy is `p=none` (`none`).

  `quarantine` and `reject` count as blocking (`applique`), whatever their `pct`. Shops that block with `pct` below 100 are counted separately (`applique_pct_partiel`).
- **Unique domains.** A domain listed in several countries (global marketplaces) counts once in the total (`TOTAL_domaines_uniques`).
- **Exclusions.** A domain is excluded when its DNS gave no usable answer (NXDOMAIN on the domain, or a resolver error on the domain or on `_dmarc`). On 9 December one Spanish domain was excluded (listed in `exclus`), so Spain counts 94 measured domains out of 95 and the total 488 out of 489.
- **Check.** All figures were counted twice from the raw CSV: with `agregats.py` and with an independent recount in another language. Both gave the same numbers.

## JSON keys

Keys are in French. `liste`: domains listed; `exclus`: excluded domains with the DNS status; `n`: domains measured. In `effectifs` (counts) and `pourcentages` (percent of `n`, one decimal):

| Key | Meaning |
|---|---|
| `absent` | no TXT record under `_dmarc` |
| `invalide` | TXT present but no single valid `v=DMARC1` record |
| `none`, `quarantine`, `reject` | DMARC policy `p=` |
| `applique` / `non_applique` | blocking asked (`quarantine` + `reject`) / not asked (`absent` + `invalide` + `none`) |
| `applique_pct_partiel` | blocking policy with `pct` below 100 |
| `reject_100` | `p=reject` applied to all mail |
| `sans_dmarc_valide` | `absent` + `invalide` |
| `spf_absent`, `spf_multiple` | no SPF record / more than one SPF record |
| `spf_moins_all` | SPF ending in `-all` |
| `mta_sts` | `_mta-sts` TXT record starting with `v=STSv1` |
| `bimi` | `default._bimi` TXT record starting with `v=BIMI1` |
| `ni_spf_ni_dmarc` | neither SPF nor any DMARC record |

## Reproduce

Requires Python 3.9 or later and dnspython.

```sh
pip install dnspython
python releve_dns.py liste-brute.txt releve.csv     # about 25 minutes, 4 queries per domain
python agregats.py releve.csv agregats.json
```

`releve.csv` is your own snapshot (column names are in French: `pays` = country, `domaine` = domain, `releve_utc` = time of the query). DNS records change every day, so a new run will not give exactly the numbers of 9 December 2026; the method and the counting rule are the same.

## Limits

- **No DMARC does not mean hacked**, and it does not mean a shop's customers were defrauded. Mailbox providers have other filters.
- Only the main domain of each shop was measured. A shop may send mail from other domains.
- About 100 shops per country is a small sample: one shop moves a country's figure by about one point.
- The lists are an editorial selection, not a representative sample of all e-commerce.
- A snapshot of one day: any policy can change tomorrow.

## Licence

- Code (`releve_dns.py`, `agregats.py`): MIT License, see `LICENSE` at the root of this repository.
- Data and charts (`liste-brute.txt`, `agregats-2026-12-09.json`, `visuels/`): Creative Commons Attribution 4.0 International (CC BY 4.0), https://creativecommons.org/licenses/by/4.0/. Credit: "AttackScout, Christmas 2026 DMARC study, https://attackscout.com".

Check your own domain for free: https://attackscout.com/en?utm_source=github&utm_campaign=noel-dmarc
