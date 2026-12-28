# Task 3: Threat Hunt in DNS Logs

Offline DNS hunt deliverables for the fictional Ghatpath Coach Lines dataset.

## Files

- `findings.csv` — four confirmed hypotheses and four contextual benign look-alikes.
- `blocklist.txt` — recommended registered domains only; no changes were applied.
- `detections.md` — H1, H2, and H3 logic, thresholds, observed alert counts, and false-alarm counts.
- `HUNT-REPORT.md` — evidence, timelines in IST, data-quality handling, and recommendations.
- `starter/dnshunt.py` — parsers, DNS helpers, and timestamp-aware IP-to-host mapping.
- `analysis/run_hunt.py` — standard-library analysis that regenerates the outputs from a local copy of the kit.
- `analysis/dns_analysis.ipynb` — notebook entry point for running the same offline analysis.

The original log files and reconstructed tunnel content are intentionally excluded.
The analysis script makes no network requests and retains reconstructed bytes in
memory only. Do not copy raw DNS logs or decoded data into this repository.

## Run locally

Keep the original extracted task kit in a separate local folder. From this
repository root, use:

```powershell
python analysis/run_hunt.py --data-dir "C:\path\to\torodo-cyber-security-task-3"
```

The folder passed to `--data-dir` must contain the kit's `logs\` and `network\`
directories. The script rewrites the four report outputs in this repository.

The starter parser tests can be run from the local extracted kit:

```powershell
python starter/test_dnshunt.py -v
```

To format-check the generated CSV and blocklist, run the kit's checker from the
input-kit root:

```powershell
python tools/check_hunt.py "..\ghatpath-dns-hunt\findings.csv" "..\ghatpath-dns-hunt\blocklist.txt"
```

## Validation results

Starter helper tests (Python 3.14.6):

```text
test_entropy ... ok
test_parse_hq_damaged ... ok
test_parse_hq_ok ... ok
test_registered_domain ... ok
test_host_at ... ok
test_normalise ... ok
test_parse_depot_damaged ... ok
test_parse_depot_ok ... ok

Ran 8 tests
OK
```

Kit format checker:

```text
PASS  findings.csv header is exactly: finding_id,hypothesis,verdict,hostname,domain,first_seen_ist,last_seen_ist,query_count,key_metric,evidence
PASS  every row has 10 columns
PASS  finding_id values look like H-01 and are unique
PASS  hypothesis is H1, H2, H3 or H4
PASS  every hypothesis has at least one row
PASS  verdict is malicious, benign or needs_follow_up
PASS  at least four benign rows (you have 4)
PASS  every hostname is in assets.csv (or a pattern/ALL that matches one)
PASS  domain is a registered domain such as fastcdn.example
PASS  first/last seen are YYYY-MM-DD HH:MM:SS, inside the hunt window, first <= last
PASS  query_count is a whole number above 0
PASS  key_metric looks like name=value
PASS  every row has evidence (20+ characters)
PASS  blocklist.txt has domains (6)
PASS  blocklist lines are lower-case registered domains ending in .example, no wildcards
PASS  blocklist has no duplicates
PASS  blocklist does not block a company or known-vendor domain
PASS  every blocked domain appears in the logs

18 PASS, 0 FAIL
```

The checker was run against the local synthetic kit; the kit and its logs are
not part of this repository.

## Hunt outcome

The analysis confirmed beacon-like activity on `BGM-CTR-02`, DGA-like activity
on `HQ-LT-ACC07`, rare-domain activity preceding that DGA behavior, and TXT
tunnelling indicators on `HQ-SRV-RPT01`. Findings identify devices using the
DHCP lease valid at the event time, not an IP-only guess. Domain blocks are
recommendations for an authorized owner to review and apply.
