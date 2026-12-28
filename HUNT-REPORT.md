# DNS Threat Hunt Report

## Summary
- Confirmed beacon-like DNS on BGM-CTR-02, DGA-like activity on HQ-LT-ACC07, and tunnelling on HQ-SRV-RPT01.
- The rare invoice-themed domain on HQ-LT-ACC07 preceded the DGA burst by about four minutes.
- The TXT tunnel reconstructed to 72657 UTF-8 CSV bytes (1201 rows including the header); content is not published.
- Recommend incident response and carefully approved resolver controls; this hunt applied no blocks or system changes.

## Method and data quality
HQ timestamps are UTC; depot resolver timestamps are IST; DHCP leases are UTC. All timestamps were timezone-aware, names lower-cased with trailing dots removed, and every event mapped to the hostname holding its IP at that time. Exact duplicate lines were removed before analysis.

| Log | Parsed | Exact duplicates | Damaged lines | Largest inter-record gap (minutes) |
|---|---:|---:|---:|---:|
| depot | 37771 | 57 | 2 | 7.11 |
| hq | 82834 | 0 | 3 | 25.69 |

Total usable records: 120605. Damaged lines: 5. Exact duplicates: 57. No parsed event lacked a hostname. No observed resolver gap exceeded one hour; this does not prove collection was uninterrupted.

## H1 — Beaconing: confirmed
We grouped unapproved public registered domains by hostname and measured volume, duration, periodicity, dispersion and overnight activity. Thresholds were >=100 queries, >=24 hours, median gap 270–330s, MAD <=40s, and >=100 overnight queries.

| Host | Domain | Queries | First IST | Last IST | Median gap (s) | Overnight |
|---|---|---:|---|---|---:|---:|
| BGM-CTR-02 | cdn-mirror-sync.example | 1562 | 2026-11-17 14:25:07 | 2026-11-22 23:59:12 | 297.108 | 510 |

This periodic pattern is unexplained by the known services. CHG-2026-109 applies to kiosk heartbeat intervals, not this device/domain.

## H2 — DGA: confirmed
We counted distinct host-specific high-entropy NXDOMAIN domains in 10-minute windows and correlated with a successful random-looking domain on the same host/day. Adjacent windows were merged by day.

| IST day | Host | Resolved domain | Queries | Max unique NX names / 10 min | First/last resolved query |
|---|---|---|---:|---:|---|
| 2026-11-19 | HQ-LT-ACC07 | bzd4oepvbncride.example | 25 | 22 | 2026-11-19 10:02:06 | 2026-11-19 18:01:50 |
| 2026-11-20 | HQ-LT-ACC07 | vxecauqwrzert.example | 27 | 26 | 2026-11-20 09:49:04 | 2026-11-20 18:28:19 |
| 2026-11-21 | HQ-LT-ACC07 | ijskfrgluefp.example | 13 | 12 | 2026-11-21 09:53:50 | 2026-11-21 13:55:35 |

HQ-LT-ACC07 was not included in the Accounts re-image; CHG-2026-119 covered ACC01–ACC03.

## H3 — DNS tunnelling: confirmed
HQ-SRV-RPT01 issued 1062 TXT queries and 1041 unique names to cloudsync-backup.example; the longest label was 56 chars and mean label entropy 4.36 bits/char. Long labels decoded as Base32 chunks. Sequence ordering and duplicate removal yielded 72657 UTF-8 bytes in 1201 CSV rows (1200 data rows, 8 columns). Decoded content remained in memory and was not saved or published. DNS logs show successful resolution, not proof the destination processed the content. The known backup service is vaultbox.example on HQ-SRV-FILE01, not this host/domain.

## H4 — Rare domains: confirmed
invoice-viewer-pro.example was seen only from HQ-LT-ACC07, twice at 2026-11-19 09:58:14 IST. Its first visit preceded that device's DGA burst by about four minutes; it is not in the service or change allow-list.

## Compromised-device timeline (IST)
| Time | Host | Evidence |
|---|---|---|
| 2026-11-17 14:25:07–2026-11-22 23:59:12 | BGM-CTR-02 | Beacon-like queries to cdn-mirror-sync.example (1,562). |
| 2026-11-19 09:58:14 | HQ-LT-ACC07 | Two successful rare invoice-viewer-pro.example queries. |
| 2026-11-19 10:02:03–2026-11-19 18:01:50 | HQ-LT-ACC07 | DGA burst; resolved bzd4oepvbncride.example. |
| 2026-11-20 09:49:00–2026-11-20 18:28:19 | HQ-LT-ACC07 | DGA burst; resolved vxecauqwrzert.example. |
| 2026-11-21 09:53:48–2026-11-21 13:55:35 | HQ-LT-ACC07 | DGA burst; resolved ijskfrgluefp.example. |
| 2026-11-21 01:11:41–2026-11-21 02:35:17 | HQ-SRV-RPT01 | TXT-based transfer to cloudsync-backup.example. |

## Benign look-alikes
| Hypothesis | Host | Domain | First IST | Queries |
|---|---|---|---|---:|
| H1 | HQ-SRV-BKG01 | sahyapay.example | 2026-11-18 11:33:42 | 388 |
| H2 | HQ-PRN-01 | gcl.internal | 2026-11-16 00:14:48 | 670 |
| H3 | HQ-LT-ACC07 | avshield.example | 2026-11-16 09:59:58 | 71 |
| H4 | HQ-SRV-FILE01 | vaultbox.example | 2026-11-16 00:05:01 | 574 |

SahyaPay is approved by CHG-2026-118; printer WPAD NXDOMAIN is INC-2291; AVShield TXT lookups are documented hash reputation checks; Vaultbox is the known file-server backup. These patterns are benign in context, but narrow allow-lists should be reviewed as behavior changes.

## Recommendations
1. Prioritize incident response for BGM-CTR-02, HQ-LT-ACC07 and HQ-SRV-RPT01; preserve endpoint and resolver evidence.
2. Consider blocking the domains in `blocklist.txt` only after incident-owner approval. No block was applied during this hunt.
3. Correlate the provider's shared public-IP alert with timestamped resolver/NAT data.
4. Add endpoint monitoring, centralized resolver logs with client identity, and daily alerts for DGA bursts, long high-entropy TXT names, and periodic queries.
5. Keep allow-lists owner-approved and time-bounded.

## Reproduction
Run `python analysis/run_hunt.py --data-dir <local-extracted-kit>`. The script makes no network requests and never writes reconstructed content to disk.
