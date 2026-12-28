# Daily DNS detection rules

The allow-list is `known_services.csv` plus SahyaPay approved in CHG-2026-118.

## H1 — Beacon-like recurring DNS
For each host and unapproved registered domain, alert at >=100 queries over >=24 hours, median gap 270–330s, MAD <=40s, and >=100 overnight queries (22:00–06:00 IST). Pseudocode: `group(host, domain); count/span/gaps/night; apply all thresholds`. This week: **1 alert(s)** on BGM-CTR-02; false alarms: 0.

## H2 — DGA-like bursts
In each host/10-minute window require >=10 distinct NXDOMAIN registered domains with 12–24 alphanumeric labels, entropy >=2.6, and one host in the full week. Require >=10 successful queries to a similar random name that day; merge to one host/day alert. This week: **3 alert(s)** on HQ-LT-ACC07; false alarms: 0.

## H3 — DNS tunnel indicators
For each host/domain require >=500 unique query names, >=100 TXT, max label >=40 characters, mean label entropy >=4.0, and a domain outside the allow-list. This week: **1 alert(s)** on HQ-SRV-RPT01; false alarms: 0.
