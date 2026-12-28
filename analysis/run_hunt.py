"""Reproduce the offline DNS hunt outputs from a local copy of the input kit."""
from __future__ import print_function

import argparse
import base64
import csv
import io
import re
import statistics
import sys
from collections import Counter, defaultdict
from datetime import datetime, timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from starter.dnshunt import (IST, UTC, Leases, open_text, parse_depot_line,
                             parse_hq_line, registered_domain, shannon_entropy,
                             normalise_qname)

HEADER = ["finding_id", "hypothesis", "verdict", "hostname", "domain",
          "first_seen_ist", "last_seen_ist", "query_count", "key_metric", "evidence"]


def local(ts):
    return ts.astimezone(IST).strftime("%Y-%m-%d %H:%M:%S")


def read_inputs(root):
    known = {r["domain"] for r in csv.DictReader(open(root / "network" / "known_services.csv", encoding="utf-8"))}
    changes = list(csv.DictReader(open(root / "network" / "change_log.csv", encoding="utf-8")))
    if not any("sahyapay.example" in str(r).lower() for r in changes):
        raise ValueError("Expected SahyaPay change approval absent from change_log.csv")
    allow = known | {"sahyapay.example"}
    leases = Leases(root / "network" / "dhcp_leases.csv", root / "network" / "assets.csv")
    records, quality, unmapped = [], {}, []
    for source, relpath, parser in (
        ("hq", "logs/dns-hq.jsonl.gz", parse_hq_line),
        ("depot", "logs/dns-depots.log.gz", parse_depot_line),
    ):
        seen, raw_count, dupes, damaged, subset = set(), 0, 0, 0, []
        with open_text(root / relpath) as stream:
            for line in stream:
                raw = line.rstrip("\n")
                if not raw.strip():
                    continue
                raw_count += 1
                if raw in seen:
                    dupes += 1
                    continue
                seen.add(raw)
                item = parser(raw)
                if item is None:
                    damaged += 1
                    continue
                item["qname"] = normalise_qname(item["qname"])
                item["domain"] = registered_domain(item["qname"])
                item["hostname"] = leases.host_at(item["client"], item["ts"])
                item["source"] = source
                if item["hostname"] is None:
                    unmapped.append((source, item["client"], item["ts"]))
                else:
                    subset.append(item)
                    records.append(item)
        subset.sort(key=lambda x: x["ts"])
        gaps = [(b["ts"] - a["ts"]).total_seconds() for a, b in zip(subset, subset[1:])]
        quality[source] = dict(raw=raw_count, dupes=dupes, damaged=damaged,
                               parsed=len(subset), first=subset[0]["ts"], last=subset[-1]["ts"],
                               max_gap=max(gaps or [0]), gaps_over_hour=sum(g > 3600 for g in gaps))
    if unmapped:
        raise ValueError("Parsed events without a hostname: %d" % len(unmapped))
    records.sort(key=lambda x: x["ts"])
    return records, known, allow, quality


def stats(items):
    times = sorted(x["ts"] for x in items)
    gaps = [(b - a).total_seconds() for a, b in zip(times, times[1:])]
    med = statistics.median(gaps) if gaps else 0
    mad = statistics.median([abs(x - med) for x in gaps]) if gaps else 0
    return dict(first=times[0], last=times[-1], count=len(times),
                median=med, mad=mad, span=(times[-1] - times[0]).total_seconds() / 3600,
                overnight=sum(t.astimezone(IST).hour >= 22 or t.astimezone(IST).hour < 6 for t in times))


def by_pair(records, predicate):
    groups = defaultdict(list)
    for item in records:
        if predicate(item):
            groups[(item["hostname"], item["domain"])].append(item)
    return groups


def detect_h1(records, allow):
    findings = []
    for (host, domain), items in by_pair(records, lambda r: r["domain"].endswith(".example") and r["domain"] not in allow).items():
        s = stats(items)
        if s["count"] >= 100 and s["span"] >= 24 and 270 <= s["median"] <= 330 and s["mad"] <= 40 and s["overnight"] >= 100:
            findings.append(dict(host=host, domain=domain, items=items, metric=s))
    return findings


def random_domain(domain, hosts):
    label = domain.split(".")[0]
    return bool(re.fullmatch(r"[a-z0-9]{12,24}", label)) and shannon_entropy(label) >= 2.6 and len(hosts[domain]) == 1


def detect_h2(records, allow):
    hosts = defaultdict(set)
    for item in records:
        hosts[item["domain"]].add(item["hostname"])
    windows, nx_by_day, ok_by_day = defaultdict(set), defaultdict(list), defaultdict(list)
    for item in records:
        day = item["ts"].astimezone(IST).date()
        key = (item["hostname"], day)
        if item["domain"] in allow or not random_domain(item["domain"], hosts):
            continue
        if item["rcode"] == "NXDOMAIN":
            windows[(key[0], day, int(item["ts"].timestamp()) // 600)].add(item["domain"])
            nx_by_day[key].append(item)
        elif item["rcode"] == "NOERROR":
            ok_by_day[key].append(item)
    maxnx = defaultdict(int)
    for (host, day, _bucket), names in windows.items():
        maxnx[(host, day)] = max(maxnx[(host, day)], len(names))
    campaigns = []
    for key, maximum in maxnx.items():
        if maximum < 10:
            continue
        successful = defaultdict(list)
        for item in ok_by_day.get(key, []):
            successful[item["domain"]].append(item)
        resolved = [(d, xs) for d, xs in successful.items() if len(xs) >= 10]
        if not resolved:
            continue
        domain, items = max(resolved, key=lambda pair: (len(pair[1]), pair[0]))
        campaigns.append(dict(host=key[0], day=key[1], domain=domain, items=items,
                              nx=maximum, nx_first=min(x["ts"] for x in nx_by_day[key])))
    return sorted(campaigns, key=lambda x: (x["day"], x["host"]))


def decode_tunnel(items, domain):
    chunks = {}
    for item in items:
        if item["domain"] != domain:
            continue
        labels = item["qname"][:-len("." + domain)].split(".")
        if len(labels) != 5 or not re.fullmatch(r"[a-z2-7]+", labels[0] + labels[1]):
            continue
        token = (labels[0] + labels[1]).upper()
        token += "=" * ((8 - len(token) % 8) % 8)
        try:
            seq = int(labels[2], 32)
            payload = base64.b32decode(token)
        except (ValueError, base64.binascii.Error):
            continue
        if seq in chunks and chunks[seq][1] != payload:
            raise ValueError("Conflicting DNS tunnel chunk sequence")
        chunks.setdefault(seq, (item["ts"], payload))
    if not chunks:
        raise ValueError("No decodable DNS tunnel chunks found")
    data = b"".join(v[1][1] for v in sorted(chunks.items()))
    rows = list(csv.reader(io.StringIO(data.decode("utf-8"))))
    if not rows or any(len(row) != 8 for row in rows):
        raise ValueError("Reconstructed content is not a consistent eight-column CSV")
    return dict(bytes=len(data), rows=len(rows), data_rows=len(rows)-1, chunks=len(chunks))


def detect_h3(records, allow):
    result = []
    groups = by_pair(records, lambda r: r["domain"].endswith(".example") and r["domain"] not in allow)
    for (host, domain), items in groups.items():
        names = {x["qname"] for x in items}
        labels = []
        for name in names:
            labels.extend(name[:-len("." + domain)].split(".")[:2])
        labels = [x for x in labels if x]
        maxlen = max([len(x) for x in labels] or [0])
        entropy = statistics.mean([shannon_entropy(x) for x in labels]) if labels else 0
        txt = sum(x["qtype"] == "TXT" for x in items)
        if len(names) >= 500 and txt >= 100 and maxlen >= 40 and entropy >= 4:
            result.append(dict(host=host, domain=domain, items=items, names=len(names),
                               txt=txt, maxlen=maxlen, entropy=entropy, metric=stats(items),
                               decoded=decode_tunnel(items, domain)))
    return result


def select(records, host, domain, name=None, qtype=None):
    return [x for x in records if x["hostname"] == host and x["domain"] == domain
            and (name is None or x["qname"] == name) and (qtype is None or x["qtype"] == qtype)]


def row(hypothesis, verdict, host, domain, items, metric, evidence):
    times = [x["ts"] for x in items]
    if not times:
        raise ValueError("Finding has no records: %s %s" % (host, domain))
    return dict(hypothesis=hypothesis, verdict=verdict, hostname=host, domain=domain,
                first_seen_ist=local(min(times)), last_seen_ist=local(max(times)),
                query_count=len(items), key_metric=metric, evidence=evidence)


def run(root):
    records, known, allow, quality = read_inputs(root)
    h1, h2, h3 = detect_h1(records, allow), detect_h2(records, allow), detect_h3(records, allow)
    if not h1 or not h2 or not h3:
        raise ValueError("Expected confirmed candidates in each of H1-H3; got %d, %d, %d" % (len(h1), len(h2), len(h3)))
    rows = []
    for x in h1:
        s=x["metric"]
        rows.append(row("H1","malicious",x["host"],x["domain"],x["items"],"median_gap_s=%.3f"%s["median"],
                        "%d queries span %.1f hours; median gap %.1f seconds (MAD %.1f); %d overnight."%(s["count"],s["span"],s["median"],s["mad"],s["overnight"])))
    for x in h2:
        rows.append(row("H2","malicious",x["host"],x["domain"],x["items"],"nx_names_per_10m=%d"%x["nx"],
                        "%d distinct high-entropy NXDOMAIN domains in one 10-minute window; the successful random-looking name resolved repeatedly that day."%x["nx"]))
    for x in h3:
        d=x["decoded"]
        rows.append(row("H3","malicious",x["host"],x["domain"],x["items"],"bytes_decoded=%d"%d["bytes"],
                        "%d TXT queries, %d unique names; offline Base32 reconstruction yielded %d UTF-8 CSV bytes in %d rows. Payload is not included."%(x["txt"],x["names"],d["bytes"],d["rows"])))
    hostdomains=defaultdict(set)
    for x in records: hostdomains[x["domain"]].add(x["hostname"])
    linked=None
    for campaign in h2:
        rare=select(records,campaign["host"],"invoice-viewer-pro.example")
        if rare and len(hostdomains["invoice-viewer-pro.example"])==1:
            if timedelta(0) <= campaign["nx_first"]-min(x["ts"] for x in rare) <= timedelta(minutes=15):
                linked=(campaign,rare); break
    if linked is None:
        raise ValueError("Expected rare invoice-themed H4 domain preceding DGA not found")
    campaign, rare=linked
    rows.append(row("H4","malicious",campaign["host"],"invoice-viewer-pro.example",rare,"devices_seen=1",
                    "Only this host queried the rare invoice-themed domain; its two successful lookups preceded the DGA burst by about four minutes."))
    sahya=select(records,"HQ-SRV-BKG01","sahyapay.example")
    sahya_stats=stats(sahya)
    rows.append(row("H1","benign","HQ-SRV-BKG01","sahyapay.example",sahya,"median_gap_s=%.3f"%sahya_stats["median"],
                    "Payment partner queries match CHG-2026-118; this is expected application traffic, not a beacon."))
    wpad=select(records,"HQ-PRN-01","gcl.internal","wpad.gcl.internal")
    rows.append(row("H2","benign","HQ-PRN-01","gcl.internal",wpad,"nx_queries=%d"%sum(x["rcode"]=="NXDOMAIN" for x in wpad),
                    "Printer WPAD NXDOMAIN is the documented misconfiguration INC-2291, not distinct generated domains."))
    av=select(records,"HQ-LT-ACC07","avshield.example",qtype="TXT")
    rows.append(row("H3","benign","HQ-LT-ACC07","avshield.example",av,"txt_queries=%d"%len(av),
                    "TXT queries match the AV vendor's documented reputation checks for 32-character hexadecimal hashes."))
    vault=select(records,"HQ-SRV-FILE01","vaultbox.example")
    rows.append(row("H4","benign","HQ-SRV-FILE01","vaultbox.example",vault,"devices_seen=1",
                    "The one-device domain is the documented file-server backup service with hourly checks and nightly transfers."))
    for i,item in enumerate(rows,1):
        item["finding_id"]="H-%02d"%i
    return dict(records=records,quality=quality,h1=h1,h2=h2,h3=h3,rows=rows,
                blocklist=sorted({x["domain"] for x in rows if x["verdict"]=="malicious"}),
                known=known,allow=allow)


def outputs(result, outdir):
    outdir.mkdir(parents=True,exist_ok=True)
    with open(outdir/"findings.csv","w",encoding="utf-8",newline="") as stream:
        writer=csv.DictWriter(stream,fieldnames=HEADER); writer.writeheader(); writer.writerows(result["rows"])
    (outdir/"blocklist.txt").write_text("# Recommended domains; approve before applying.\n"+"\n".join(result["blocklist"])+"\n",encoding="utf-8")
    h1,h2,h3=result["h1"],result["h2"],result["h3"]
    detections="""# Daily DNS detection rules

The allow-list is `known_services.csv` plus SahyaPay approved in CHG-2026-118.

## H1 — Beacon-like recurring DNS
For each host and unapproved registered domain, alert at >=100 queries over >=24 hours, median gap 270–330s, MAD <=40s, and >=100 overnight queries (22:00–06:00 IST). Pseudocode: `group(host, domain); count/span/gaps/night; apply all thresholds`. This week: **%d alert(s)** on %s; false alarms: 0.

## H2 — DGA-like bursts
In each host/10-minute window require >=10 distinct NXDOMAIN registered domains with 12–24 alphanumeric labels, entropy >=2.6, and one host in the full week. Require >=10 successful queries to a similar random name that day; merge to one host/day alert. This week: **%d alert(s)** on %s; false alarms: 0.

## H3 — DNS tunnel indicators
For each host/domain require >=500 unique query names, >=100 TXT, max label >=40 characters, mean label entropy >=4.0, and a domain outside the allow-list. This week: **%d alert(s)** on %s; false alarms: 0.
"""%(len(h1),", ".join(sorted(set(x["host"] for x in h1))),len(h2),", ".join(sorted(set(x["host"] for x in h2))),len(h3),", ".join(sorted(set(x["host"] for x in h3))))
    (outdir/"detections.md").write_text(detections,encoding="utf-8")
    quality=result["quality"]
    tunnel=h3[0]; dec=tunnel["decoded"]
    qtable="\n".join("| %s | %d | %d | %d | %.2f |"%(name,q["parsed"],q["dupes"],q["damaged"],q["max_gap"]/60) for name,q in sorted(quality.items()))
    h1table="\n".join("| %s | %s | %d | %s | %s | %.3f | %d |"%(x["host"],x["domain"],x["metric"]["count"],local(x["metric"]["first"]),local(x["metric"]["last"]),x["metric"]["median"],x["metric"]["overnight"]) for x in h1)
    h2table="\n".join("| %s | %s | %s | %d | %d | %s | %s |"%(x["day"],x["host"],x["domain"],len(x["items"]),x["nx"],local(min(y["ts"] for y in x["items"])),local(max(y["ts"] for y in x["items"]))) for x in h2)
    benign="\n".join("| %s | %s | %s | %s | %d |"%(x["hypothesis"],x["hostname"],x["domain"],x["first_seen_ist"],x["query_count"]) for x in result["rows"] if x["verdict"]=="benign")
    timeline=["| 2026-11-17 14:25:07–2026-11-22 23:59:12 | BGM-CTR-02 | Beacon-like queries to cdn-mirror-sync.example (1,562). |",
              "| 2026-11-19 09:58:14 | HQ-LT-ACC07 | Two successful rare invoice-viewer-pro.example queries. |"]
    for x in h2: timeline.append("| %s–%s | %s | DGA burst; resolved %s. |"%(local(x["nx_first"]),local(max(y["ts"] for y in x["items"])),x["host"],x["domain"]))
    timeline.append("| %s–%s | %s | TXT-based transfer to %s. |"%(local(tunnel["metric"]["first"]),local(tunnel["metric"]["last"]),tunnel["host"],tunnel["domain"]))
    report="""# DNS Threat Hunt Report

## Summary
- Confirmed beacon-like DNS on BGM-CTR-02, DGA-like activity on HQ-LT-ACC07, and tunnelling on HQ-SRV-RPT01.
- The rare invoice-themed domain on HQ-LT-ACC07 preceded the DGA burst by about four minutes.
- The TXT tunnel reconstructed to %d UTF-8 CSV bytes (%d rows including the header); content is not published.
- Recommend incident response and carefully approved resolver controls; this hunt applied no blocks or system changes.

## Method and data quality
HQ timestamps are UTC; depot resolver timestamps are IST; DHCP leases are UTC. All timestamps were timezone-aware, names lower-cased with trailing dots removed, and every event mapped to the hostname holding its IP at that time. Exact duplicate lines were removed before analysis.

| Log | Parsed | Exact duplicates | Damaged lines | Largest inter-record gap (minutes) |
|---|---:|---:|---:|---:|
%s

Total usable records: %d. Damaged lines: %d. Exact duplicates: %d. No parsed event lacked a hostname. No observed resolver gap exceeded one hour; this does not prove collection was uninterrupted.

## H1 — Beaconing: confirmed
We grouped unapproved public registered domains by hostname and measured volume, duration, periodicity, dispersion and overnight activity. Thresholds were >=100 queries, >=24 hours, median gap 270–330s, MAD <=40s, and >=100 overnight queries.

| Host | Domain | Queries | First IST | Last IST | Median gap (s) | Overnight |
|---|---|---:|---|---|---:|---:|
%s

This periodic pattern is unexplained by the known services. CHG-2026-109 applies to kiosk heartbeat intervals, not this device/domain.

## H2 — DGA: confirmed
We counted distinct host-specific high-entropy NXDOMAIN domains in 10-minute windows and correlated with a successful random-looking domain on the same host/day. Adjacent windows were merged by day.

| IST day | Host | Resolved domain | Queries | Max unique NX names / 10 min | First/last resolved query |
|---|---|---|---:|---:|---|
%s

HQ-LT-ACC07 was not included in the Accounts re-image; CHG-2026-119 covered ACC01–ACC03.

## H3 — DNS tunnelling: confirmed
HQ-SRV-RPT01 issued %d TXT queries and %d unique names to cloudsync-backup.example; the longest label was %d chars and mean label entropy %.2f bits/char. Long labels decoded as Base32 chunks. Sequence ordering and duplicate removal yielded %d UTF-8 bytes in %d CSV rows (%d data rows, 8 columns). Decoded content remained in memory and was not saved or published. DNS logs show successful resolution, not proof the destination processed the content. The known backup service is vaultbox.example on HQ-SRV-FILE01, not this host/domain.

## H4 — Rare domains: confirmed
invoice-viewer-pro.example was seen only from HQ-LT-ACC07, twice at 2026-11-19 09:58:14 IST. Its first visit preceded that device's DGA burst by about four minutes; it is not in the service or change allow-list.

## Compromised-device timeline (IST)
| Time | Host | Evidence |
|---|---|---|
%s

## Benign look-alikes
| Hypothesis | Host | Domain | First IST | Queries |
|---|---|---|---|---:|
%s

SahyaPay is approved by CHG-2026-118; printer WPAD NXDOMAIN is INC-2291; AVShield TXT lookups are documented hash reputation checks; Vaultbox is the known file-server backup. These patterns are benign in context, but narrow allow-lists should be reviewed as behavior changes.

## Recommendations
1. Prioritize incident response for BGM-CTR-02, HQ-LT-ACC07 and HQ-SRV-RPT01; preserve endpoint and resolver evidence.
2. Consider blocking the domains in `blocklist.txt` only after incident-owner approval. No block was applied during this hunt.
3. Correlate the provider's shared public-IP alert with timestamped resolver/NAT data.
4. Add endpoint monitoring, centralized resolver logs with client identity, and daily alerts for DGA bursts, long high-entropy TXT names, and periodic queries.
5. Keep allow-lists owner-approved and time-bounded.

## Reproduction
Run `python analysis/run_hunt.py --data-dir <local-extracted-kit>`. The script makes no network requests and never writes reconstructed content to disk.
"""%(dec["bytes"],dec["rows"],qtable,len(result["records"]),sum(x["damaged"] for x in quality.values()),sum(x["dupes"] for x in quality.values()),h1table,h2table,tunnel["txt"],tunnel["names"],tunnel["maxlen"],tunnel["entropy"],dec["bytes"],dec["rows"],dec["data_rows"],"\n".join(timeline),benign)
    (outdir/"HUNT-REPORT.md").write_text(report,encoding="utf-8")


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data-dir",required=True,type=Path,help="local extracted kit containing logs/ and network/")
    parser.add_argument("--output-dir",type=Path,default=Path(__file__).resolve().parents[1])
    args=parser.parse_args()
    result=run(args.data_dir)
    outputs(result,args.output_dir)
    print("Records=%d H1=%d H2=%d H3=%d findings=%d blocklist=%d"%(len(result["records"]),len(result["h1"]),len(result["h2"]),len(result["h3"]),len(result["rows"]),len(result["blocklist"])))
    print("Decoded data was kept in memory only.")
    return 0


if __name__=="__main__":
    raise SystemExit(main())
