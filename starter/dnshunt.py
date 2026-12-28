"""Standard-library helpers for parsing the supplied DNS logs offline."""
from __future__ import annotations

import csv
import gzip
import json
import math
from collections import Counter
from datetime import datetime, timedelta, timezone
from typing import Callable, Optional

UTC = timezone.utc
IST = timezone(timedelta(hours=5, minutes=30))


def open_text(path):
    path = str(path)
    return gzip.open(path, "rt", encoding="utf-8") if path.endswith(".gz") else open(path, encoding="utf-8")


def parse_hq_line(line: str) -> Optional[dict]:
    try:
        row = json.loads(line)
        ts = datetime.strptime(row["ts"], "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=UTC)
        return {"ts": ts, "client": row["client"], "qname": row["qname"], "qtype": row["qtype"],
                "rcode": row["rcode"], "answers": list(row.get("answers", [])),
                "resp_len": int(row["resp_len"]), "source": "hq"}
    except (ValueError, KeyError, TypeError):
        return None


def parse_depot_line(line: str) -> Optional[dict]:
    try:
        date_text, time_text, *items = line.split()
        fields = {}
        for item in items:
            key, value = item.split("=", 1)
            if not value:
                return None
            fields[key] = value
        required = {"client", "qtype", "qname", "rcode", "ancount", "resp_len"}
        if not required <= fields.keys():
            return None
        ts = datetime.strptime(f"{date_text} {time_text}", "%Y-%m-%d %H:%M:%S.%f").replace(tzinfo=IST)
        return {"ts": ts.astimezone(UTC), "client": fields["client"], "qname": fields["qname"],
                "qtype": fields["qtype"], "rcode": fields["rcode"], "answers": [],
                "ancount": int(fields["ancount"]), "resp_len": int(fields["resp_len"]), "source": "depot"}
    except (ValueError, IndexError):
        return None


def read_log(path, parser: Callable[[str], Optional[dict]]) -> tuple[list[dict], int]:
    records, damaged = [], 0
    with open_text(path) as stream:
        for line in stream:
            if not line.strip():
                continue
            record = parser(line.rstrip("\n"))
            if record is None:
                damaged += 1
            else:
                records.append(record)
    return records, damaged


def normalise_qname(qname: str) -> str:
    return qname.strip().rstrip(".").lower()


def registered_domain(qname: str) -> str:
    return ".".join(normalise_qname(qname).split(".")[-2:])


def shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts = Counter(value)
    return -sum((count / len(value)) * math.log2(count / len(value)) for count in counts.values())


class Leases:
    def __init__(self, leases_csv, assets_csv):
        self.static: dict[str, str] = {}
        self.leases: dict[str, list[tuple[datetime, datetime, str]]] = {}
        with open(assets_csv, encoding="utf-8", newline="") as stream:
            for row in csv.DictReader(stream):
                if row["ip_assignment"] == "static" and row["static_ip"]:
                    self.static[row["static_ip"]] = row["hostname"]
        with open(leases_csv, encoding="utf-8", newline="") as stream:
            for row in csv.DictReader(stream):
                start = datetime.strptime(row["lease_start_utc"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)
                end = datetime.strptime(row["lease_end_utc"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)
                self.leases.setdefault(row["ip"], []).append((start, end, row["hostname"]))

    def host_at(self, ip: str, ts: datetime) -> Optional[str]:
        if ip in self.static:
            return self.static[ip]
        ts = ts.astimezone(UTC)
        for start, end, hostname in self.leases.get(ip, []):
            if start <= ts < end:
                return hostname
        return None
