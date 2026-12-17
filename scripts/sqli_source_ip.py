#!/usr/bin/env python3
"""
ElastAlert "command" alerter step for the SQL injection rule.

After the count-based Slack alert fires, this script:
  1. Searches Elasticsearch for the matching requests in the same window
  2. Extracts the client IP from each Envoy/Ambassador access log line
     (the X-Forwarded-For field)
  3. Prints the top source IP

Usage (from the rule):  sqli_source_ip.py <index-pattern>

Environment variables (ENVIRONMENT and ELASTIC_PASSWORD are set from the Docker
build arguments, the same ones config/elastalert.yaml uses):
  ENVIRONMENT           selects ${ENVIRONMENT}-elasticsearch8-worker.service.id90.com (required)
  ELASTIC_PASSWORD      password for the "elastic" user                (required)
  WINDOW_MINUTES        should match the rule's timeframe (default: 15)
  DELAY_MINUTES         should match the rule's query_delay (default: 2)
"""
import collections
import ipaddress
import os
import re
import sys

import requests

INDEX = sys.argv[1] if len(sys.argv) > 1 else "logstash-ambassador-*"

# Same connection settings as config/elastalert.yaml
ES_URL = f"https://{os.environ['ENVIRONMENT']}-elasticsearch8-worker.service.id90.com:443"
ES_AUTH = ("elastic", os.environ["ELASTIC_PASSWORD"])
WINDOW = int(os.environ.get("WINDOW_MINUTES", "15"))
DELAY = int(os.environ.get("DELAY_MINUTES", "2"))

# Keep in sync with the rule's filter
QUERY = (
    'message:("union select" OR "union all select" OR "union%20select" OR "union%20all%20select") '
    "OR (message:select AND message:(information_schema OR group_concat))"
)

# Envoy default access log:
# [time] "REQ" status flags bytes_in bytes_out duration upstream_time "XFF" "UA" "req-id" "authority" "upstream"
# Anchored on the numeric fields so quotes inside the request path don't break it.
LINE_RE = re.compile(
    r'" \d{3} \S+ \d+ \d+ \S+ \S+ "(?P<xff>[^"]*)" "(?P<ua>.*)" "[^"]*" "[^"]*" "[^"]*"\s*$'
)


def client_ip(xff):
    """Rightmost public IP in X-Forwarded-For: the one added by your own edge proxy.
    The leftmost entries are supplied by the client and can be forged."""
    for part in reversed([p.strip() for p in xff.split(",")]):
        try:
            ip = ipaddress.ip_address(part)
        except ValueError:
            continue
        if ip.is_global:
            return str(ip)
    return None


def search():
    body = {
        "size": 100,
        "sort": [{"@timestamp": "desc"}],
        "_source": ["message", "@timestamp"],
        "query": {
            "bool": {
                "filter": [
                    {"query_string": {"query": QUERY}},
                    {"range": {"@timestamp": {"gte": f"now-{WINDOW + DELAY}m", "lte": f"now-{DELAY}m"}}},
                ]
            }
        },
    }
    resp = requests.post(f"{ES_URL}/{INDEX}/_search", json=body, auth=ES_AUTH, timeout=30)
    resp.raise_for_status()
    return [h["_source"].get("message", "") for h in resp.json()["hits"]["hits"]]


def main():
    counts = collections.Counter()
    for msg in search():
        m = LINE_RE.search(msg)
        ip = client_ip(m.group("xff")) if m else None
        if ip:
            counts[ip] += 1

    if counts:
        print(counts.most_common(1)[0][0])
    else:
        print("No source IP found", file=sys.stderr)


if __name__ == "__main__":
    main()
