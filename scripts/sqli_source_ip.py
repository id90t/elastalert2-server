#!/usr/bin/env python3
"""
ElastAlert "command" alerter step for the SQL injection rule.

After the count-based Slack alert fires, this script:
  1. Searches Elasticsearch for the matching requests in the same window
  2. Extracts the client IP from each Envoy/Ambassador access log line
     (the X-Forwarded-For field)
  3. Posts the top source IP (with an example request) to Slack
  4. Optionally adds a DENY rule for that IP to an AWS network ACL

Usage (from the rule):  sqli_source_ip.py <index-pattern>

Environment variables:
  ES_URL                e.g. https://elasticsearch:9200            (required)
  ES_USER, ES_PASSWORD  basic auth, if your cluster needs it
  ES_VERIFY_TLS         "false" to skip TLS verification (default: true)
  SLACK_WEBHOOK_SQL     Slack incoming webhook                     (required)
  WINDOW_MINUTES        should match the rule's timeframe (default: 15)
  DELAY_MINUTES         should match the rule's query_delay (default: 2)

  BLOCK_IN_NACL         "true" to block the IP in a NACL (default: false)
  NACL_ID               e.g. acl-0123456789abcdef0
  NACL_RULE_MIN/MAX     rule-number range reserved for these denies
                        (default 1-90; must be lower than your ALLOW rules)
  NEVER_BLOCK           comma-separated IPs/CIDRs that must never be blocked
                        (office, monitoring, partners, CDN ranges, ...)
"""
import collections
import ipaddress
import os
import re
import sys

import requests

INDEX = sys.argv[1] if len(sys.argv) > 1 else "logstash-ambassador-*"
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
    auth = None
    if os.environ.get("ES_USER"):
        auth = (os.environ["ES_USER"], os.environ.get("ES_PASSWORD", ""))
    resp = requests.post(
        f"{os.environ['ES_URL'].rstrip('/')}/{INDEX}/_search",
        json=body,
        auth=auth,
        verify=os.environ.get("ES_VERIFY_TLS", "true").lower() != "false",
        timeout=30,
    )
    resp.raise_for_status()
    return [h["_source"].get("message", "") for h in resp.json()["hits"]["hits"]]


def never_block(ip):
    ip = ipaddress.ip_address(ip)
    for entry in filter(None, (e.strip() for e in os.environ.get("NEVER_BLOCK", "").split(","))):
        if ip in ipaddress.ip_network(entry, strict=False):
            return True
    return False


def block_in_nacl(ip):
    import boto3  # only needed when blocking is enabled

    ec2 = boto3.client("ec2")
    nacl_id = os.environ["NACL_ID"]
    is_v6 = ipaddress.ip_address(ip).version == 6
    cidr = f"{ip}/128" if is_v6 else f"{ip}/32"
    cidr_key = "Ipv6CidrBlock" if is_v6 else "CidrBlock"

    acl = ec2.describe_network_acls(NetworkAclIds=[nacl_id])["NetworkAcls"][0]
    inbound = [e for e in acl["Entries"] if not e["Egress"]]
    if any(e.get(cidr_key) == cidr for e in inbound):
        return f"{ip} is already blocked in {nacl_id}"

    used = {e["RuleNumber"] for e in inbound}
    lo = int(os.environ.get("NACL_RULE_MIN", "1"))
    hi = int(os.environ.get("NACL_RULE_MAX", "90"))
    free = next((n for n in range(lo, hi + 1) if n not in used), None)
    if free is None:
        return f"NOT blocked: no free rule numbers {lo}-{hi} in {nacl_id}"

    try:
        ec2.create_network_acl_entry(
            NetworkAclId=nacl_id,
            RuleNumber=free,
            Protocol="-1",
            RuleAction="deny",
            Egress=False,
            **{cidr_key: cidr},
        )
    except Exception as e:  # e.g. NetworkAclEntryLimitExceeded
        return f"NOT blocked: {e}"
    return f"Blocked {cidr} in {nacl_id} (inbound rule #{free})"


def post_to_slack(text):
    requests.post(os.environ["SLACK_WEBHOOK_SQL"], json={"text": text}, timeout=15).raise_for_status()


def main():
    messages = search()
    counts = collections.Counter()
    example = {}
    for msg in messages:
        m = LINE_RE.search(msg)
        ip = client_ip(m.group("xff")) if m else None
        if ip:
            counts[ip] += 1
            example.setdefault(ip, msg)

    if not counts:
        post_to_slack(f"SQLi follow-up: could not extract a source IP from {len(messages)} matching log lines.")
        return

    ip, n = counts.most_common(1)[0]
    lines = [
        f"*Top source IP:* `{ip}` ({n} of {len(messages)} sampled requests)",
        f"*Example:* ```{example[ip][:1500]}```",
    ]
    if len(counts) > 1:
        others = ", ".join(f"{i} ({c})" for i, c in counts.most_common(5)[1:])
        lines.insert(1, f"*Other IPs:* {others}")

    if os.environ.get("BLOCK_IN_NACL", "false").lower() == "true":
        if never_block(ip):
            lines.append(f"Not blocking {ip}: it is on the NEVER_BLOCK list.")
        else:
            lines.append(block_in_nacl(ip))

    post_to_slack("\n".join(lines))


if __name__ == "__main__":
    main()
