"""Deterministic synthetic log fixtures for live `./kit splunk-migrate test-run` proofs.

Uses only RFC 5737 TEST-NET IPs (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24)
and RFC 2606 `.example` domains. Every expected count is pinned and unit-tested.
"""
import hashlib

# 10 synthetic Nginx access log lines matching fixtures/splunk-enterprise-sample
# (nginx:plus:access -> TIME_PREFIX=\[, TIME_FORMAT=%d/%b/%Y:%H:%M:%S %z,
#  TRANSFORMS drop_nginx_healthcheck, SEDCMD-mask-email).
NGINX_LINES = [
    '192.0.2.10 - - [08/Dec/2026:16:30:01 +0200] "GET /api/orders?user=alice@customer.example HTTP/1.1" 200 1420 "-" "Mozilla/5.0"',
    '192.0.2.11 - - [08/Dec/2026:16:30:02 +0200] "GET /healthz HTTP/1.1" 200 2 "-" "kube-probe/1.30"',
    '192.0.2.12 - - [08/Dec/2026:16:30:03 +0200] "POST /api/checkout HTTP/1.1" 201 512 "-" "CheckoutClient/2.1"',
    '192.0.2.13 - - [08/Dec/2026:16:30:04 +0200] "GET /ready HTTP/1.1" 200 2 "-" "kube-probe/1.30"',
    '198.51.100.20 - - [08/Dec/2026:16:30:05 +0200] "GET /api/profile?email=ops.lead@partner.example HTTP/1.1" 200 845 "-" "PartnerSDK/1.4"',
    '192.0.2.14 - - [08/Dec/2026:16:30:06 +0200] "GET /healthz HTTP/1.1" 200 2 "-" "ELB-HealthChecker/2.0"',
    '203.0.113.30 - - [08/Dec/2026:16:30:07 +0200] "POST /api/login HTTP/1.1" 401 96 "-" "curl/8.7.1"',
    '192.0.2.15 - - [08/Dec/2026:16:30:08 +0200] "GET /metrics HTTP/1.1" 200 24 "-" "kube-probe/1.30"',
    '198.51.100.21 - - [08/Dec/2026:16:30:09 +0200] "GET /api/catalog HTTP/1.1" 200 4096 "-" "WebApp/3.0"',
    '203.0.113.31 - - [08/Dec/2026:16:30:10 +0200] "DELETE /api/session/42 HTTP/1.1" 204 0 "-" "WebApp/3.0"',
]

NGINX_EXPECTED = {
    "total_lines": 10,
    "expected_kept": 6,
    "expected_dropped_nullqueue": 4,
    "expected_masked_emails": 2,
    "expected_utc_times": [
        "2026-12-08T14:30:01.000Z",
        "2026-12-08T14:30:03.000Z",
        "2026-12-08T14:30:05.000Z",
        "2026-12-08T14:30:07.000Z",
        "2026-12-08T14:30:09.000Z",
        "2026-12-08T14:30:10.000Z",
    ],
    "forbidden_email_substrings": ["alice@customer.example", "ops.lead@partner.example"],
    "expected_index": "web_prod",
    "expected_sourcetype": "nginx:plus:access",
}

# 10 synthetic PAN-OS firewall lines matching fixtures/splunk-enterprise-sample
# (pan:log -> TRANSFORMS pan_drop_routine_allow nullQueue + pan_route_threat_index -> net_firewall_threat).
PANOS_LINES = [
    "1,2026/12/08 14:30:01,001801000001,TRAFFIC,end,2561,2026/12/08 14:30:01,192.0.2.10,198.51.100.50,192.0.2.1,allow,web-browsing",
    "1,2026/12/08 14:30:02,001801000001,TRAFFIC,end,2561,2026/12/08 14:30:02,203.0.113.44,192.0.2.20,192.0.2.1,deny,ms-rdp",
    "1,2026/12/08 14:30:03,001801000001,THREAT,vulnerability,2561,2026/12/08 14:30:03,203.0.113.77,192.0.2.10,192.0.2.1,reset-both,sql-injection",
    "1,2026/12/08 14:30:04,001801000001,TRAFFIC,end,2561,2026/12/08 14:30:04,192.0.2.11,198.51.100.51,192.0.2.1,allow,ssl",
    "1,2026/12/08 14:30:05,001801000001,THREAT,spyware,2561,2026/12/08 14:30:05,192.0.2.19,203.0.113.88,192.0.2.1,alert,dns-c2",
    "1,2026/12/08 14:30:06,001801000001,TRAFFIC,end,2561,2026/12/08 14:30:06,192.0.2.12,198.51.100.52,192.0.2.1,allow,dns",
    "1,2026/12/08 14:30:07,001801000001,TRAFFIC,end,2561,2026/12/08 14:30:07,203.0.113.90,192.0.2.30,192.0.2.1,deny,ssh",
    "1,2026/12/08 14:30:08,001801000001,TRAFFIC,end,2561,2026/12/08 14:30:08,192.0.2.13,198.51.100.53,192.0.2.1,allow,ntp",
    "1,2026/12/08 14:30:09,001801000001,THREAT,wildfire,2561,2026/12/08 14:30:09,192.0.2.25,203.0.113.99,192.0.2.1,drop,malware-payload",
    "1,2026/12/08 14:30:10,001801000001,TRAFFIC,end,2561,2026/12/08 14:30:10,203.0.113.91,192.0.2.31,192.0.2.1,deny,smb",
]

PANOS_EXPECTED = {
    "total_lines": 10,
    "expected_kept": 6,
    "expected_dropped_nullqueue": 4,
    "expected_default_index": "net_firewall",
    "expected_default_index_count": 3,
    "expected_threat_index": "net_firewall_threat",
    "expected_threat_index_count": 3,
    "expected_sourcetype": "pan:log",
}


def corpus_bytes(lines):
    return ("\n".join(lines) + "\n").encode("utf-8")


def corpus_sha256(lines):
    return hashlib.sha256(corpus_bytes(lines)).hexdigest()
