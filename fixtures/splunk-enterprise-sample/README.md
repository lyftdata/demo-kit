# Synthetic Splunk Enterprise Sample Estate (`etc/`)

All hostnames (`*.example`), paths, rules and index names in this directory are
100% synthetic fixtures created for `./kit splunk-migrate demo` and unit tests.

It exercises the real mix found in enterprise Splunk Deployment Server and
Forwarder estates:

- `system/local/serverclass.conf` — 3 serverclasses (`linux_web_tier`,
  `windows_domain_controllers`, `network_syslog_hf`) with host wildcards,
  blacklists and `machineTypesFilter`.
- `system/local/outputs.conf` — legacy S2S (`tcpout:primary_indexers`) to
  `splunk-idx-01.example:9997` and `splunk-idx-02.example:9997`.
- `system/local/indexes.conf` — 5 indexes (`web_prod`, `win_security`,
  `net_firewall`, `net_firewall_threat`, `app_java`).
- `deployment-apps/TA_linux_nginx/` — `default/` overridden by `local/`
  (`monitor://`, `journald://`), index-time `TIME_PREFIX`/`TIME_FORMAT`,
  `SEDCMD`, `nullQueue` healthcheck drop, plus search-time `EXTRACT`/`LOOKUP`/
  `FIELDALIAS` that stay on the Splunk Search Head under Axiom Portal
  Transparent Mode.
- `deployment-apps/TA_windows_dc/` — `WinEventLog://Security` (whitelist),
  `WinEventLog://System` (blacklist), and `perfmon://CPU` (flagged manual/Red).
- `deployment-apps/TA_network_panos/` — `udp://514` syslog, `script://` HA
  check, `splunktcp://9997` S2S receiver (flagged manual/Red), `nullQueue`
  routine allow drop, and dynamic `_MetaData:Index` routing to
  `net_firewall_threat`.
- `apps/app_java_multiline/` — `monitor://` with `SHOULD_LINEMERGE = true` +
  `BREAK_ONLY_BEFORE` (flagged Amber for MCP-assisted multiline verification),
  `SEDCMD` masking, and `[http://...]` HEC intake.
