# Source recipes

Tested calls and known traps for each source. Tool names appear without the prefix
your client may add. If a call here is rejected, read that tool's schema and adapt
it. Do not report a failed call as "no results".

`<host_ip>`, `<start>` and `<end>` are placeholders. Filters take UTC.

## Network evidence: Corelight MCP server

Tested against the Splunk backend. The server also supports Elastic, where the same
tools apply but the filter behavior below has not been tested.

### General traps

These can make a query return nothing, or too little, without an error:

- **Null fields drop rows.** On Splunk, a grouped query silently drops any row where a
  group-by field is null. Grouping `ssl` by `server_name` can return 0 rows when
  grouping by `id.resp_h` and `id.resp_p` returns hundreds. Group by fields that are
  always present (`id.*`, `proto`, `conn_state`). If a grouped query returns nothing,
  repeat it with fewer fields before concluding that there is no data.
- **Do not group `conn` by `service`.** It can be null, and one flow can carry several
  values, such as `smb`, `ntlm` and `gssapi`, which also inflates counts.
- **Truncation.** Check `metadata.truncated` on every result. Reasons include
  `retrieval_limit`, `source_limit`, `byte_budget` and `field_projection`. An
  aggregation can stop at 100 rows even with `limit` set to 1000.
- **Wildcards.** A trailing wildcard (`id.resp_h=10.1.2.*`) works, even though the
  generated query displays it as `\*`. A leading wildcard is unreliable: it worked on
  `alert.signature`, but `query=*.example.com` on `dns` silently returned nothing. If a
  leading wildcard returns nothing, confirm with `run_raw_query` before trusting it.
- **Filters are per log.** `local_orig` and `local_resp` exist in `conn`. A filter on a
  field the log lacks is rejected, with an error that may not name the field.
- **No negative filters.** `id.orig_h!=<ip>` is rejected. To set a scanner aside, group by
  source, then query each source you care about.
- **Set top-level `limit` as well as `aggregation.limit`.**
- **Timestamps.** Returned `_time` values can be in local time, the offset can change
  within a window, and `_time` can be when a record was written rather than when the flow
  started. A long flow can differ by many hours. On Splunk, `strftime` also returns local
  time, so include `%z`.
- **Long connections.** A session still open has no `conn` record yet, so searching `conn`
  by its `uid` can return nothing. `conn_long` holds interim records, in state `OTH`.
- **Oversized results.** A result that is too large for the client can fail or be saved
  to a file. Narrow the query, aggregate, and pass `fields`, rather than raising `limit`.
  Default fields can include whole raw records.
- **Timecharts.** `{"type": "timechart", "fields": ["proto"], "span": "1d"}` works. Adding
  `functions` and `limit` was rejected. Buckets start at local midnight.
- **Concurrent raw queries** can fail with `backend_unavailable`. Run them one at a time.

### Outbound paths

Start with one query. Established states are `SF`, `S1`, `S2`, `S3`, `RSTO` and `RSTR`.

```json
{
  "log_type": "conn",
  "filters": "id.orig_h=<host_ip>,local_resp=true",
  "earliest": "<start>", "latest": "<end>",
  "limit": 1000,
  "aggregation": {"type": "stats", "fields": ["id.resp_h", "id.resp_p", "proto", "conn_state"], "functions": ["count"], "limit": 1000}
}
```

If it is truncated, in this order:

1. Add one state at a time (`conn_state=SF`, then the other established states).
2. Narrow by subnet with a trailing wildcard, or by destination port.
3. For high-volume failed states, group by `id.resp_h` only, and report that port detail
   was not collected.

Reading the results:

- **`local_resp` depends on `Site::local_nets`.** If it is undefined on the sensor, the
  field is empty and the filter returns nothing. If the host shows no internal
  destinations, retry without `local_resp` before drawing any conclusion, and
  separate internal addresses yourself. It can also include link-local addresses such
  as `169.254.169.254`.
- **Non-established states.** `S0`, `REJ`, `RSTOS0`, `RSTRH`, `SH` and `SHR` are failed
  or unanswered attempts. `OTH` has no visible handshake, so report it as partial
  evidence: the sensor may have missed the start of the flow.
- **Some rows are replies, not paths.** An `SHR` or `OTH` row, an ICMP row whose
  `id.resp_p` is a type code, or a row to an ephemeral port can be the reply half of a
  flow the other side started, **even in state `SF`**. For any row to a high port, get
  `id.orig_p` and `history`. If `id.orig_p` is a service port or `history` has no `S`, the
  sensor missed the start of the flow, and the real client is probably the other side.
- **Counts are records.** One flow seen by several sensors or mirror points counts each
  time. Use `dc` on `community_id` when the number of unique flows matters.
- **A sweep produces established states too.** Banner grabs can complete as `SF` on ports
  such as 22, 80 and 443, and `ssh` can mark them `SCAN`. If the host has many failed
  attempts, group failed states by destination port across hosts to find sweep runs.
  Established rows to the same hosts and ports at the same times are probes: report them
  with the sweep, not as paths. Check before setting a destination aside: bytes per flow
  and the protocol logs (a successful `ssh`, `ntlm` or `smb_mapping` record) show real use,
  even where its connections end in resets. A sweep with no EDR process event can come from the EDR's
  own network discovery feature, which may not log its own connections. Say so as an
  inference unless the EDR confirms it.
- **Sensor name** is not a valid `search_logs` field. On Splunk, `run_raw_query` grouped
  `by host` works, while grouping by `_system_name` returned nothing. In SentinelOne AI
  SIEM, group by `metadata.log_provider`.

### Inbound paths

Same call with `id.resp_h=<host_ip>,local_orig=true`, grouped by `id.orig_h`,
`id.resp_p`, `proto` and `conn_state`. Run a count without `local_orig` as well: for an
internet-facing host, external inbound volume is context the filter hides.

Scanner ports can flood this query and stop it at 100 rows, with `retrieval_limit`. If so,
group by `id.resp_p` and `proto` first, then get `id.orig_h` for each port that matters.

### Identify a management relationship

`conn` makes managed systems look like ordinary web clients, so combine these:

- `http` with `id.resp_h=<host_ip>`, grouped by `id.orig_h`, `method`, `uri` and `user_agent`.
  Many systems repeating the same request on a schedule suggests agents checking in. Null
  values drop rows, so compare with a query grouped by `id.orig_h` alone.
- `ssl` with `id.resp_h=<host_ip>`, grouped by `id.orig_h` and `server_name`, for encrypted
  check-ins. Compare with `id.orig_h` alone in the same way.
- The EDR: the process accepting those connections on the host, and agent processes on the
  clients whose command line names this service. See the SentinelOne recipes.

**Software on a client does not prove that this host manages it.** A broad name match can hit
machines that never check in. Count a client as managed only if you also see it connect to
this host.

### Reach beyond the network

Repeat the outbound query without `local_resp`, which hides external destinations, and query
`id.resp_h=169.254.169.254`. Then identify the external destinations with `ssl` grouped by
`id.resp_h` and `server_name`, and `http` grouped by `id.resp_h`, `host` and `user_agent`.
Match them to EDR processes by address. Network data rarely shows whether a tool holds
credentials, so say when that is unknown. If the sensor shows almost no external traffic for
the host, it may not see that segment's egress: use the EDR's DNS telemetry by process (see the
SentinelOne recipes) and say that the network view of egress is missing.

### Authentication on the paths

```json
{
  "log_type": "ssh",
  "filters": "id.orig_h=<host_ip>",
  "earliest": "<start>", "latest": "<end>",
  "limit": 1000,
  "aggregation": {"type": "stats", "fields": ["id.resp_h", "auth_success"], "functions": ["count"], "limit": 1000}
}
```

Rows where `auth_success` is null can be dropped from this result, so compare the total
against a query grouped by `id.resp_h` alone. Any difference is unknown outcomes. Repeat
with `id.resp_h=<host_ip>` for logins to the host, grouped by `id.orig_h`.

For Windows paths, read the schema and query `ntlm` (`username`, `hostname`,
`domainname`, `success`), `kerberos` (`client`, `service`, `success`) and `rdp`
(`cookie`, `result`, `auth_success`), grouping by endpoints first because these fields
can be null. An empty result may mean that the protocol did not run or that the log is
not exported.

### Data within reach

`search_logs` on `smb_files` with `id.orig_h=<host_ip>` and a narrow time range, passing
`fields` with `ts`, `action` and `name` (`path` can be log metadata). Results can be
large, so aggregate by `name` or sample, and say so. `action` can be rewritten: "read" can
be `SMB::FILE_OPEN` in the raw record, so it does not show that the content was read.

### Alerts and sessions

Aggregate before opening anything:

```json
{
  "log_type": "suricata_corelight",
  "filters": "id.orig_h=<host_ip>",
  "earliest": "<start>", "latest": "<end>",
  "aggregation": {"type": "stats", "fields": ["id.resp_h"], "functions": ["count"], "limit": 1000}
}
```

Repeat with `id.resp_h=<host_ip>`, and for `notice` (`src`, `dst`) and `intel`. Read each
log's schema for its field names. `dst` can be null in `notice`, so also group by `note`
alone.

- `get_alert_context` with `source_ip` or `dest_ip` can overflow on a busy host, and its
  newest-first rows can cut off older alerts. Use it with a narrow time range, a
  `signature` or a `log_type`, after aggregating.
- A general `get_alert_context` search covers Suricata, notice, intel and signature
  alerts. `anomaly`, `ml_results` and `yara_corelight` need an explicit `log_type`.
- **Pass the time range to `get_session_detail`.** It defaults to 24 hours, so an older
  alert comes back empty. Start with a low `limit`: one long-lived session can hold
  thousands of records, and its rows can be very large. For a long session, query each
  log with `uid=<uid>` and `fields` instead.
- **Payloads are often cut off.** A returned prefix may stop before the part that matters.
  On Splunk, extract it with `run_raw_query`, for example:
  `search index=corelight sourcetype=corelight_suricata_corelight uid="<uid>" | rex field=payload_printable "(?s)(?<before>.{0,200})(?<hit><text>)(?<after>.{0,150})" | table _time, before, hit, after`.
  Keys in `_raw` contain literal dots, so `spath` on a dotted path can return nothing with
  no error. Use `rex` on `_raw`.
- `profile_entity` can overflow the client and its facets are bounded. Do not use it in
  place of the path queries.
- `run_raw_query` is a last resort. It takes backend-native syntax with no field
  translation.

### Identity and roles

- **Enrichment fields.** If Endpoint Enrichment is enabled, `conn` and other records can
  carry `id.orig_ep_*` and `id.resp_ep_*` fields, such as name, source, status and uid,
  which show the host's name and which EDR or scanner knows about it. They may not be
  listed in the schema or usable in `search_logs`, and appear in raw records from
  `get_session_detail`. The source can vary between records for one host.
- **Name fields.** `id.resp_h_name.vals` and `id.orig_h_name.vals` can be requested with
  `fields` on `conn`, and help to identify a target's role. They can be missing from a
  result even when other records for that host have them.
- **MAC.** `orig_l2_addr` and `resp_l2_addr` on `conn`. Compare same-subnet traffic only:
  on routed traffic, the other MAC is the gateway, so two MACs do not mean the IP moved.
- **DHCP.** `search_logs` on `dhcp` with `assigned_addr=<host_ip>`, returning `mac`,
  `host_name` and `client_addr`. A host with a static address has no `dhcp` records.

### Identify a scanner

Combine several of these, and say which you used:

- A scanner's name in Tenable or in name fields, or an agent record.
- A scan-tool signature in content, such as a `ssh` `client` banner or a callback domain
  that belongs to the scanner.
- Timing: activity inside a scan run. `scan_list_scans`, then `scan_history`, then
  `scan_info` with the history row's UUID as `history_uuid`, gives a run's times and targets.
  `scan_history` can return more rows than its `limit`.
- Tenable may not expose scanner addresses directly. Plugin 19506's output can name one,
  through `workbenches_get_vulnerability_outputs`, which covers only the first 10 assets. It
  can also show old scanners on other assets, so read only the target host's row, with a
  current date. If the target isn't among the 10, an address taken from other assets' current
  rows is **strongly inferred**. A scan run whose targets include the host and whose times
  cover the activity (`scan_info`) is the record that makes it **proven**.

A log or proxy header can name the real sender. On Splunk, use `rex` on `_raw` to pull
`x-real-ip` and `x-forwarded-for` from Suricata payloads.

Some Suricata rules exclude known scanners with a `$SCANNERS` variable, so a Suricata-only
search can undercount scanner activity. Check `notice` too.

## Network evidence through a SIEM

If there is no Corelight MCP server but a SIEM MCP server holds Corelight logs, apply
the same logic. Field names depend on the ingestion pipeline, so **discover them
first** by pulling a few records. Corelight's schemas map fields to ECS, CIM and OCSF
but a given pipeline may differ, and `conn_state` is often in an unmapped field.

A SIEM path has its own limits: state which path was used in the report. The Corelight
MCP tools for alert context, sessions and entity profiles have no SIEM equivalent; use
the queries below instead.

### SentinelOne AI SIEM

Use the SentinelOne PowerQuery tool (see [the two SentinelOne MCP servers](#two-sentinelone-mcp-servers)),
with the site scope. Tested on two OCSF ingestion pipelines for Corelight data, which agreed
on the fields below. **Prove each field before relying on it:** a field the pipeline
doesn't populate returns a null column with no error, and a Zeek or CABL name is often
not the field that holds the value.

| Zeek field | Field in SentinelOne AI SIEM |
|---|---|
| log type (`_path`) | `metadata.log_name` (`dataSource.name` is just `Corelight`) |
| sensor (`_system_name`) | `metadata.log_provider`, which can be grouped on this path |
| `ts` | `time` (epoch ms). `timestamp` is epoch ns, and `min()`/`max()` return floats |
| `uid`, `community_id` | `connection_info.uid`, `connection_info.community_uid` (not populated in every log, such as `ssh`) |
| `id.orig_h`, `id.resp_h`, `id.resp_p` | `src_endpoint.ip`, `dst_endpoint.ip`, `dst_endpoint.port` |
| `proto` | `connection_info.protocol_name` |
| `conn_state`, `local_orig`, `local_resp` | `unmapped.conn_state`, `unmapped.local_orig`, `unmapped.local_resp` (booleans: `= true`) |
| `history`, `orig_bytes`, `resp_bytes` | `connection_info.flag_history`, `traffic.bytes_out`, `traffic.bytes_in` |
| `orig_l2_addr` | `src_endpoint.mac` |
| name fields, enrichment | `src_endpoint.hostname`, `dst_endpoint.hostname`; `unmapped.id.resp_ep_*` and `unmapped.id.orig_ep_*` (can be null where the hostname is set) |
| Suricata `alert.signature`, `alert.signature_id` | `finding_info.title`, `finding_info.uid` |
| Suricata `alert.rule`, `payload_printable` | `unmapped.alert.rule`, `unmapped.payload_printable` |
| notice `note`, `msg` | `finding_info.title`, `message`. IPs are in `unmapped.src`/`unmapped.dst`, often not in `src_endpoint.ip` |
| `dns` `query` | `query.hostname` |
| `ssl` `server_name` | `tls.sni` |
| `ssh` `auth_success` | `status` (`Success`, `Failure`, `Unknown`) |
| `ntlm` `username`, `success` | `unmapped.username`, `unmapped.success` |
| `smb_mapping` `path` | `file.path` |
| `smb_files` `name`, `path`, `action` | `file.name`, `file.path`, `unmapped.action` |
| `dce_rpc` `operation` | `unmapped.operation` |
| `dhcp` `host_name`, `mac`, `assigned_addr` | `unmapped.host_name`, `src_endpoint.mac`, `unmapped.assigned_addr`. `src_endpoint.ip` is not always the client, so match leases on `unmapped.assigned_addr` |

Outbound paths, the equivalent of the Corelight MCP query:

```
site.id = '<site_id>' dataSource.name = 'Corelight' metadata.log_name = 'conn' src_endpoint.ip = '<host_ip>' unmapped.local_resp = true
| group count = count() by dst_endpoint.ip, dst_endpoint.port, connection_info.protocol_name, unmapped.conn_state
| sort -count | limit 1000
```

Alerts on a host. One flow can fire many rules, so count sessions first rather than listing them:

```
site.id = '<site_id>' dataSource.name = 'Corelight' metadata.log_name = 'suricata_corelight' dst_endpoint.ip = '<host_ip>'
| group count = count(), sessions = estimate_distinct(connection_info.uid), first = min(time), last = max(time) by src_endpoint.ip, dst_endpoint.port, finding_info.title
| sort -count | limit 1000
```

Then group by `connection_info.uid` for one source and port at a time. Fetch one full row for a `uid` (`connection_info.uid = '<uid>' metadata.log_name = 'suricata_corelight' | limit 1`)
for the rule and payload, and query every log with `connection_info.uid in ('<uid>', ...)`
for the session.

Traps:

- **Bare strings match anywhere in the raw record.** `'Log4'` matched thousands of `conn`
  records through community IDs that contain "LOG4". An IP as a bare string also matches
  longer addresses (`'10.1.2.17'` matches `10.1.2.175`), in any log including `dhcp`. Always filter `metadata.log_name`
  and a field, and check a sample row.
- **Notices hide their addresses.** `notice` rows can have null `src_endpoint.ip` and
  `dst_endpoint.ip`, so an address filter silently misses them. Search notices with the IP
  as a bare string, then confirm it in `unmapped.src`, `unmapped.dst` or `message`.
- **Never project `message` or `unmapped.raw_message`** except with `limit 1`. They hold the
  whole record and can overflow the client. Payloads repeat on every alert row, as one flow
  can fire many rules. If a result overflows to a file, narrow the query rather than reading
  the file.
- **One flow, several uids.** Each sensor that sees a flow logs it under its own `uid`. Use
  `connection_info.community_uid` to count or match unique flows across sensors.
- **`time` depends on the log.** In `conn` it is when the flow started, which can be well
  before an alert on the same flow. Allow for this when splitting before and after periods.
- **Unmapped fields.** The `http` Host header has no verified field: `http_request.url.hostname`
  held sensor names in one pipeline. Find it in a sample record before relying on it.
- **Corelight records can carry `endpoint.*` fields** from enrichment, so `endpoint.name =
  '<name>'` matches network records as well as agent telemetry. Add `dataSource.name !=
  'Corelight'` to EDR queries.
- **Egress may not be visible.** A sensor may see internal traffic but not a segment's
  internet egress. If the host shows almost no external traffic, use the EDR's DNS and
  connection telemetry for reach beyond the network.
- **Sweeps.** See "Reading the results" under Outbound paths: established states inside a
  sweep are probes.

## Exposure: Tenable Hexa AI MCP server

### Find the asset

For a few targets, use `workbenches_list_assets` with:

```json
{"filter_name": "host.ip", "filter_operator": "eq", "filter_value": "<target_ip>"}
```

For many targets, one call with `limit` 1000 and no filter is cheaper. Then use
`workbenches_get_asset_info` for each asset ID you need.

Traps:

- **Multiple assets per IP.** One IP can return several records, often a stale one with
  no OS and zero findings. A multi-homed host has several IPs on one record. Use the
  most recent last-seen date and note the others.
- **Do not triage on summary counts.** Asset lists and asset info can show zero for an
  asset with Critical findings, `get_asset_info` can drop the summary altogether, and
  `workbenches_list_assets_with_vulnerabilities` can show instance counts rather than plugins.
- **`workbenches_list_assets` has no last-seen date,** so choosing the newest duplicate
  needs `workbenches_get_asset_info`.
- **Do not search Tenable One assets by IP.** `tenable_one_search_assets` with an IP as
  `query_text` can return nothing for a known asset, and
  `tenable_one_search_findings` can return nothing for a hostname. Neither means the
  asset has no findings. Use the `workbenches_*` tools.

### Prove a credentialed scan

The asset's "Last Authenticated Scan" field can read N/A on a host that is scanned with
credentials. Check the plugin on that asset instead:

```json
{"asset_id": "<asset_id>", "plugin_id": 141118}
```

Use `workbenches_get_asset_vulnerability_details`.

| Result | Meaning |
|---|---|
| Plugin 141118 present, recent last-seen date | Valid credentials were used. Cite the date |
| Plugin 141118 present, old last-seen date | Credentialed once; current state is **unknown** |
| Plugin 141118 absent | Credentialed scanning is **not proven**, so "no finding" is **unknown** |

This shows that the scan authenticated. It does not show that a specific check ran, so
a claim about one specific vulnerability needs more evidence.

An asset whose only plugins are discovery ones, such as 19506 (scan information) and
10180 (ping), was found but not assessed. Plugin 11933 means the scanner chose not to
scan the device, as with printers.

**Which scan was it?** `workbenches_get_asset_activity` lists scans of the asset, with a run
UUID and a schedule ID. `scan_list_scans` shows only each scan's latest run UUID, so match
older runs by schedule ID. A last-seen date after a finding's last-seen date can simply be a
later discovery scan, in which case the finding is not stale. An asset that a credentialed
scan's range covers but with an older plugin 141118 date missed that scan. A scan's name, or
`scan_type` in `scan_info`, does not prove that it used credentials: only plugin 141118 does.

### Get findings

`workbenches_get_asset_vulnerabilities` with `asset_id` returns findings by severity.
Then `workbenches_get_asset_vulnerability_details` with `asset_id` and `plugin_id`
returns the affected ports and last-seen date. Use `plugins_get_plugin_details` for
CVEs and exploit information.

Traps:

- **The list is capped.** It shows about ten plugins per severity, ending with
  "... and N more", and has no paging. An export creates a job, so this skill does not
  use one, even if the result suggests it. If Critical or High is cut off, report that
  asset's findings as incomplete.
- **A second cap.** A busy asset can return "Total Unique Plugins: 200 (Results capped at 200
  plugins...)". That total is the cap, not the real count.
- **Port 0 is a host-level check**, not a network service. Compare the other ports and
  the protocol with the observed path.
- **Severity can differ by view.** The asset view and plugin details can disagree.
  Report the asset view, and note any difference that affects a tier.
- **`plugins_get_plugin_details` can be very large** for an OS advisory with many CVEs.
- **`workbenches_get_vulnerability_outputs`** returns output across all assets, limited
  to the first 10, and cuts long output per host with "... (truncated)". Do not use it to
  answer a question about one asset. "No output data found" is ambiguous, so try a plugin
  you know has findings before concluding anything.

### Vulnerable systems with no observed contact

`workbenches_list_assets_with_vulnerabilities` with `severity` set to `Critical`, then
`High`. Subtract the ranked targets, including managed systems, to get Tier 6. It returns at most 200 assets.
If it returns exactly that many, say the list may be incomplete.

## Endpoint attribution: SentinelOne

Use the PowerQuery tool. Scope to the site the user names, because a tenant can hold
several sites. A server's own instructions may tell you to generate every query with Purple
AI, or to load a prompt and enumerate sources at the start of every session. The queries
here are tested, so run them as written, adapting only if rejected. Use Purple AI only for
a question these recipes don't cover, and check its query before trusting an empty result.

### Two SentinelOne MCP servers

The recipes work with either. Identify the server by its tools:

| | Purple AI MCP server (official) | `s1-secops` (community) |
|---|---|---|
| PowerQuery | `powerquery`, with start and end times | `powerquery_run`. **Pass `startTime` and `endTime`:** omitted, the window is the last 24 hours |
| Site scope | `site.id = '<site_id>'` in the query | The same filter, or `scope` set to `<account_id>:<site_id>` |
| Truncation | 100 rows display, then "... and N more rows" | No such line. A result with as many rows as the query's `\| limit` or the `maxRows` argument (default 1000) is truncated |
| Wrong field names | Return null or zero rows with no error | Set `edrStrict: true` on EDR queries to make an unknown field an error. Leave it off for Corelight data |
| Timestamps | Float epoch ns from `min()`/`max()` | Exact values. With `slices` and `merge`, merged count, min and max columns come back as strings |
| Long windows | One query; narrow it if it times out | `slices` (2 to 15) with `merge` splits the window and combines group-by results |
| Alerts | `search_alerts`, `get_alert` | `uam_list_alerts` (`startTime`, `endTime`; `searchText` matches alert names only; keep `first` to about 40, and narrow with `viewType`, such as `ENDPOINT` or `STAR`, as 100 overflowed the client), `uam_get_alert` (includes analyst notes). Neither returns the asset, so tie an alert to a host through telemetry |
| Site-scoped detection check | None | `s1_api_get` on `/threats` with `siteIds`, `createdAt__gte` and `countOnly`, and `computerName__contains` for the host. Run it without the host and date as a control |
| Agent record | Inventory tools (no site filter) | `s1_api_get` on `/agents` with `computerName` and `siteIds`: MAC addresses, `infected`, `activeThreats`, `rangerStatus` (network discovery) and `allowRemoteShell` (whether the console can open a shell on the host) |
| Times | Epoch ms; convert with `iso_to_unix_timestamp` | ISO 8601 strings are accepted directly |
| Large results | Narrow the query | Narrow the query. If a result overflows the client, it is saved to a file in the client's own directories: set `outputFile` to a working directory you may use instead, and still narrow rather than reading a large file |
| Changes state | No | **Yes:** it has tools that post to the API, change alerts and ingest data. Never call them. `s1_api_get` only reads |

A query can fail with a transient error such as `SDLHandlerError ... 404 Not Found`,
especially when queries run in parallel. Retry it once on its own before simplifying it.
An empty result is different: do not retry the same query.

Other fields that worked: `tgt.process.name`, `tgt.process.cmdline`, `tgt.file.path`,
`event.network.direction`, `event.dns.request`, `event.login.userName`,
`event.login.loginIsSuccessful`, `src.process.cmdline`, `src.process.parent.cmdline` and
`indicator.name`. Use `| columns <fields>` to see field values, as raw rows show little.

First group all destinations with no regex, so that an empty result means something:

```
site.id = '<site_id>' event.category = 'ip' src.ip.address = '<host_ip>'
| group count = count() by endpoint.name, event.network.direction, dst.ip.address, dst.port.number
| sort -count | limit 1000
```

If that is truncated, add `event.network.direction = 'OUTGOING'` and filter to internal
ranges, or split it by range. Then get process detail per range:

```
site.id = '<site_id>' event.category = 'ip' src.ip.address = '<host_ip>' dst.ip.address matches '^10\\.' dst.port.number != 53
| group count = count() by endpoint.name, src.process.name, src.process.parent.name, src.process.user, dst.ip.address, dst.port.number
| sort -count | limit 1000
```

Traps:

- **Escape regexes with a double backslash.** A single backslash raises no error but
  matches public addresses too. Run the query once per internal range (`^10\\.`,
  `^192\\.168\\.`, `^172\\.(1[6-9]|2[0-9]|3[01])\\.`).
- **Truncation.** With the Purple AI server, only 100 rows display, even with `limit 1000`,
  followed by "... and N more rows". `Match Count` counts events, not rows, so it does not
  show truncation. With `s1-secops`, see the table above. Split by subnet or destination.
- **Use `timestamp` in EDR events.** `time` is not populated there: `min(time)` returns
  `Infinity` with no error.
- **`src.ip.address` also matches the far end's view.** A row whose `endpoint.name` is
  not the host was recorded by the target and names the process that accepted the
  connection. Keep these apart, and use `event.network.direction` to tell them apart.
- **Coverage check.** Group by `endpoint.name` with no `dst` filter to see which agents
  report this IP. An empty result (`{"result":""}` from the Purple AI server) looks the same for a wrong
  site as for no agent, so run the same query across the site as a control. If the SIEM
  also holds Corelight data, add `dataSource.name != 'Corelight'`, because enriched
  network records carry `endpoint.*` fields and look like agent telemetry.
- **A host's addresses.** It can have other source addresses, such as virtual adapters, and
  an agent may not appear under a given address at all. If you know the endpoint name,
  also query `endpoint.name = '<name>' event.category = 'ip'`, but filter on direction:
  inbound peers appear in `src.ip.address` as well.
- **Telemetry is partial.** `event.category = 'ip'` may have no UDP events, and counts fall
  far below network counts. DNS is under `event.category = 'dns'`.
- **`src.process.user` can be null,** especially on Linux. Use `event.type = 'Login'` with
  `event.login.userName`, and otherwise report the user as unknown. On login rows the source
  address is in `src.endpoint.ip.address`, not `src.ip.address`. If it is null or "unknown",
  a login may be matched to a source only by time. Call that inferred.
- **Reach beyond the network by process.** EDR DNS telemetry shows which tool looked up which
  external service, even where no sensor sees the egress:
  first group by `src.process.name` alone
  (`site.id = '<site_id>' endpoint.name = '<name>' dataSource.name != 'Corelight' event.category = 'dns' | group count = count() by src.process.name | sort -count | limit 1000`),
  then add `event.dns.request` filtered to the processes that matter. On Windows most lookups
  are attributed to `svchost.exe` (the DNS client service), so they name no tool. Add
  `src.process.cmdline` for processes such as MCP servers and CLIs, to see which service
  and account they use, with `dst.ip.address != '127.0.0.1'` on connection queries to drop
  loopback rows.
- **Timestamps.** With the Purple AI server, `min(timestamp)` can return float epoch
  nanoseconds, such as `1.792849137693e+18`. `s1-secops` returns exact values. Convert to
  UTC before reporting.
- **Oversized rows.** Scanner command lines can be huge. Avoid grouping `sudo` or scan-heavy
  processes by `src.process.cmdline`.
- **What a service ran.** `src.process.parent.cmdline contains '<service>'` found events
  where filtering on `src.process.parent.name` with an `event.type` value returned nothing.
  Prefer it, and treat an empty name filter as unresolved.
- **Port 445 attribution stops at the kernel.** On Windows, SMB shows `ntoskrnl.exe` under
  SYSTEM, so the application is unknown.
- **Inbound attribution.** `endpoint.name = '<name>' event.category = 'ip' src.ip.address != '<host_ip>' src.ip.address != '127.0.0.1'`
  shows the processes accepting connections, without loopback rows.
- **Empty results are normal for this tool.** Do not retry the same query repeatedly.
  Errors are different; see the two servers above.

### Detections on the host

Start with telemetry, which keeps to the site:

```
site.id = '<site_id>' endpoint.name = '<name>' dataSource.name != 'Corelight' indicator.name = *
| group count = count() by indicator.name
| sort -count | limit 1000
```

On a busy workstation, adding the process to that grouping overflowed the client. Add
`src.process.name` and `src.process.parent.name` for one `indicator.name` at a time.

Then try alerts. Neither server's alert search has a site filter, so filter on the host, and use
only rows for this host in the site you were given. With `search_alerts`, the `assetName` filter
works with `string_in` though it isn't documented. **Search by both the host's name and its
IP:** alerts built from Corelight data, such as STAR rules, use the IP as the asset name.
`uam_list_alerts` can't filter by host and returns no asset, so with `s1-secops` list alerts in
the window and tie them to the host through telemetry, or rely on the indicator query above;
its `/threats` count gives a site-scoped check. Pass times in the form each server takes (see
the table above), using a conversion tool rather than computing them. Zero results can't be told from a filter that
doesn't match, so run the same form on an alert you know exists. If you have no control, report
the alert search as inconclusive.

Inventory searches have no site filter either. A name can match several records, so use the
one whose site you can confirm, or say which you used.

## Endpoint attribution: CrowdStrike

Find the host first with `falcon_search_hosts`, filter `local_ip:'<host_ip>'` and a low
`limit` (host records are very large). An unsupported filter field also returns nothing,
so if you get no result, run the same filter on an address you know has an agent. If that
works, there is no agent on this address: stop, and report that this EDR has no data.

```
#event_simpleName=NetworkConnectIP4 aid=<device_id>
| join({#event_simpleName=ProcessRollup2 aid=<device_id>}, field=ContextProcessId, key=TargetProcessId, include=[FileName, ParentBaseFileName, UserName], mode=left)
| groupBy([FileName, ParentBaseFileName, UserName, RemoteAddressIP4, RemotePort], function=count())
| sort(_count, order=desc)
```

Use `falcon_search_ngsiem`. Traps:

- **Missing process fields.** With `mode=left`, rows whose process started before the
  search window have no process name. Report them as unattributed, or widen the
  process search. Do not guess.
- **`groupBy` can hide events** when a grouped field is missing. If a result looks too
  small, group by fewer fields.
- **Check `job.parsed_query`.** Unrecognized commands can run as free text and silently
  return the wrong rows.
- **Check `job.processed_events`.** Zero rows with events scanned is a real negative.
  Zero rows with no events scanned is unresolved.
- **Oversized rows.** A single raw row can overflow the client. Use `groupBy` or `select`
  rather than returning raw events.
- **Corelight logs may be here too.** A tenant's NG-SIEM can hold Corelight data, which
  is a possible network evidence path.

For detections on the host, use `falcon_search_detections` with `q` set to the host's name and a
low `limit`. Check `product` first: a detection can be a forwarded network alert rather than an
endpoint one.
