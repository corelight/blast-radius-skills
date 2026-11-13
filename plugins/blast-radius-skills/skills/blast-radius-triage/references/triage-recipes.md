# Triage recipes

Calls specific to triage. For general traps with each source, read
[the shared source recipes](../../blast-radius-host/references/source-recipes.md) first.
Tool names appear without the prefix your client may add.

## Network evidence: Corelight MCP server

### Open an alert

`get_alert_context` with an `alert_id` and `alert_id_kind`, or with `signature`, `source_ip`,
`dest_ip` and a narrow time range. It returns `alert.rule` for a Suricata alert. Then
`get_session_detail` with the alert's `uids`, passing the time range and a low `limit`. For a
long session, query each log with `uid=<uid>` and `fields` instead.

To read the matched content when the payload is cut off, use the `rex` recipe in the shared
recipes. An empty or partial prefix does not disprove an alert.

### Search for a CVE across the network

Search detections by name, then group by endpoints.

```json
{
  "log_type": "suricata_corelight",
  "filters": "alert.signature=*CVE-YYYY-NNNNN*",
  "earliest": "<start>", "latest": "<end>",
  "limit": 1000,
  "aggregation": {"type": "stats", "fields": ["id.orig_h", "id.resp_h"], "functions": ["count"], "limit": 1000}
}
```

Group by `alert.signature` alone to see which rules fired. For Zeek-based detections, search
`notice` and group by `note`. CVE package notices have names like
`CVE_YYYY_NNNNN::<NAME>`, so use `note=CVE*` to see what exists, because a `CVE_YYYY_NNNNN*`
filter misses detections named after the vulnerability.

Traps:

- **No detection does not mean no attempt.** A rule or package may not exist for this CVE, or
  may not be deployed. Confirm a rule that matches exists by finding it firing on anything in
  the environment, including the scanner. If nothing does, say that you cannot tell.
- **Detection names can mean exposure rather than attack.** Read each signature. For example, a
  rule may fire because a response advertises a potentially affected version.
- **Direction.** Many rules come in inbound and `(Outbound)` pairs, and one flow can fire many
  rules, so a count is alerts, not attempts.
- **Other alert logs.** Check `notice` and `intel` as well, and `anomaly`, `ml_results` and
  `yara_corelight` through `get_alert_context` with `log_type`. Rules can exclude known scanners.
- **Protocol logs can be silent.** An empty `dce_rpc` result, for example, says little if that log
  appears only on ports 135 and 445 in your environment. Check where a log has data before relying
  on its absence, and use `conn` for ports it doesn't cover.

### Follow-on from a target

Compare before and after the signal with the same query over each period:

```json
{
  "log_type": "conn",
  "filters": "id.orig_h=<target_ip>",
  "earliest": "<start>", "latest": "<end>",
  "limit": 1000,
  "aggregation": {"type": "stats", "fields": ["id.resp_h", "id.resp_p", "proto", "conn_state"], "functions": ["count"], "limit": 1000}
}
```

Include all states, as a failed callback attempt is evidence, and many real flows end in a reset.
A destination in the "after" result and not in "before" is a lead rather than a conclusion. Use
periods of equal length, and watch for a known destination whose volume jumps: on a recent alert
it may be the investigation's own tooling. For a callback domain, query `dns` with
`query=<domain>`, grouped by `id.orig_h`, to see who looked it up first. If a leading wildcard
returns nothing, follow the shared recipes' wildcard guidance.

## Network evidence: SentinelOne AI SIEM

Use the field map and traps in the shared recipes' SentinelOne AI SIEM section. All queries
start with `site.id = '<site_id>' dataSource.name = 'Corelight'`.

- **Open an alert:** group `metadata.log_name = 'suricata_corelight'` for the target and port
  by `src_endpoint.ip`, `finding_info.title` and `connection_info.uid`, with `min(time)` and
  `max(time)`. Fetch one full row per `uid` for `unmapped.alert.rule` and
  `unmapped.payload_printable`, then query `connection_info.uid in (...)` across logs for the
  session. Group by `metadata.log_provider` to see which sensors logged it.
- **Search for a CVE:** `metadata.log_name = 'suricata_corelight' finding_info.title contains:anycase 'CVE-YYYY-NNNNN'`,
  and the vulnerability's common name in the same form. For notices, `metadata.log_name = 'notice'`
  grouped by `finding_info.title`; remember that notice addresses may be only in `unmapped.src`,
  `unmapped.dst` or `message`.
- **Follow-on:** the outbound query from the shared recipes with `src_endpoint.ip = '<target_ip>'`
  and no `local_resp` filter, over each period. For a callback domain, `metadata.log_name = 'dns'
  query.hostname contains '<domain>'`, grouped by `src_endpoint.ip`.

## Exposure: Tenable Hexa AI MCP server

### From a CVE to plugins and affected assets

1. `plugins_search_plugins` with the `cve` argument, not `query`. Each result gives the plugin ID,
   severity and **scan type** (remote or local).
2. `workbenches_get_vulnerability_outputs` with `plugin_id` lists the assets with that finding,
   their last-seen dates and the plugin output, such as installed and fixed versions.
   **It is limited to the first 10 results.** If it shows 10, report the list as possibly
   incomplete.

Traps:

- **Do not rely on Tenable One findings to search for a CVE.** `tenable_one_search_findings` with a
  CVE as `query_text` can return nothing while a workbench finding exists on an asset. An empty
  result is not evidence.
- **Some CVEs have many plugins.** Plugin searches return 50 per page. Page through, and use the
  outputs call on the most relevant ones, stating which you checked.
- **Scan type shapes the conclusion, but read the plugin.** A **remote** check reaches the host over
  the network, so a sensor may see the scanner's traffic. A **local** check needs credentials, so
  confirm a recent credentialed scan with plugin 141118. A remote plugin can still rely on a
  self-reported version without testing the flaw. If so, expect no exploit-like probe, and say that
  the finding rests on the version.
- **Findings can be stale.** Compare the finding's last-seen date with the most recent scan able to
  report it: a credentialed scan for a local plugin, or any full scan for a remote one. A discovery
  scan doesn't count. Identify scans as in the shared recipes.
- **Check the output call.** If `workbenches_get_vulnerability_outputs` says "No output data found",
  try a plugin you know has findings. Long output is cut per host.
- **Avoid `workbenches_list_vulnerabilities` for this.** It costs a lot and stops at 200 plugins.

### Without a CVE, or to find where software is installed

`workbenches_get_asset_vulnerabilities` for the asset, then look for findings on the port or
software that the signal targets, using `workbenches_get_asset_vulnerability_details` for ports.

- Software detection plugins may not appear in a CVE search. Look for them by product with
  `plugins_search_plugins` and `query`.
- `tenable_one_search_software` with a product name gives a count of devices, not a list.
- `tenable_one_search_findings` with a **product name** as `query_text` can return findings with
  asset IDs, even though a CVE as `query_text` can return nothing. Map the IDs through
  `workbenches_list_assets`.
- Inventory can match unrelated packages by embedded strings, often with an unknown version.
  Don't count these as installs.

## EDR alerts: SentinelOne

With the official Purple AI MCP server: `get_alert` with an ID, or `search_alerts` with `filters`
as a JSON array and `fields` to limit the output, for example `id`, `name`, `severity`, `status`,
`detectedAt`, `asset` and `detectionSource`. With `s1-secops`: `uam_get_alert` with an ID, which
also returns analyst notes, or `uam_list_alerts` with `startTime`, `endTime` and `searchText`
(alert names only). Neither returns the asset; find the host through telemetry.
Read any analyst notes: an earlier verdict is evidence, not a conclusion.

Traps:

- **Alert searches may span all sites.** There is no site field in the common filters, so an
  alert may belong to a site the user did not name, including a demonstration site. Check the
  asset, and ask if it's unclear.
- **`asset` usually holds a name and ID.** Find its IP in telemetry with
  `endpoint.name = '<name>' event.category = 'ip'`. Alerts built from Corelight data, such as
  STAR rules, use the IP as the asset name instead, so search by both.
- **An empty fulltext search is not proof.** `alertName` and `assetName` fulltext filters work, but
  run a search you know has results as a control, and use `totalCount`.
- **Times are epoch milliseconds.** For a `createdAt` `datetime_range`, use a conversion tool if
  you have one. Check the result: a wrong value returns the wrong alerts with no error.
- **Check `detectionSource`,** which shows the product and vendor that raised it. `CWS` came from
  the workload agent, and `STAR` is a custom rule, which can draw on non-endpoint data.

### Host behavior around a signal

Use the PowerQuery tool, with the site scope and regex rules from the shared recipes. **The
process that was started is `tgt.process.*`.** `src.process.*` is the one that started it, so a
query on `src.process.name` misses leaf commands such as `curl`.

```text
site.id = '<site_id>' endpoint.name = '<name>' event.category = 'process'
| group count = count() by src.process.name, tgt.process.name, tgt.process.cmdline
| sort -count | limit 1000
```

To look for a tool or file by name, filter `tgt.process.name`, `tgt.process.cmdline` or
`tgt.file.path`. An empty result is ambiguous, so run the same form for something you know ran.
Mapped drives may not appear under their drive letter.

Read the results in time order with a narrow window around the signal. Run the same query over an
earlier period, as a service's scheduled work can look like a match. Grouped `min()` and `max()`
timestamps come back as epoch nanoseconds. Connection events are not one per request.

## EDR alerts: CrowdStrike

`falcon_search_detections` with `q`, or a `filter` per its FQL guide, and a low `limit`, because
records are large.

- **A detection may not be from the endpoint.** Check `product`, `source_vendors` and `source_products`.
  `product: thirdparty` with a Corelight vendor is a forwarded network alert. Start from Corelight
  instead, and do not count it as endpoint evidence.
- **`local_address_ip4`** gives the address for a network detection. For an endpoint detection, use
  the device fields.

### Host behavior around a signal (CrowdStrike)

```text
#event_simpleName=ProcessRollup2 aid=<device_id>
| groupBy([ParentBaseFileName, FileName, UserName], function=count())
| sort(_count, order=desc)
```

Use `falcon_search_ngsiem` with `start` and `end` around the signal. Apply the checks in the shared
recipes (`job.parsed_query` and `job.processed_events`).

## Public lookups (optional)

If a CVE lookup or web search tool is connected, you may look up the CVE, product or technique only.
Cite what you use. Never include internal hostnames, addresses, payloads or usernames.
