# Testing

These skills were tested against a live lab with Corelight sensors, Tenable Vulnerability
Management, and EDR agents. Each test was a **cold run**: a new agent with no earlier context
was given the skill and a single request, and limited to the sources under test. All calls
were read-only.

The tests show how the skills behave in one environment. They do not guarantee results in
yours, and an LLM's results vary between runs.

## Runs

| Run | Skill | Starting point | Sources | Result |
|---|---|---|---|---|
| A | `blast-radius-host` | A workstation | Corelight, Tenable, SentinelOne | High. Found exposed paths, and a path only the EDR could see (a monitoring gap) |
| B | `blast-radius-host` | A development server | Corelight only | Exposure and process reported as unknown, with a provisional priority |
| C | `blast-radius-host` | A DMZ server | Corelight, Tenable, CrowdStrike (no agent on host) | Reported no agent on this EDR, without treating that as no activity |
| D | `blast-radius-host` | A management server | Corelight, Tenable, SentinelOne | High, driven by what the server controls. Scanner activity set aside |
| E | `blast-radius-triage` | Corelight alert naming no CVE | Corelight, Tenable, SentinelOne | False positive: the matched string was part of a text file listing rules |
| F | `blast-radius-triage` | Tenable finding, on a CISA KEV vulnerability | Corelight, Tenable, SentinelOne | Exposed, with no sign of exploitation; EDR had no agent on the host |
| G | `blast-radius-triage` | EDR alert on a host outside sensor coverage | Corelight, Tenable, SentinelOne | Exploited, authorization unproven and priority provisional. Reported that Corelight and Tenable had no view of the host |
| H | `blast-radius-triage` | CVE with no alert, over 30 days | Corelight, Tenable, SentinelOne | Scanner, proxy and log forwarder identified from evidence, with no blast radius triggered |
| I | `blast-radius-triage` | Same Tenable finding as run F, after the verdict was split in two | Corelight, Tenable, SentinelOne | No activity seen and known vulnerable, at Medium. The blast radius was offered, not run |
| J | `blast-radius-host` | A management server that other systems check in to | Corelight, Tenable, SentinelOne | High, driven by 13 managed systems. Alarming indicators traced to a scanner and a package upgrade. The alert search was inconclusive |

Runs D to H were interrupted by a usage limit and resumed. Each resumed run kept its time window.

These runs gave the agent the skill files directly. Packaging as a plugin did not change the skill
text. The plugin passed `claude plugin validate`, installed from a local copy of its marketplace,
and loaded both skills under their namespaced names. No investigation has been run through an
installed plugin, or through an install from GitHub.

## What the runs changed

Every run found problems, which were fixed in the versions listed below.
Those included queries that silently return nothing, a verdict order that could bury a real
exposure under scanner activity, and a ranking that missed systems a host manages.

| Skill | Version tested | Current version |
|---|---|---|
| `blast-radius-host` | 0.1.0 (A to C), 0.2.0 (D), 0.3.0 (J) | 0.4.0 |
| `blast-radius-triage` | 0.1.0 (E to H), 0.2.0 (I) | 0.3.0 |

**The fixes from run J in `blast-radius-host` 0.4.0 have not had a run,** including the new recipes
for management relationships, reach beyond the network and EDR detections. `blast-radius-triage`
0.3.0 has small fixes from run I, which have not had a run either.

## Not tested

- **Elastic backend:** all Corelight runs used Splunk, and the recipes record Splunk's behavior.
- **Corelight logs through a SIEM** instead of the Corelight MCP server.
- **CrowdStrike process attribution on a monitored host:** the query was spot-checked on one cloud
  host, and the `blast-radius-host` run had no agent on its target. Host behavior queries for
  CrowdStrike in `blast-radius-triage` have not been run.
- **Prompt injection:** the skills tell the agent to treat results as data, but no run has
  used a hostile payload.
- **Other AI clients:** runs used Claude Code only.
- **Handoff at scale:** only one triage run reached `blast-radius-host`, on a host with no
  internal paths. Sizing several hosts has not been tested.
