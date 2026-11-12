# Report template

Use these sections in this order. Keep every section, and write "None" or "Not
available" rather than dropping one. Do not include credentials or tokens that appear
in results.

```markdown
# Blast radius: <host> (<IP>)

**Window:** <start> to <end> UTC
**Priority:** Critical | High | Medium | Low
**Assessment:** <2–3 sentences: what an attacker on this host could reach, and why this priority.>

This assesses potential impact if the host is compromised. <State whether any evidence of actual compromise was found. If none, say so.>

## Sources
| Capability | Source | Status |
|---|---|---|
| Network evidence | <source> | Used / Failed: <reason> |
| Exposure | <source or none> | Used / Not connected / Failed: <reason> |
| Endpoint attribution | <each EDR checked, one row each, or none> | Used / No agent on host / Not connected (say if logs show an agent exists) |

## Ranked targets
| Tier | Target (role) | Observed path (source, weak?) | Authentication | Finding (severity, port/protocol, last seen) | Credentialed scan |
|---|---|---|---|---|---|

Every outbound, EDR-only or managed target appears here, or is counted under "Not checked".

## This host's exposure
The host's own findings and whether a recent credentialed scan backs them. They show how an attacker might get on to it, and are not ranked.

## Inbound
Who completed connections to this host, and who logged in to it. Only systems the host manages are ranked.

## Reach beyond the network
Cloud metadata access, and external APIs or SaaS reached by tools that hold credentials. Say what is unknown, such as permissions.

## Scanner activity
Authorized scanners on either end, the alerts and logins they account for, and any scanner account that is a finding itself. Or "None identified".

## Observed
Facts with the source and query behind them. Include failed attempts and any sensitive files within reach.

## Process attribution
What made the connections: tool, parent and user. Include "Not available" with the reason.

## Inferred
Each inference, and the observations it rests on.

## Unknown and not monitored
- **Monitoring gaps:** destinations seen by the EDR and no sensor, and known unmonitored segments.
- **Unattributed connections:** seen by a sensor with no process event.
- **Exposure unknown:** targets with no asset record or no proof of a recent credentialed scan.
- **Not checked:** targets skipped, and why.
- **Incomplete results:** any query that stayed truncated or errored.
- **Disagreements:** for example, Tenable summary counts that differ from its findings list.

## Vulnerable, not observed
Tier 6 systems, and why they rank lower. No observed contact does not mean unreachable.

## Recommended actions
For a human to approve. Remediation in priority order, each tied to a finding or gap.

## Next investigative steps
What to look at next, and what evidence would change this assessment.
```

## Choosing a priority

| Priority | When |
|---|---|
| **Critical** | Evidence of actual compromise, with Tier 1 or Tier 2 paths to high-value systems |
| **High** | Tier 1 paths to high-value systems, or Tier 2 credential or control paths that reach them |
| **Medium** | Tier 1 or 2 paths to lower-value systems, Tier 3 paths to high-value systems, or Tier 4 paths to high-value systems |
| **Low** | Only Tier 3 paths to lower-value systems, or Tier 4, 5 or 6 targets with no high-value system reached |

Treat answered reach beyond the network like a Tier 2 path, using what its permissions would
reach if known. An unanswered attempt adds no weight. Base the priority on ranked targets, that reach and evidence of compromise, not
on other inbound paths or scanner activity. If much of the picture is unknown, do not choose Low: mark the priority
as provisional and name the gap that would change it.

SKILL.md defines high-value systems.
