# Report template

Use these sections in this order. Keep every section, and write "None" or "Not available"
rather than dropping one. Do not include credentials or tokens that appear in results.

```markdown
# Triage: <signal>

**Started from:** Corelight alert | Tenable finding | EDR alert | CVE with no alert
**Window:** <start> to <end> UTC
**Activity verdict:** <verdict from the skill>
**Exposure status:** <status from the skill>
**Recommended priority:** Critical | High | Medium | Low, and why. Say if it is provisional
**Summary:** <2–3 sentences: what happened, how we know, and what to do.>

## Sources
| Capability | Source | Status |
|---|---|---|
| Network evidence | <source> | Used / Failed: <reason> / Not connected |
| Exposure | <source> | Used / Failed: <reason> / Not connected |
| Endpoint | <each EDR, one row each> | Used / No agent on host / Not connected |

## The three questions
| Question | Answer | Evidence | Answered by |
|---|---|---|---|
| Is it real? | | | |
| Could it work? | | | |
| Did it work? | | | |

For a CVE with no alert, add a table with one row per host: host, exposure status, attempt, follow-on and activity verdict. List the sources of attempts, each with its class (scanner, relay or other) and the evidence for it.

## What exploitation would look like
Each expectation, and whether it comes from source data, an advisory (cited) or model knowledge.

## Observed
Facts with the source and query behind them.

## Exposure coverage
Plugins for this signal (ID, remote or local), findings, the most recent credentialed scan, and
what cannot be shown. State clearly if a plugin is not proven to have run.

## Inferred
Each inference, and the observations it rests on.

## Unknown and not monitored
Missing sources, unmonitored paths, hosts with no agent, truncated results, and anything that
would change the verdict.

## Blast radius
The `blast-radius-host` assessment for each affected host, or why it was not needed.
List any affected hosts not yet sized.

## Recommended actions
For a human to approve: close, contain, patch or tune, each tied to the evidence.

## Next investigative steps
What to look at next.
```

## Choosing a priority

| Priority | When |
|---|---|
| **Critical** | Exploited or likely exploited, especially with a path to high-value systems |
| **High** | Active with no sign of success on a known-vulnerable target, or an unknown verdict for a high-value target under attempts |
| **Medium** | Active where exposure is unknown, or a known-vulnerable high-value system, even when the only activity is authorized or none was seen |
| **Low** | A false positive, attempted but not exposed, or authorized or no activity with no known exposure |

The priority follows both answers and not the alert's severity. A critical-severity alert can be
Low, and a low-severity alert can be Critical. A known-vulnerable lower-value system with no activity
is Low, but say that it needs patching.
