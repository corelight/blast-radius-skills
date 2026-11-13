# Blast radius skills

Agent skills that connect what could be exploited with what is actually happening on
the network, then size how far a compromise could go. They work across several MCP
servers, using Corelight network evidence as the foundation. The method comes from
[From Exposure to Evidence: Agentic AI and Blast Radius](https://corelight.com/blog/agentic-ai-compromise-blast-radius).

These skills contain only instructions. There is no code to run and nothing to build.

| Skill | Question it answers |
|---|---|
| [`blast-radius-triage`](skills/blast-radius-triage/SKILL.md) | Is this signal real, could it work, and did it? If it is active, how far could it go? |
| [`blast-radius-host`](skills/blast-radius-host/SKILL.md) | If this host is compromised, which other systems could an attacker target next? |

## What `blast-radius-triage` does

It starts from any one of these signals and checks the other sources. The signal does not
have to name a CVE.

| Starting point | Then checks |
|---|---|
| A Corelight alert | Tenable: is the host known to be vulnerable, and is there a check for this? EDR: does host behavior match? |
| A Tenable finding on a host | Corelight and EDR: does any network or host behavior match? |
| A SentinelOne or CrowdStrike alert | Corelight: does network behavior match? Tenable: is the host known to be vulnerable? |
| A CVE with no alert yet | Tenable: which hosts are exposed? Corelight and EDR: is anyone trying it, and did it work? |

It traces the signal to its true origin, including payloads relayed through log pipelines
and proxies, and identifies authorized scanners. It then gives two answers for each host: what
happened (an activity verdict) and whether the host is exposed (an exposure status). If the
signal is active, it runs `blast-radius-host` for each affected host.

## What `blast-radius-host` does

Given a host, the skill:

1. Checks which data sources are connected.
2. Finds the internal systems the host actually reached, from Corelight logs.
3. Pulls Tenable findings for those systems, and checks whether a recent credentialed
   scan backs them.
4. If an EDR is connected, identifies the process and user behind each connection, and
   compares that view with the network to find monitoring gaps.
5. Ranks each system by how directly exposure and evidence line up, including systems
   the host manages, and notes reach beyond the network, such as cloud credentials.
6. Writes a report that separates observed facts from inferences and lists what it could
   not see.

## Prerequisites

| Capability | Source | Required? |
|---|---|---|
| Network evidence | Corelight MCP server, or Corelight logs in a SIEM reachable by MCP, such as SentinelOne AI SIEM | Yes |
| Exposure | Tenable Hexa AI MCP server | Recommended: without it, every target's exposure is reported as unknown |
| Endpoint attribution | SentinelOne MCP server (official Purple AI or community `s1-secops`), or CrowdStrike MCP server | Optional |

If your Corelight logs are in SentinelOne AI SIEM, one SentinelOne MCP server provides both
network evidence and endpoint attribution.

`blast-radius-triage` needs at least two of the three, and reports any question it could
not answer because a source was missing.

You also need an AI client that loads agent skills and connects to MCP servers.

Use read-only credentials wherever the product allows it. The skill instructs the
agent not to change anything, but credentials and permissions are the real boundary.

### Corelight MCP server and schemas

The Corelight MCP server and log schemas ship in the
[Corelight Agent Builder Library](https://corelight.com/blog/ai-agent-network-forensics-investigation).
Corelight customers can download it from [my.corelight.cloud](https://my.corelight.cloud).
It is not part of this repository and has its own license terms.

After you extract the library, verify and set it up as its README describes. It
suggests opening the extracted folder in your AI client and asking:

> Read `AGENTSETUP.md` and set up the Corelight Agent Builder Library for me.

The server reads Corelight data from your Splunk or Elastic deployment.

### Tenable Hexa AI MCP server

This is a hosted service that requires a qualifying Tenable One license and has
**Enable Hexa AI MCP** turned on for the account. See
[Use Tenable Hexa AI via MCP Server](https://docs.tenable.com/exposure-management/Content/getting-started/hexa-AI-MCP.htm)
for license requirements and client setup.

### EDR MCP servers (optional)

The skills work with either SentinelOne MCP server:

- The official [Purple AI MCP server](https://github.com/Sentinel-One/purple-mcp), which is
  read-only.
- The community `s1-secops` MCP server, in SentinelOne's
  [ai-siem repository](https://github.com/Sentinel-One/ai-siem). It also has tools that change
  state, so give it a token for a read-only (Viewer) user, or block its write tools in your client.

For CrowdStrike, see its documentation for the Falcon MCP server, which also exposes tools that
can change state. Install every server at a pinned version, and restrict it to read-only
permissions where possible.

## Install

In Claude Code, install the plugin. It includes both skills:

```text
/plugin marketplace add corelight/blast-radius-skills
/plugin install blast-radius-skills@corelight
```

To install without the plugin, copy both skill directories to where your client loads skills:

```bash
git clone https://github.com/corelight/blast-radius-skills.git
mkdir -p ~/.claude/skills
cp -R blast-radius-skills/plugins/blast-radius-skills/skills/* ~/.claude/skills/
```

Keep the two together: `blast-radius-triage` uses the recipes in `blast-radius-host` and hands
off to it. `blast-radius-host` also works on its own.

## Run

Ask your agent, or invoke a skill by name. With the plugin, the names are
`/blast-radius-skills:blast-radius-triage` and `/blast-radius-skills:blast-radius-host`. If you
copied the directories, they are `/blast-radius-triage` and `/blast-radius-host`.

```text
/blast-radius-skills:blast-radius-host 10.20.30.40
```

```text
What's the blast radius if finance-ws-12 is compromised? Look at the last 14 days.
```

```text
Triage this Suricata alert from web-07 to app-02 at 14:02 UTC. Is it real?
```

```text
Tenable just reported CVE-YYYY-NNNNN on app-02. Is there any sign that it was exploited?
```

```text
/blast-radius-skills:blast-radius-triage Are we exposed to CVE-YYYY-NNNNN, and is anyone trying it?
```

## Output

A Markdown report in the conversation. See the templates for
[triage](skills/blast-radius-triage/references/report-template.md) and
[blast radius](skills/blast-radius-host/references/report-template.md). They contain:

- A verdict or priority, with the reasoning
- The sources used, and any that were missing
- Observed facts and inferences, kept separate
- For blast radius: ranked targets, with each one's path, authentication and findings
- Monitoring gaps, unknowns and incomplete results
- Recommended actions and next investigative steps

## Data flows

The skills make no network calls of their own. Your AI client calls the MCP servers you
connect, and results go to the LLM provider your client uses. **This can include
internal IP addresses, hostnames, usernames, vulnerability data and log payloads.**
Check that this fits your data-handling requirements before use.

If your client has a web search or CVE lookup tool, `blast-radius-triage` may use it to read
about a CVE, product or technique. The skill instructs the agent to send only those terms,
never internal data. Disable those tools if you don't want any public lookups.

## Known limitations

- **Sensor coverage limits the result.** A path no sensor sees cannot appear in network
  evidence. Traffic between virtual machines on one hypervisor is a common blind spot.
- **Observed paths are not all possible paths.** The skill reports connections that
  happened in the window, not everything a firewall allows.
- **Blast radius is an assessment, not a detection.** It sizes potential impact and
  does not establish that a host is compromised.
- **A plugin is not proven to have run.** Tenable can show that a plugin exists and that a
  scan authenticated, but generally not that a specific plugin ran on a specific host.
- **Expected behavior can come from the model.** The triage report labels what exploitation
  should look like by source. Treat anything marked "model knowledge" as unverified.
- **No detection does not mean no attempt.** A rule for the CVE may not exist or be deployed.
- **Logs can contain attacker-controlled text.** The skill tells the agent to treat
  results as data, but no instruction fully prevents prompt injection. Review the
  report, and keep agent credentials read-only.
- **The results depend on the model and the data.** Verify important conclusions
  against the cited sources before acting.

For what has been tested, see [docs/testing.md](docs/testing.md).

## Support

This is a community contribution. It is not covered by Corelight Support, and it is
provided as is under the license below.

## License

[BSD 3-Clause](LICENSE). The skills are packaged as a Claude Code plugin; the plugin manifests
are metadata and contain no code. The Corelight MCP server, the Agent Builder Library and other
products referred to here are separate and have their own terms.
