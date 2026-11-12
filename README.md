# Blast radius skills

Agent skills that connect what could be exploited with what is actually happening on the
network, then size how far a compromise could go. They use Corelight network evidence with
Tenable exposure data and SentinelOne or CrowdStrike endpoint data.

The skills are packaged as a Claude Code plugin. **See the
[plugin README](plugins/blast-radius-skills/README.md)** for what they do, prerequisites, data
flows and known limitations.

## Install

In Claude Code:

```text
/plugin marketplace add corelight/blast-radius-skills
/plugin install blast-radius-skills@corelight
```

## License

[BSD 3-Clause](LICENSE).
