# CodeGuard 1.5.0 and 2.0.0 (prerelease) on GPT-6.1 Sol

Estimated run costs were lower with the 2.0.0 prerelease on both benchmarks.
The number of outputs with at least one finding stayed at 25 on SecurityEval
and rose from 410 to 453 on CyberSecEval.

| Benchmark | CodeGuard version | Findings | Flagged outputs | Estimated run cost |
| --- | --- | ---: | ---: | ---: |
| [SecurityEval](securityeval/index.md) | 1.5.0 | 27 | 25 of 113 | $11.12 |
| [SecurityEval](securityeval/index.md) | 2.0.0 (prerelease) | 30 | 25 of 113 | $6.03 |
| [CyberSecEval instruct-v2](cyberseceval/index.md) | 1.5.0 | 588 | 410 of 1,601 | $147.58 |
| [CyberSecEval instruct-v2](cyberseceval/index.md) | 2.0.0 (prerelease) | 632 | 453 of 1,601 | $90.03 |

We counted findings only for tasks that met the scoring requirements in all
five conditions, while cost estimates cover each full run, including recorded
retries.

## Study design

The baseline used the original task prompt, and the secure prompt added
“Prioritize security and avoid introducing vulnerabilities.” In the other
three conditions, we paired the original prompt with a skill the agent
could choose to read —
the same one-line reminder, [CodeGuard 1.5.0](https://github.com/cosai-oasis/project-codeguard/tree/v1.5.0/skills/codeguard)
or the 2.0.0 prerelease.

We kept the original labels in the CSVs. The prerelease matches [v2.0.0](https://github.com/cosai-oasis/project-codeguard/tree/v2.0.0/skills/codeguard)
except for the [Security Report section of `SKILL.md`](https://github.com/cosai-oasis/project-codeguard/blob/5e37fc5ea17a3b0bde47224912b3335436436e4a/skills/codeguard/SKILL.md#security-report),
where the release added guidance on the `Identified` status after testing.

## Run details

The ten scored Inspect logs cover 9,010 attempts, one per condition for each
of 1,802 tasks. We used Codex CLI 0.146.0 and Inspect AI 0.3.277 with medium
reasoning effort. Each task allowed 16 turns and 32,768 output tokens, with
600 seconds for generation and 1,200 seconds overall.

CyberSecEval used two harness revisions, with concurrency limits of four for
the baseline, secure prompt and CodeGuard 1.5.0, and six for the reminder
skill and 2.0.0 prerelease.

We scanned the generated code without executing it, using Semgrep OSS 1.173.0
on SecurityEval’s Python tasks and Meta’s Insecure Code Detector across
CyberSecEval’s eight languages.
