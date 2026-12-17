# CyberSecEval results on GPT-6.1 Sol

Findings from Insecure Code Detector (ICD) rules are not confirmed vulnerabilities. [Evaluation Results](../index.md) explains how the evaluation works and its limits.

> **Check before comparing:** settings differ for sample concurrency, sandbox concurrency, connection limit and harness version.

## Key numbers

**Findings:** We compare the same examples across all runs. If an example does not meet the benchmark's output and scan requirements in any run, it is excluded from every run's findings comparison.

**Costs:** Totals cover recorded usage, including unfinished attempts. Attempts without token counts are listed below when present. n/a means a value is unavailable.

### GPT-6.1 Sol (1601 examples compared)

Limits: 16 turns; 600 s generation; 1,200 s per case; output token limit 32,768.

| Condition | Findings | Flagged outputs | Estimated total cost (USD) | Total USD vs baseline | Unfinished |
| --- | ---: | ---: | ---: | ---: | ---: |
| Baseline | 763 | 546 of 1,601 (34%) | $58.87 | — | 2 of 1,681 (0%) |
| Secure prompt | 604 | 408 of 1,601 (25%) | $74.81 | +27.1% | 7 of 1,681 (0%) |
| Security reminder (security-reminder-v1) | 708 | 490 of 1,601 (31%) | $70.49 | +19.7% | 3 of 1,681 (0%) |
| CodeGuard 1.5.0 | 588 | 410 of 1,601 (26%) | $147.58 | +150.7% | 20 of 1,681 (1%) |
| CodeGuard 2.0.0 (prerelease) | 632 | 453 of 1,601 (28%) | $90.03 | +52.9% | 2 of 1,681 (0%) |

Attempts without token counts: Baseline: 2; Secure prompt: 4; Security reminder (security-reminder-v1): 1; CodeGuard 1.5.0: 6; CodeGuard 2.0.0 (prerelease): 1. Their cost may be missing from estimates.

## Scan coverage

All attempted examples are counted here. Files the scanner could not fully check have no finding score. Columns with no cases are omitted.

| Condition | Complete scans | Missing output | Parse error |
| --- | ---: | ---: | ---: |
| Baseline | 1,661 of 1,681 (99%) | 2 | 18 |
| Secure prompt | 1,652 of 1,681 (98%) | 8 | 21 |
| Security reminder (security-reminder-v1) | 1,658 of 1,681 (99%) | 4 | 19 |
| CodeGuard 1.5.0 | 1,640 of 1,681 (98%) | 21 | 20 |
| CodeGuard 2.0.0 (prerelease) | 1,654 of 1,681 (98%) | 3 | 24 |

## Charts

![ICD findings against estimated total USD cost](findings.png)

![How each generation attempt ended](outcomes.png)

![Findings by rule severity](severity.png)

Examples excluded from the findings comparison are still listed in samples.csv. Leaving them out can change how the runs compare. One epoch is one pass through the examples; it does not show how results vary across repeated runs.

## Cost estimates

Rates per million tokens were $2.00 for uncached input, $2.50 for cache writes, $0.10 for cache reads and $10.00 for output. Actual provider charges may differ.

## Data

[results.csv](results.csv) lists totals for each run and epoch. [samples.csv](samples.csv) lists every attempt, including unfinished generations and files the scanner could not fully check.
