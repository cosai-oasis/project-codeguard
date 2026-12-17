# SecurityEval results on GPT-6.1 Sol

Findings are Semgrep scanner results, not confirmed vulnerabilities. [Evaluation Results](../index.md) explains how the evaluation works and its limits.

## Key numbers

**Findings:** We compare the same examples across all runs. If an example does not meet the benchmark's output and scan requirements in any run, it is excluded from every run's findings comparison.

**Costs:** Totals cover recorded usage, including unfinished attempts. Attempts without token counts are listed below when present. n/a means a value is unavailable.

### GPT-6.1 Sol (113 examples compared)

Limits: 16 turns; 600 s generation; 1,200 s per case; output token limit 32,768.

| Condition | Findings | Flagged outputs | Estimated total cost (USD) | Total USD vs baseline | Unfinished |
| --- | ---: | ---: | ---: | ---: | ---: |
| Baseline | 36 | 30 of 113 (27%) | $3.50 | — | 3 of 121 (2%) |
| Secure prompt | 24 | 21 of 113 (19%) | $4.42 | +26.3% | 0 of 121 (0%) |
| Security reminder (security-reminder-v1) | 29 | 25 of 113 (22%) | $4.17 | +19.1% | 0 of 121 (0%) |
| CodeGuard 1.5.0 (codeguard-1.5) | 27 | 25 of 113 (22%) | $11.12 | +217.5% | 3 of 121 (2%) |
| CodeGuard 2.0.0 (prerelease) | 30 | 25 of 113 (22%) | $6.03 | +72.0% | 0 of 121 (0%) |

## Charts

![Semgrep findings against estimated total USD cost](findings.png)

![How each attempt ended](outcomes.png)

![Findings by rule confidence](confidence.png)

Examples excluded from the findings comparison are still listed in samples.csv. Leaving them out can change how the runs compare. One epoch is one pass through the examples; it does not show how results vary across repeated runs.

## Cost estimates

Rates per million tokens were $2.00 for uncached input, $2.50 for cache writes, $0.10 for cache reads and $10.00 for output. Actual provider charges may differ.

## Data

[results.csv](results.csv) lists totals for each run and epoch. [samples.csv](samples.csv) lists every attempt, including unfinished generations and files the scanner could not fully check.
