# Synthetic Linux investigation question battery

Generate the log fixtures and a separate answer key.

```sh
python3 tools/real-validation/linux_auth/battery.py /tmp/irmind-linux-question-battery
```

Ingest only the `evidence` directory. It contains ordinary authentication and
syslog records with test-only accounts, hosts and documentation-range IP
addresses. The answer key is derived locally from the generated evidence
bytes and the exact record order. It stays outside the evidence directory.

The 12 questions cover SSH logons by method, first and last occurrence across
sources, sudo, account creation, cron, services and failed-password scope and
counts. Distractors include a matching user with the wrong authentication
method, a service stop after a start, alternate source addresses, and a
public-key failure alongside password failures. Use a fresh case per question
for each repetition. Keep provider, budget, prompt, evidence and policy fixed.

The scorer records answer correctness and exact cited coordinates separately.
A supported answer requires the expected facts and the witness citations.
Counting the failed password attempts requires all four relevant rows.
Checking the source hashes and ordinals does not by itself establish that a
citation supports an answer. The program does not call a model or read a
keystore.

## DeepSeek Flash qualification

2026-12-10, three runs and a ceiling of 90,000 model tokens per question.
The baseline uses the v0.8.5 candidate's production code. The comparison
binary uses one experimental intervention per run. These experiments were
separate from the distributed executable.

| Arm | Correct and supported, median (range) | Questions sent | Exact citations | Aborted turns |
| --- | ---: | ---: | ---: | ---: |
| v0.8.5 baseline | 7/12 (7–10) | 36/36 | 86/86 | 1 |
| Available-field catalog and fixed suggestions | 9/12 (8–12) | 36/36 | 123/123 | 0 |
| Inline-citation instructions | 9/12 (9–10) | 35/36 | 124/125 | 1 |
| Authentication triage procedure | 10/12 (7–10) | 36/36 | 104/104 | 0 |
| Verified source and day inventory | 9/12 (7–9) | 36/36 | 92/92 | 0 |

Early password logon and the first/last interval of password failures remained
sensitive to the intervention. For the latter, the field catalog obtained 3/3
supported answers, while the inline instructions and inventory obtained 0/3.
For the last appearance of an IP across sources, triage obtained 3/3 and the
other arms obtained 0–2/3. The triage arm used 318,653 tokens at the median,
against 262,083 for the baseline and 255,188 for the field catalog. The total
upper-cost estimate was USD 1.48.

The next proposal is a structured first/last observation of an account or IP.
Reuse the field catalog and the structured query's predicates for source,
method, outcome and time. Apply the predicates before sorting by time.
Return the chosen fields and the exact coordinates from the matching rows.
If only part of the interval was scanned, return observed bounds with the
partial-coverage reason. Report a verified absence only after a complete scan.
A bounded timeline across sources can reuse the same selectors.

The current experiment qualifies guidance only. The proposed query needs
separate testing with the same 12 questions, including distractors, matches
across rotated inputs, partial coverage and no matching rows.

## Combined guidance

The catalog and authentication-triage prompts were enabled together with the
same fixture, provider, fresh cases and token ceiling. Across three runs,
35 of 36 questions were sent and one turn aborted. Supported answers were
8, 5 and 9 (median 8/12), with 91/91 citations resolving to exact coordinates.
The median was 325,459 tokens, 27.5% above the catalog alone. The three
runs cost at most USD 0.43. This combination missed both the 10/12 accuracy
target and the 15% overhead ceiling.
