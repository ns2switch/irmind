"""Score paired peak Linux RSS measurements for release qualification."""

import argparse
import itertools
import json
from pathlib import Path
import random
from statistics import median


SIZES = (20_000, 40_000, 80_000)
METRICS = ("RssAnon", "VmRSS")
BOOTSTRAP_DRAWS = 10_000


def score_metric(a, b):
    differences = [right - left for left, right in zip(a, b, strict=True)]
    observed = median(differences)
    rng = random.Random(514)
    draws = sorted(
        median(rng.choices(differences, k=len(differences)))
        for _ in range(BOOTSTRAP_DRAWS)
    )
    # Nearest-rank percentiles. Ties count as equally extreme in the exact test.
    lower, upper = draws[249], draws[9749]
    extreme = sum(
        abs(median(value * sign for value, sign in zip(differences, signs))) >= abs(observed)
        for signs in itertools.product((-1, 1), repeat=len(differences))
    )
    baseline = median(a)
    return {
        "A_KiB": a,
        "B_KiB": b,
        "median_A_KiB": baseline,
        "median_B_KiB": median(b),
        "paired_differences_KiB": differences,
        "paired_median_KiB": observed,
        "bootstrap_95_percentile_KiB": [lower, upper],
        "exact_sign_permutation_p": extreme / (2 ** len(differences)),
        "limit_KiB": baseline * 3 / 100,
        "passes_threshold": upper * 100 <= baseline * 3,
    }


def score(rows, series):
    if any(type(row.get("sources")) is not int or row["sources"] not in SIZES for row in rows):
        raise ValueError("use only the three qualification source counts")
    results = {}
    for size in SIZES:
        selected = [row for row in rows if row["sources"] == size]
        if len(selected) < 16 or len(selected) % 2:
            raise ValueError(f"{size}: need at least eight complete pairs")
        expected = [
            (pair, binary)
            for pair in range(1, len(selected) // 2 + 1)
            for binary in ("AB" if pair % 2 else "BA")
        ]
        if [(row.get("pair"), row.get("binary")) for row in selected] != expected:
            raise ValueError(f"{size}: expected alternating A/B and B/A pairs in order")
        for row in selected:
            if row.get("series") != series:
                raise ValueError("mixed or incorrectly labelled allocator series")
            if any(type(row.get(metric)) is not int or row[metric] <= 0 for metric in METRICS):
                raise ValueError("record each peak as positive integer KiB")
            if row["RssAnon"] > row["VmRSS"]:
                raise ValueError("peak RssAnon cannot exceed peak VmRSS")
        results[size] = {
            metric: score_metric(
                [row[metric] for row in selected if row["binary"] == "A"],
                [row[metric] for row in selected if row["binary"] == "B"],
            )
            for metric in METRICS
        }
    passed = all(metric["passes_threshold"] for size in results.values() for metric in size.values())
    return {"series": series, "passes": passed if series == "default" else None, "sizes": results}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("results", type=Path, help="JSONL peak measurements in execution order")
    parser.add_argument("--series", choices=("default", "fixed-allocator"), required=True)
    args = parser.parse_args()
    try:
        rows = [json.loads(line) for line in args.results.read_text(encoding="utf-8").splitlines()]
        outcome = score(rows, args.series)
    except (OSError, ValueError, TypeError, AttributeError) as error:
        parser.exit(2, f"{error}\n")
    print(json.dumps(outcome, indent=2))
    return int(outcome["passes"] is False)


if __name__ == "__main__":
    raise SystemExit(main())
