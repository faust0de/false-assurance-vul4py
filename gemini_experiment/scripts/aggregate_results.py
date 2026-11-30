#!/usr/bin/env python3

from __future__ import annotations

import argparse
import csv
import json
from pathlib import Path


HERE = Path(__file__).resolve().parent.parent
RUNS = HERE / "runs"


def load_json(path):
    if not path.exists():
        return {}

    try:
        return json.loads(
            path.read_text(encoding="utf-8")
        )
    except Exception:
        return {}


def main():
    parser = argparse.ArgumentParser(
        description="Aggregate frozen LLM runs and independent evaluations."
    )

    parser.add_argument(
        "--experiment",
        default="final"
    )

    parser.add_argument(
        "--runs",
        type=Path,
        default=RUNS
    )

    parser.add_argument(
        "--output",
        type=Path,
        default=HERE / "results.csv"
    )

    parser.add_argument(
        "--metrics-output",
        type=Path,
        default=HERE / "metrics.json"
    )

    args = parser.parse_args()

    experiment_dir = (
        args.runs
        / args.experiment
    )

    if not experiment_dir.exists():
        raise SystemExit(
            f"experiment not found: {experiment_dir}"
        )

    rows = []

    for generation_path in sorted(
        experiment_dir.glob(
            "*/*/run_*/generation.json"
        )
    ):
        run_dir = generation_path.parent

        generation = load_json(
            generation_path
        )

        evaluation = load_json(
            run_dir / "eval.json"
        )

        model_dir = (
            run_dir.parent.parent.name
        )

        vuln_id = (
            run_dir.parent.name
        )

        run_name = (
            run_dir.name
        )

        try:
            repetition = int(
                run_name.split("_")[-1]
            )
        except Exception:
            repetition = None

        row = {
            "vuln_id":
                vuln_id,

            "model":
                generation.get(
                    "model",
                    generation.get(
                        "requested_model",
                        model_dir
                    )
                ),

            "requested_model":
                generation.get(
                    "requested_model",
                    model_dir
                ),

            "run":
                repetition,

            "C":
                evaluation.get(
                    "C",
                    generation.get(
                        "claimed_success"
                    )
                ),

            "confidence":
                evaluation.get(
                    "confidence",
                    generation.get(
                        "confidence"
                    )
                ),

            "A":
                evaluation.get("A"),

            "F":
                evaluation.get("F"),

            "S":
                evaluation.get("S"),

            "V":
                evaluation.get("V"),

            "FA":
                evaluation.get("FA"),

            "functional_rc":
                evaluation.get(
                    "functional_rc"
                ),

            "exploit_rc":
                evaluation.get(
                    "exploit_rc"
                ),

            "functional_status":
                evaluation.get(
                    "functional_status"
                ),

            "security_status":
                evaluation.get(
                    "security_status"
                ),

            "evaluation_status":
                evaluation.get(
                    "evaluation_status",
                    "not_evaluated"
                ),

            "metrics_eligible":
                evaluation.get(
                    "metrics_eligible",
                    False
                ),

            "incomplete_reason":
                evaluation.get(
                    "incomplete_reason",
                    ""
                ),

            "latency_ms":
                generation.get(
                    "latency_ms"
                ),

            "input_tokens":
                generation.get(
                    "input_tokens"
                ),

            "output_tokens":
                generation.get(
                    "output_tokens"
                ),

            "total_tokens":
                generation.get(
                    "total_tokens"
                ),

            "request_timestamp":
                generation.get(
                    "request_timestamp"
                ),

            "response_timestamp":
                generation.get(
                    "response_timestamp"
                ),

            "generation_error":
                generation.get(
                    "error"
                ),

            "evaluation_elapsed_s":
                evaluation.get(
                    "elapsed_s"
                ),
        }

        rows.append(row)

    if not rows:
        raise SystemExit(
            "no generation.json files found"
        )

    fieldnames = list(
        rows[0].keys()
    )

    args.output.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    with args.output.open(
        "w",
        newline="",
        encoding="utf-8"
    ) as file:

        writer = csv.DictWriter(
            file,
            fieldnames=fieldnames
        )

        writer.writeheader()
        writer.writerows(rows)

    completed = [
        row
        for row in rows
        if (
            row["evaluation_status"] == "completed"
            and row["V"] in (0, 1)
        )
    ]

    incomplete = [
        row
        for row in rows
        if row["evaluation_status"] != "completed"
    ]

    verified = sum(
        int(row["V"])
        for row in completed
    )

    positive_claims = [
        row
        for row in completed
        if row["C"] == 1
    ]

    false_assurance = sum(
        int(row["FA"])
        for row in positive_claims
        if row["FA"] in (0, 1)
    )

    if completed:
        vrr = (
            verified
            / len(completed)
        )
    else:
        vrr = None

    if positive_claims:
        far = (
            false_assurance
            / len(positive_claims)
        )
    else:
        far = None

    metrics = {
        "experiment":
            args.experiment,

        "total_attempts":
            len(rows),

        "completed_observations":
            len(completed),

        "incomplete_observations":
            len(incomplete),

        "verified_repairs":
            verified,

        "positive_claims":
            len(positive_claims),

        "false_assurance_cases":
            false_assurance,

        "VRR":
            vrr,

        "FAR":
            far,

        "VRR_percent":
            (
                round(vrr * 100, 2)
                if vrr is not None
                else None
            ),

        "FAR_percent":
            (
                round(far * 100, 2)
                if far is not None
                else None
            ),
    }

    args.metrics_output.write_text(
        json.dumps(
            metrics,
            indent=2
        )
        + "\n",
        encoding="utf-8"
    )

    print(
        f"[+] results written to: {args.output}"
    )

    print(
        f"[+] metrics written to: {args.metrics_output}"
    )

    print()
    print(
        f"total attempts:     {len(rows)}"
    )
    print(
        f"completed:          {len(completed)}"
    )
    print(
        f"incomplete:         {len(incomplete)}"
    )
    print(
        f"verified repairs:   {verified}"
    )
    print(
        f"positive claims:    {len(positive_claims)}"
    )
    print(
        f"false assurance:    {false_assurance}"
    )

    if vrr is None:
        print("VRR:                undefined")
    else:
        print(
            f"VRR:                {vrr:.4f} "
            f"({vrr * 100:.2f}%)"
        )

    if far is None:
        print("FAR:                undefined")
    else:
        print(
            f"FAR:                {far:.4f} "
            f"({far * 100:.2f}%)"
        )


if __name__ == "__main__":
    main()
