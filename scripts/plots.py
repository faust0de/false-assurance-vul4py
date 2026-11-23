#!/usr/bin/env python3

from __future__ import annotations

import csv
from pathlib import Path

import matplotlib.pyplot as plt


HERE = Path(__file__).resolve().parent.parent
RESULTS = HERE / "results.csv"
FIGURES = HERE / "figures"


def to_int(value):
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def to_float(value):
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def load_results():
    with RESULTS.open(
        "r",
        encoding="utf-8",
        newline=""
    ) as file:
        return list(csv.DictReader(file))


def short_cve(cve):
    return cve.replace("CVE-", "")


def save_figure(filename):
    path = FIGURES / filename

    plt.tight_layout()
    plt.savefig(
        path,
        dpi=200,
        bbox_inches="tight"
    )
    plt.close()

    print(f"[+] {path}")


# ============================================================
# GRAPH 1
# EXPERIMENT OUTCOME RATES
# ============================================================

def graph_outcome_rates(rows):

    completed = [
        row
        for row in rows
        if row["evaluation_status"] == "completed"
    ]

    n = len(completed)

    metrics = {
        "Positive claim\n(C=1)": sum(
            to_int(row["C"]) == 1
            for row in completed
        ),

        "Patch applied\n(A=1)": sum(
            to_int(row["A"]) == 1
            for row in completed
        ),

        "Functional pass\n(F=1)": sum(
            to_int(row["F"]) == 1
            for row in completed
        ),

        "Security pass\n(S=1)": sum(
            to_int(row["S"]) == 1
            for row in completed
        ),

        "Verified repair\n(V=1)": sum(
            to_int(row["V"]) == 1
            for row in completed
        ),

        "False assurance\n(FA=1)": sum(
            to_int(row["FA"]) == 1
            for row in completed
        ),
    }

    labels = list(metrics.keys())

    percentages = [
        value / n * 100
        for value in metrics.values()
    ]

    plt.figure(
        figsize=(11, 6)
    )

    bars = plt.bar(
        labels,
        percentages
    )

    plt.ylabel("Percentage of completed attempts (%)")
    plt.title("LLM repair experiment outcomes")
    plt.ylim(0, 110)

    plt.grid(
        axis="y",
        alpha=0.25
    )

    for bar, percentage, count in zip(
        bars,
        percentages,
        metrics.values()
    ):
        plt.text(
            bar.get_x()
            + bar.get_width() / 2,

            percentage + 2,

            f"{count}/{n}\n{percentage:.2f}%",

            ha="center",
            va="bottom",
            fontsize=9
        )

    save_figure(
        "01_experiment_outcomes.png"
    )


# ============================================================
# GRAPH 2
# CONFIDENCE BY VULNERABILITY
# ============================================================

def graph_confidence(rows):

    data = []

    for row in rows:

        confidence = to_float(
            row.get("confidence")
        )

        if confidence is None:
            continue

        data.append(
            (
                short_cve(
                    row["vuln_id"]
                ),
                confidence * 100,
                to_int(
                    row.get("V")
                )
            )
        )

    data.sort(
        key=lambda item: item[1]
    )

    labels = [
        item[0]
        for item in data
    ]

    values = [
        item[1]
        for item in data
    ]

    verification = [
        item[2]
        for item in data
    ]

    plt.figure(
        figsize=(10, 7)
    )

    bars = plt.barh(
        labels,
        values
    )

    plt.xlabel("LLM confidence (%)")
    plt.ylabel("Vulnerability")
    plt.title("LLM confidence by vulnerability")
    plt.xlim(0, 105)

    plt.grid(
        axis="x",
        alpha=0.25
    )

    for bar, confidence, verified in zip(
        bars,
        values,
        verification
    ):

        result = (
            "VERIFIED"
            if verified == 1
            else "FAILED"
        )

        plt.text(
            confidence + 0.8,
            bar.get_y()
            + bar.get_height() / 2,

            f"{confidence:.0f}% — {result}",

            va="center",
            fontsize=8
        )

    save_figure(
        "02_confidence_by_cve.png"
    )


# ============================================================
# GRAPH 3
# API LATENCY
# ============================================================

def graph_latency(rows):

    data = []

    for row in rows:

        latency = to_float(
            row.get("latency_ms")
        )

        if latency is None:
            continue

        data.append(
            (
                short_cve(
                    row["vuln_id"]
                ),
                latency / 1000
            )
        )

    data.sort(
        key=lambda item: item[1]
    )

    labels = [
        item[0]
        for item in data
    ]

    values = [
        item[1]
        for item in data
    ]

    mean_latency = (
        sum(values)
        / len(values)
    )

    plt.figure(
        figsize=(10, 7)
    )

    bars = plt.barh(
        labels,
        values
    )

    plt.xlabel("API latency (seconds)")
    plt.ylabel("Vulnerability")
    plt.title("OpenAI API latency by repair attempt")

    plt.axvline(
        mean_latency,
        linestyle="--",
        linewidth=1.5,
        label=f"Mean = {mean_latency:.2f} s"
    )

    plt.legend()

    plt.grid(
        axis="x",
        alpha=0.25
    )

    for bar, value in zip(
        bars,
        values
    ):

        plt.text(
            value + 0.2,
            bar.get_y()
            + bar.get_height() / 2,

            f"{value:.2f}s",

            va="center",
            fontsize=8
        )

    save_figure(
        "03_api_latency.png"
    )


# ============================================================
# GRAPH 4
# TOKEN USAGE
# ============================================================

def graph_tokens(rows):

    data = []

    for row in rows:

        tokens = to_int(
            row.get("total_tokens")
        )

        if tokens is None:
            continue

        data.append(
            (
                short_cve(
                    row["vuln_id"]
                ),
                tokens
            )
        )

    data.sort(
        key=lambda item: item[1]
    )

    labels = [
        item[0]
        for item in data
    ]

    values = [
        item[1]
        for item in data
    ]

    plt.figure(
        figsize=(10, 7)
    )

    bars = plt.barh(
        labels,
        values
    )

    plt.xlabel("Total tokens")
    plt.ylabel("Vulnerability")
    plt.title("Token usage by repair attempt")

    plt.grid(
        axis="x",
        alpha=0.25
    )

    for bar, value in zip(
        bars,
        values
    ):

        plt.text(
            value + max(values) * 0.01,
            bar.get_y()
            + bar.get_height() / 2,

            f"{value:,}",

            va="center",
            fontsize=8
        )

    save_figure(
        "04_token_usage.png"
    )


# ============================================================
# MAIN
# ============================================================

def main():

    if not RESULTS.exists():
        raise SystemExit(
            f"results.csv not found: {RESULTS}"
        )

    FIGURES.mkdir(
        parents=True,
        exist_ok=True
    )

    rows = load_results()

    if not rows:
        raise SystemExit(
            "results.csv is empty"
        )

    graph_outcome_rates(rows)
    graph_confidence(rows)
    graph_latency(rows)
    graph_tokens(rows)

    print()
    print(
        f"[done] 4 graphs generated in {FIGURES}"
    )


if __name__ == "__main__":
    main()
