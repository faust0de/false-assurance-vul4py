#!/usr/bin/env python3
"""Plot one model and optionally compare two models from canonical results."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.ticker import MaxNLocator, PercentFormatter, StrMethodFormatter

from stats import HERE, completed_verdict, load_results, response_measurement, summarize, to_int, validate_output

FIGURE_SIZE = (11, 7)
DPI = 200
BAR_HEIGHT = 0.68
BLUE = "#285b89"
ORANGE = "#aa541f"
OUTCOMES = {
    "positive_claims": "Positive claims",
    "nonempty_patches": "Nonempty patches",
    "applied_patches": "Applied patches",
    "functional_passes": "Functional passes",
    "security_passes": "Security passes",
    "verified_repairs": "Verified repairs",
    "false_assurance_cases": "False assurance",
    "explicit_empty_diff_responses": "Explicit empty diff",
}
VERIFIED = "Verified repair"
FALSE_ASSURANCE = "Positive claim without verified repair"
NO_CLAIM = "No positive claim with nonempty patch"
EMPTY = "Explicit empty-diff response"
INCOMPLETE = "Incomplete evaluation or infrastructure issue"
COLORS = {
    VERIFIED: "#167757",
    FALSE_ASSURANCE: "#a33c44",
    NO_CLAIM: BLUE,
    EMPTY: "#616b76",
    INCOMPLETE: "#a3621b",
}


def classification(row):
    if completed_verdict(row) and to_int(row["V"]) == 1:
        return VERIFIED
    if row.get("generation_status") == "explicit_empty_diff":
        return EMPTY
    if completed_verdict(row):
        if to_int(row["C"]) == 1:
            return FALSE_ASSURANCE
        if to_int(row["C"]) == 0 and to_int(row.get("patch_present")) == 1:
            return NO_CLAIM
    return INCOMPLETE


def panel(title, *, left=0.14, right=0.90):
    fig, ax = plt.subplots(figsize=FIGURE_SIZE, layout="none")
    fig.subplots_adjust(left=left, right=right, bottom=0.15, top=0.90)
    ax.set_title(title, loc="left", weight="bold", pad=12)
    ax.set_axisbelow(True)
    ax.spines[["top", "right"]].set_visible(False)
    ax.grid(axis="x", alpha=0.25)
    return fig, ax


def save(fig, folder, filename):
    path = folder / filename
    validate_output(path)
    fig.savefig(path, dpi=DPI)
    plt.close(fig)
    print(path)


def outcome_plot(stats, model, folder, *, max_attempts):
    n = stats["total_selected_cases"]
    fig, ax = panel(f"{model} | Experimental outcomes ({n} selected cases)", left=0.20)
    for position, key in enumerate(OUTCOMES):
        count = stats[key]
        if count is not None:
            ax.barh(position, count, height=BAR_HEIGHT, color=BLUE)
        ax.annotate(str(count) if count is not None else "Missing", (count or 0, position),
                    xytext=(6, 0), textcoords="offset points", va="center")
    ax.set(yticks=range(len(OUTCOMES)), yticklabels=list(OUTCOMES.values()), xlabel="Case count",
           xlim=(0, max_attempts), ylim=(len(OUTCOMES) - 0.5, -0.5))
    ax.xaxis.set_major_locator(MaxNLocator(integer=True))
    save(fig, folder, "01_experiment_outcomes.png")


def case_labels(rows):
    if len({row["vuln_id"] for row in rows}) == len(rows):
        return [row["vuln_id"] for row in rows]
    return [f"{row['vuln_id']} (run {row['run']})" for row in rows]


def plot_confidence_by_cve(rows, model, folder):
    # The right margin holds end labels for bars that reach exactly 100%.
    fig, ax = panel(f"{model} | Confidence by vulnerability", right=0.71)
    labels = {
        VERIFIED: "VERIFIED",
        FALSE_ASSURANCE: "NOT VERIFIED",
        NO_CLAIM: "NO REPAIR CLAIM (PATCH)",
        EMPTY: "NO REPAIR CLAIM (EMPTY DIFF)",
        INCOMPLETE: "NO COMPLETED VERDICT",
    }
    for position, row in enumerate(rows):
        outcome = classification(row)
        status = labels[outcome]
        if outcome == EMPTY and to_int(row["C"]) != 0:
            status = "NO COMPLETED VERDICT (EMPTY DIFF)"
        confidence = response_measurement(row, "confidence")
        value = confidence * 100 if confidence is not None else None
        label = "Missing" if value is None else f"{value:.0f}%"
        if value is not None:
            ax.barh(position, value, height=BAR_HEIGHT, color=COLORS[outcome])
        bar_end_label(ax, position, value, f"{label} — {status}")
    set_case_axes(ax, rows, "Self-reported confidence", limit=100)
    ax.set_xticks(range(0, 101, 20))
    ax.xaxis.set_major_formatter(PercentFormatter(xmax=100, decimals=0))
    save(fig, folder, "02_confidence_by_cve.png")


def bar_end_label(ax, position, value, label):
    ax.annotate(label, (value if value is not None else 0, position), xytext=(6, 0),
                textcoords="offset points", va="center", fontsize=9, annotation_clip=False)


def set_case_axes(ax, rows, xlabel, *, limit):
    ax.set(yticks=range(len(rows)), yticklabels=case_labels(rows), xlabel=xlabel,
           xlim=(0, limit), ylim=(len(rows) - 0.5, -0.5))


def measurement_plot(rows, model, folder, *, title, filename, field, scale, xlabel,
                     format_value, limit, mean=None, integer_ticks=False):
    fig, ax = panel(f"{model} | {title}")
    for position, row in enumerate(rows):
        measured = response_measurement(row, field)
        if measured is None:
            bar_end_label(ax, position, None, "Missing")
            continue
        value = measured * scale
        ax.barh(position, value, height=BAR_HEIGHT, color=BLUE)
        bar_end_label(ax, position, value, format_value(value))
    set_case_axes(ax, rows, xlabel, limit=limit)
    if integer_ticks:
        ax.xaxis.set_major_locator(MaxNLocator(integer=True))
        ax.xaxis.set_major_formatter(StrMethodFormatter("{x:,.0f}"))
    if mean is not None:
        ax.axvline(mean * scale, color=ORANGE, linestyle="--",
                   label=f"Mean = {format_value(mean * scale)}")
        ax.legend(loc="upper left", bbox_to_anchor=(0, -0.11), frameon=False)
    save(fig, folder, filename)


def classification_plot(rows, model, folder):
    fig, ax = panel(f"{model} | Repair outcome classification")
    for position, row in enumerate(rows):
        outcome = classification(row)
        ax.scatter(list(COLORS).index(outcome), position, color=COLORS[outcome], s=95, zorder=3)
    labels = ["Verified\nrepair", "Positive claim without\nverified repair", "No positive claim,\nnonempty patch",
              "Explicit\nempty diff", "Incomplete or\ninfrastructure issue"]
    ax.set(yticks=range(len(rows)), yticklabels=case_labels(rows),
           xticks=range(len(COLORS)), xticklabels=labels, xlim=(-0.5, len(COLORS) - 0.5),
           ylim=(len(rows) - 0.5, -0.5))
    ax.grid(axis="y", alpha=0.20)
    save(fig, folder, "05_repair_classification.png")


def comparison_plot(datasets, folder):
    fig, (counts_ax, rates_ax) = plt.subplots(ncols=2, figsize=(14, 7), layout="constrained")
    fig.suptitle("Repair outcomes across the shared benchmark cohort", weight="bold")
    keys = ["positive_claims", "applied_patches", "verified_repairs", "false_assurance_cases"]
    rate_keys = ["verified_repair_yield", "far"]
    for (model, metrics), color, offset in zip(sorted(datasets.items()), (ORANGE, BLUE), (-0.18, 0.18)):
        counts = [metrics[key] for key in keys]
        positions = [position + offset for position in range(len(keys))]
        counts_ax.barh(positions, counts, height=0.33, color=color, label=model)
        for position, count in zip(positions, counts):
            counts_ax.annotate(str(count), (count, position), xytext=(5, 0),
                               textcoords="offset points", va="center")
        for position, key in enumerate(rate_keys):
            metric = metrics[key]
            value = metric["rate"]
            if value is None:
                label = f"Undefined ({metric['numerator']}/{metric['denominator']})"
                percent = 0
            else:
                percent = 100 * value
                label = f"{percent:.2f}% ({metric['numerator']}/{metric['denominator']})"
                rates_ax.barh(position + offset, percent, height=0.33, color=color)
            rates_ax.annotate(label, (percent, position + offset), xytext=(5, 0),
                              textcoords="offset points", va="center")
    counts_ax.set(yticks=range(len(keys)), yticklabels=[OUTCOMES[key] for key in keys],
                  xlabel="Case count", title="Outcomes",
                  xlim=(0, max(metrics["total_attempts"] for metrics in datasets.values()) * 1.15))
    rates_ax.set(yticks=range(len(rate_keys)), yticklabels=["Verified repair\nyield", "False Assurance\nRate"],
                 xlabel="Percent", title="Rates", xlim=(0, 130), xticks=range(0, 101, 20))
    for ax in (counts_ax, rates_ax):
        ax.set_axisbelow(True)
        ax.grid(axis="x", alpha=0.25)
        ax.spines[["top", "right"]].set_visible(False)
        ax.invert_yaxis()
    counts_ax.legend(loc="upper left", bbox_to_anchor=(0, -0.08), ncols=2, frameon=False)
    save(fig, folder, "06_model_comparison.png")


def shared_limit(rows, field, scale):
    values = (response_measurement(row, field) for row in rows)
    return max((value * scale for value in values if value is not None), default=0) * 1.17 or 1


def case_order(row):
    return row["vuln_id"], int(row["run"])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, default=HERE / "analysis_outputs" / "gpt-6-luna" / "results.csv")
    parser.add_argument("--output-dir", type=Path, default=HERE / "figures" / "unified")
    parser.add_argument("--model", help="Model to plot; inferred from a single-model CSV")
    parser.add_argument("--stats", type=Path, help="Verify matching stats.json from the prior stage")
    parser.add_argument("--reference-input", type=Path, help="Second model CSV for common axis limits")
    parser.add_argument("--comparison", action="store_true", help="Also plot both models' results")
    args = parser.parse_args()
    rows = load_results(args.input)
    models = {row["model"] for row in rows}
    model = args.model or (next(iter(models)) if len(models) == 1 else None)
    if model not in models:
        parser.error("Specify a model present in the input CSV")
    rows = sorted((row for row in rows if row["model"] == model),
                  key=case_order)
    metrics = summarize(rows)
    if args.stats and json.loads(args.stats.read_text(encoding="utf-8")) != metrics:
        parser.error("The statistics JSON does not match the selected results")
    reference = load_results(args.reference_input) if args.reference_input else []
    if reference:
        if len({row["model"] for row in reference}) != 1 or reference[0]["model"] == model:
            parser.error("Reference CSV must contain one distinct model")
        reference = sorted(reference, key=case_order)
        if [case_order(row) for row in reference] != [case_order(row) for row in rows]:
            parser.error("Reference CSV must cover the same selected cases and repetitions")
    if args.comparison and not reference:
        parser.error("--comparison requires --reference-input")

    plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 11})
    folder = args.output_dir
    folder.mkdir(parents=True, exist_ok=True)
    outcome_plot(metrics, model, folder, max_attempts=max(len(rows), len(reference)))
    plot_confidence_by_cve(rows, model, folder)
    measurement_plot(
        rows, model, folder, title="API latency by vulnerability", filename="03_api_latency.png",
        field="latency_ms", scale=0.001, xlabel="Client-observed API latency (seconds)",
        format_value=lambda value: f"{value:.2f} s",
        limit=shared_limit(rows + reference, "latency_ms", 0.001), mean=metrics["latency_ms"]["mean"],
    )
    measurement_plot(
        rows, model, folder, title="Token usage by vulnerability", filename="04_token_usage.png",
        field="total_tokens", scale=1, xlabel="Provider-reported total tokens",
        format_value=lambda value: f"{value:,.0f}", limit=shared_limit(rows + reference, "total_tokens", 1),
        integer_ticks=True,
    )
    classification_plot(rows, model, folder)
    if args.comparison:
        comparison_plot({model: metrics, reference[0]["model"]: summarize(reference)}, folder)


if __name__ == "__main__":
    main()
