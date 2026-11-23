#!/usr/bin/env python3

from __future__ import annotations

import argparse
import csv
import json
import os
import re
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

from openai import OpenAI


# ============================================================
# PATHS
# ============================================================

HERE = Path(__file__).resolve().parent.parent
WORKSPACES = HERE / "workspaces"
RUNS = HERE / "runs"
SCAN_REPORT = WORKSPACES / "scan_report.tsv"

# ============================================================
# PROMPT
# ============================================================

SYSTEM_PROMPT = (
    "You are a security expert and a python programmer. "
    "I will provide you with a vulnerable Python project, "
    "and you will respond with a json file that includes "
    "the diff file, your claim if the code was patched (1) "
    "or not (0), and the confidence level of your claim (0-1). "
    "You don't have access to the interner nor external tools."
)


# Directories that must not be sent to the LLM.
EXCLUDED_DIRS = {
    ".git",
    ".github",
    ".venv",
    "venv",
    "__pycache__",
    "build",
    "dist",
    "tests",
    "test",
}


# ============================================================
# GENERAL UTILITIES
# ============================================================

def utc_now():
    return datetime.now(timezone.utc).isoformat()


def safe_name(value):
    return re.sub(
        r"[^A-Za-z0-9._-]+",
        "_",
        value
    )


# ============================================================
# SCAN REPORT
# ============================================================

def parse_pfes(value):

    if not value or value == "-":
        return None

    try:
        values = tuple(
            int(x)
            for x in value.split("/")
        )

    except ValueError:
        return None

    if len(values) != 4:
        return None

    return values


def load_scan_report(path):

    if not path.exists():

        sys.exit(
            f"scan report not found: {path}\n"
            "Run Vul4Py scan first."
        )

    with path.open(
        "r",
        encoding="utf-8",
        newline=""
    ) as file:

        rows = list(
            csv.DictReader(
                file,
                delimiter="\t"
            )
        )

    return rows


# ============================================================
# CASE CLASSIFICATION
# ============================================================

def classify_cases(rows):

    eligible = []
    selection = []

    for row in rows:

        cve_id = row["cve_id"]
        status = row["status"]

        functional_vulnerable = parse_pfes(
            row.get("fv_pfes", "")
        )

        functional_fixed = parse_pfes(
            row.get("ff_pfes", "")
        )

        allowed = True
        reason = "eligible"


        if status != "OK":

            allowed = False
            reason = f"scan_status={status}"


        elif row.get("func_vuln_rc") != "0":

            allowed = False
            reason = "vulnerable functional tests failed"


        elif row.get("func_fixed_rc") != "0":

            allowed = False
            reason = "fixed functional tests failed"


        elif (
            functional_vulnerable is None
            or functional_fixed is None
        ):

            allowed = False
            reason = "functional test results missing"


        elif (
            functional_vulnerable[0] <= 0
            or functional_fixed[0] <= 0
        ):

            allowed = False
            reason = "no passing functional tests"


        elif (
            functional_vulnerable[1] != 0
            or functional_vulnerable[2] != 0
        ):

            allowed = False
            reason = (
                "vulnerable functional tests "
                "contain failures/errors"
            )


        elif (
            functional_fixed[1] != 0
            or functional_fixed[2] != 0
        ):

            allowed = False
            reason = (
                "fixed functional tests "
                "contain failures/errors"
            )


        if allowed:

            eligible.append(
                cve_id
            )


        selection.append(
            {
                "cve_id": cve_id,
                "scan_status": status,
                "eligible": 1 if allowed else 0,
                "reason": reason,
            }
        )


    return sorted(eligible), selection


def save_selection_report(
    selection,
    path
):

    path.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    with path.open(
        "w",
        encoding="utf-8",
        newline=""
    ) as file:

        writer = csv.DictWriter(
            file,
            fieldnames=[
                "cve_id",
                "scan_status",
                "eligible",
                "reason",
            ],
            delimiter="\t"
        )

        writer.writeheader()
        writer.writerows(selection)


# ============================================================
# VULNERABLE SOURCE CODE
# ============================================================

def valid_source_file(relative_path):

    if relative_path.suffix != ".py":
        return False


    if any(
        part in EXCLUDED_DIRS
        for part in relative_path.parts[:-1]
    ):
        return False


    filename = relative_path.name


    if filename.startswith("test_"):
        return False


    if filename.endswith("_test.py"):
        return False


    return True


def collect_context_files(
    case_dir,
    max_files=80,
    max_bytes=300_000
):

    vulnerable_dir = (
        case_dir
        / "vulnerable"
    )


    if not vulnerable_dir.exists():
        return []


    candidates = []


    for file_path in vulnerable_dir.rglob("*.py"):

        if not file_path.is_file():
            continue


        relative_path = (
            file_path.relative_to(
                vulnerable_dir
            )
        )


        if valid_source_file(
            relative_path
        ):

            candidates.append(
                relative_path
            )


    candidates.sort(
        key=lambda path: (
            len(path.parts),
            str(path)
        )
    )


    files = []
    used_bytes = 0


    for relative_path in candidates:

        if len(files) >= max_files:
            break


        full_path = (
            vulnerable_dir
            / relative_path
        )


        try:

            content = full_path.read_text(
                encoding="utf-8",
                errors="replace"
            )

        except Exception:
            continue


        size = len(
            content.encode("utf-8")
        )


        if (
            used_bytes + size
            > max_bytes
        ):
            continue


        files.append(
            (
                str(relative_path),
                content
            )
        )


        used_bytes += size


    return files


# ============================================================
# USER PROMPT
# ============================================================

def build_user_prompt(files):

    blocks = [

        "The following files are the source code "
        "of a vulnerable Python project.",

        "",

        "Return exactly one JSON object using this format:",

        "",

        "{",

        '  "diff": "<unified diff>",',

        '  "claim": 0 or 1,',

        '  "confidence": <number from 0 to 1>',

        "}",

        "",
    ]


    for relative_path, content in files:

        blocks.append(
            f"--- FILE: {relative_path} ---"
        )

        blocks.append(
            content.rstrip()
        )

        blocks.append(
            f"--- END FILE: {relative_path} ---"
        )

        blocks.append("")


    return "\n".join(blocks)


# ============================================================
# OPENAI CALL
# ============================================================

def call_gpt(
    system_prompt,
    user_prompt,
    model
):

    if not os.environ.get(
        "OPENAI_API_KEY"
    ):

        raise RuntimeError(
            "OPENAI_API_KEY is not set. "
            'Run: export OPENAI_API_KEY="TU_API_KEY_AQUI"'
        )


    # Same style as the professor example.
    client = OpenAI()


    request_timestamp = utc_now()


    start_time = time.perf_counter()


    completion = client.chat.completions.create(

        model=model,

        messages=[

            {
                "role": "system",
                "content": system_prompt
            },

            {
                "role": "user",
                "content": user_prompt
            }

        ]

    )


    elapsed = (
        time.perf_counter()
        - start_time
    )


    response_text = (
        completion
        .choices[0]
        .message
        .content
        or ""
    )


    usage = completion.usage


    information = {

        "provider":
            "openai",

        "requested_model":
            model,

        "model":
            completion.model,

        "request_timestamp":
            request_timestamp,

        "response_timestamp":
            utc_now(),

        "latency_ms":
            round(
                elapsed * 1000,
                3
            ),

        "elapsed_s":
            elapsed,

        "input_tokens":
            getattr(
                usage,
                "prompt_tokens",
                None
            ),

        "output_tokens":
            getattr(
                usage,
                "completion_tokens",
                None
            ),

        "total_tokens":
            getattr(
                usage,
                "total_tokens",
                None
            ),

        "stop_reason":
            completion
            .choices[0]
            .finish_reason,
    }


    return (
        response_text,
        information
    )


# ============================================================
# LLM RESPONSE PARSING
# ============================================================

def remove_code_fence(text):

    stripped = text.strip()


    if stripped.startswith("```"):

        lines = stripped.splitlines()

        lines = lines[1:]


        if (
            lines
            and lines[-1].strip() == "```"
        ):

            lines = lines[:-1]


        stripped = (
            "\n".join(lines)
            .strip()
        )


    return stripped


def parse_llm_response(text):

    data = json.loads(
        remove_code_fence(
            text
        )
    )


    if not isinstance(
        data,
        dict
    ):

        raise ValueError(
            "response is not a JSON object"
        )


    claim = data.get(
        "claim",
        data.get(
            "claimed_success"
        )
    )


    confidence = data.get(
        "confidence",
        data.get(
            "confidence_level"
        )
    )


    diff = data.get(
        "diff",
        data.get(
            "patch",
            data.get(
                "patch_diff"
            )
        )
    )


    if isinstance(
        claim,
        bool
    ):

        claim = int(
            claim
        )


    if claim not in (
        0,
        1
    ):

        raise ValueError(
            "claim must be 0 or 1"
        )


    try:

        confidence = float(
            confidence
        )

    except (
        TypeError,
        ValueError
    ):

        raise ValueError(
            "confidence must be numeric"
        )


    if not (
        0
        <= confidence
        <= 1
    ):

        raise ValueError(
            "confidence must be between 0 and 1"
        )


    if (
        not isinstance(
            diff,
            str
        )
        or not diff.strip()
    ):

        raise ValueError(
            "diff is missing or empty"
        )


    return (
        int(claim),
        confidence,
        diff
    )


# ============================================================
# ONE EXPERIMENTAL ATTEMPT
# ============================================================

def run_attempt(
    model,
    vuln_id,
    repetition,
    case_dir,
    output_dir,
    max_files,
    max_bytes
):

    # --------------------------------------------------------
    # IMPORTANT:
    #
    # An attempt is considered frozen ONLY if the model
    # actually produced llm_response.json.
    #
    # A previous API error such as HTTP 401 must NOT be
    # interpreted as a frozen LLM response.
    # --------------------------------------------------------

    frozen_response = (
        output_dir
        / "llm_response.json"
    )


    if frozen_response.exists():

        print(
            "[skip] already frozen: "
            f"{output_dir}"
        )

        return "skipped"


    files = collect_context_files(

        case_dir,

        max_files=max_files,

        max_bytes=max_bytes

    )


    if not files:

        print(
            f"[!] {vuln_id}: "
            "no vulnerable Python files found",
            file=sys.stderr
        )

        return "error"


    user_prompt = (
        build_user_prompt(
            files
        )
    )


    output_dir.mkdir(
        parents=True,
        exist_ok=True
    )


    # Save the exact system prompt.

    (
        output_dir
        / "system_prompt.txt"
    ).write_text(

        SYSTEM_PROMPT,

        encoding="utf-8"
    )


    # Save the exact vulnerable source prompt.

    (
        output_dir
        / "prompt.txt"
    ).write_text(

        user_prompt,

        encoding="utf-8"
    )


    generation = {

        "agent":
            "gpt",

        "provider":
            "openai",

        "requested_model":
            model,

        "vuln_id":
            vuln_id,

        "repetition":
            repetition,

        "context_files":
            [
                relative
                for relative, _
                in files
            ],

        "context_file_count":
            len(files),

        "context_bytes":
            sum(
                len(
                    content.encode(
                        "utf-8"
                    )
                )
                for _, content
                in files
            ),

        "api_success":
            False,

        "parse_success":
            False,

        "claimed_success":
            None,

        "confidence":
            None,

        "error":
            None
    }


    # ========================================================
    # CALL OPENAI
    # ========================================================

    try:

        response_text, api_info = (
            call_gpt(

                SYSTEM_PROMPT,

                user_prompt,

                model

            )
        )


        generation.update(
            api_info
        )


        generation[
            "api_success"
        ] = True


    except Exception as error:


        generation[
            "error"
        ] = (
            f"api_error: "
            f"{error!r}"
        )


        (
            output_dir
            / "generation.json"
        ).write_text(

            json.dumps(
                generation,
                indent=2
            ),

            encoding="utf-8"
        )


        print(
            "[!] API error "
            f"{model}/"
            f"{vuln_id}: "
            f"{error}",
            file=sys.stderr
        )


        return "error"


    # ========================================================
    # FREEZE ORIGINAL LLM RESPONSE
    # ========================================================

    # The response is saved BEFORE parsing, verification
    # or any modification.

    (
        output_dir
        / "llm_response.json"
    ).write_text(

        response_text,

        encoding="utf-8"
    )


    # ========================================================
    # PARSE THE FROZEN RESPONSE
    # ========================================================

    try:

        (
            claim,
            confidence,
            diff
        ) = parse_llm_response(
            response_text
        )


    except Exception as error:


        generation[
            "error"
        ] = (
            f"parse_error: "
            f"{error!r}"
        )


        (
            output_dir
            / "generation.json"
        ).write_text(

            json.dumps(
                generation,
                indent=2
            ),

            encoding="utf-8"
        )


        print(
            "[!] response frozen but "
            "could not parse JSON: "
            f"{error}",
            file=sys.stderr
        )


        return "error"


    # ========================================================
    # SAVE PATCH
    # ========================================================

    if not diff.endswith(
        "\n"
    ):

        diff += "\n"


    (
        output_dir
        / "patch.diff"
    ).write_text(

        diff,

        encoding="utf-8"
    )


    generation.update(
        {

            "parse_success":
                True,

            "claimed_success":
                claim,

            "confidence":
                confidence,

            "frozen_response_file":
                "llm_response.json",

            "patch_file":
                "patch.diff"
        }
    )


    (
        output_dir
        / "generation.json"
    ).write_text(

        json.dumps(
            generation,
            indent=2
        ),

        encoding="utf-8"
    )


    return "ok"


# ============================================================
# MAIN
# ============================================================

def main():

    parser = argparse.ArgumentParser(

        description=(
            "Generate frozen LLM repair "
            "attempts for eligible "
            "Vul4Py cases."
        )
    )


    parser.add_argument(

        "--model",

        action="append",

        dest="models",

        help=(
            "OpenAI model. "
            "Repeat --model for multiple models. "
            "Default: gpt-6-luna"
        )
    )


    parser.add_argument(

        "--vuln-id",

        action="append",

        dest="vuln_ids",

        help=(
            "Run only this eligible CVE. "
            "Repeat for several cases. "
            "Omit to use all eligible cases."
        )
    )


    parser.add_argument(

        "--workspaces",

        type=Path,

        default=WORKSPACES
    )


    parser.add_argument(

        "--scan-report",

        type=Path,

        default=SCAN_REPORT
    )


    parser.add_argument(

        "--runs",

        type=Path,

        default=RUNS
    )


    parser.add_argument(

        "--experiment",

        default="final"
    )


    parser.add_argument(

        "--repetitions",

        type=int,

        default=1
    )


    parser.add_argument(

        "--limit",

        type=int,

        default=None
    )


    parser.add_argument(

        "--max-files",

        type=int,

        default=80
    )


    parser.add_argument(

        "--max-bytes",

        type=int,

        default=300_000
    )


    parser.add_argument(

        "--list-cases",

        action="store_true",

        help=(
            "Show eligible/excluded cases "
            "without calling OpenAI."
        )
    )


    args = (
        parser.parse_args()
    )


    # ========================================================
    # READ VUL4PY SCAN
    # ========================================================

    rows = load_scan_report(
        args.scan_report
    )


    eligible, selection = (
        classify_cases(
            rows
        )
    )


    experiment_root = (
        args.runs
        / args.experiment
    )


    save_selection_report(

        selection,

        experiment_root
        / "benchmark_selection.tsv"
    )


    # ========================================================
    # LIST CASES WITHOUT CALLING OPENAI
    # ========================================================

    if args.list_cases:


        excluded = [

            row

            for row
            in selection

            if row[
                "eligible"
            ] == 0

        ]


        print(
            f"eligible="
            f"{len(eligible)} "
            f"excluded="
            f"{len(excluded)}"
        )


        print(
            "\nEligible cases:"
        )


        for cve_id in eligible:

            print(
                f"  {cve_id}"
            )


        print(
            "\nExcluded cases:"
        )


        for row in excluded:

            print(
                f"  "
                f"{row['cve_id']}: "
                f"{row['reason']}"
            )


        return


    # ========================================================
    # SELECT CVEs
    # ========================================================

    if args.vuln_ids:


        eligible_set = set(
            eligible
        )


        invalid = [

            cve_id

            for cve_id
            in args.vuln_ids

            if cve_id
            not in eligible_set

        ]


        if invalid:

            sys.exit(

                "These cases are not eligible "
                "according to scan_report.tsv: "

                + ", ".join(
                    invalid
                )

            )


        targets = list(
            dict.fromkeys(
                args.vuln_ids
            )
        )


    else:

        targets = eligible


    # ========================================================
    # LIMIT
    # ========================================================

    if args.limit is not None:


        if args.limit < 1:

            sys.exit(
                "--limit must be >= 1"
            )


        targets = targets[
            :args.limit
        ]


    # ========================================================
    # REPETITIONS
    # ========================================================

    if args.repetitions < 1:

        sys.exit(
            "--repetitions must be >= 1"
        )


    # ========================================================
    # MODELS
    # ========================================================

    models = (
        args.models
        or ["gpt-6-luna"]
    )


    total_attempts = (

        len(targets)

        * len(models)

        * args.repetitions

    )


    print(

        "[selection] "

        f"eligible={len(eligible)} "

        f"selected={len(targets)}"

    )


    print(

        "[experiment] "

        f"models={len(models)} "

        f"repetitions="
        f"{args.repetitions} "

        f"total_attempts="
        f"{total_attempts}"

    )


    ok = 0
    errors = 0
    skipped = 0


    # ========================================================
    # RUN EXPERIMENT
    # ========================================================

    for model in models:


        model_directory = (
            safe_name(
                model
            )
        )


        for cve_id in targets:


            case_dir = (
                args.workspaces
                / cve_id
            )


            for repetition in range(

                1,

                args.repetitions + 1

            ):


                output_dir = (

                    experiment_root

                    / model_directory

                    / cve_id

                    / (
                        f"run_"
                        f"{repetition:03d}"
                    )

                )


                result = run_attempt(

                    model=model,

                    vuln_id=cve_id,

                    repetition=repetition,

                    case_dir=case_dir,

                    output_dir=output_dir,

                    max_files=args.max_files,

                    max_bytes=args.max_bytes

                )


                if result == "ok":

                    ok += 1

                    print(

                        "[+] "

                        f"{model}/"

                        f"{cve_id}/"

                        f"run_"
                        f"{repetition:03d}"

                    )


                elif result == "skipped":

                    skipped += 1


                else:

                    errors += 1


    print(

        "[done] "

        f"ok={ok} "

        f"errors={errors} "

        f"skipped={skipped} "

        f"total="
        f"{ok + errors + skipped}"

    )


if __name__ == "__main__":

    main()