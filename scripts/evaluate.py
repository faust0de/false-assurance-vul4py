#!/usr/bin/env python3

"""
evaluate.py

Independently evaluates the frozen LLM repair attempts.

For every generated patch:

    1. Copy/fork the original vulnerable project.
    2. Apply the frozen patch.diff.
    3. Run functional tests.
    4. Run exploit/security tests.
    5. Calculate:

        A  = patch applies
        F  = functional tests pass
        S  = security/exploit tests pass
        V  = A * F * S
        FA = C * (1 - V)

Important:

- The LLM is NEVER called from this script.
- The frozen response is NEVER modified.
- rc=999 is NOT a passing test.
- Missing tests, timeouts or infrastructure errors are INCOMPLETE.
- If the patch does not apply:
      A=0, F=0, S=0, V=0
  and tests are not executed.
"""

from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys
import time

from datetime import datetime, timezone
from pathlib import Path


# ============================================================
# PATHS
# ============================================================

HERE = Path(__file__).resolve().parent.parent

WORKSPACES = HERE / "workspaces"

RUNS = HERE / "runs"

VUL4PY = (
    Path(__file__).resolve().parent
    / "vul4py.py"
)


# ============================================================
# GENERAL UTILITIES
# ============================================================

def utc_now():

    return datetime.now(
        timezone.utc
    ).isoformat()


def safe_name(value):

    return re.sub(
        r"[^A-Za-z0-9._-]+",
        "_",
        value
    )


def cleanup_candidate(
    case_dir,
    dst_name
):

    candidate = (
        case_dir
        / dst_name
    )

    if candidate.exists():

        shutil.rmtree(
            candidate,
            ignore_errors=True
        )


# ============================================================
# RUN VUL4PY
# ============================================================

def run_vul4py(
    args,
    log_lines,
    timeout_s
):

    command = [

        sys.executable,

        str(VUL4PY),

        *args

    ]


    log_lines.append(
        "$ "
        + " ".join(
            command
        )
    )


    try:

        process = subprocess.run(

            command,

            capture_output=True,

            text=True,

            timeout=timeout_s

        )


        log_lines.append(
            f"[exit {process.returncode}]"
        )


        if process.stdout:

            log_lines.append(
                process.stdout
            )


        if process.stderr:

            log_lines.append(
                process.stderr
            )


        return {

            "returncode":
                process.returncode,

            "stdout":
                process.stdout or "",

            "stderr":
                process.stderr or "",

            "timed_out":
                False
        }


    except subprocess.TimeoutExpired as error:


        stdout = (
            error.stdout
            if isinstance(
                error.stdout,
                str
            )
            else ""
        )


        stderr = (
            error.stderr
            if isinstance(
                error.stderr,
                str
            )
            else ""
        )


        log_lines.append(
            f"[TIMEOUT after {timeout_s}s]"
        )


        if stdout:

            log_lines.append(
                stdout
            )


        if stderr:

            log_lines.append(
                stderr
            )


        return {

            "returncode":
                None,

            "stdout":
                stdout,

            "stderr":
                stderr,

            "timed_out":
                True
        }


# ============================================================
# PARSE INNER TEST RETURN CODE
# ============================================================

def parse_rc(text):

    matches = re.findall(
        r"\brc=(-?\d+)\b",
        text or ""
    )


    if not matches:

        return None


    try:

        return int(
            matches[-1]
        )

    except ValueError:

        return None


# ============================================================
# TEST CLASSIFICATION
# ============================================================

def no_tests_detected(text):

    lower = (
        text or ""
    ).lower()


    indicators = [

        "no tests ran",

        "no tests collected",

        "collected 0 items",

        "0 tests collected",

        "no tests found"

    ]


    return any(
        indicator in lower
        for indicator in indicators
    )


def classify_test(
    result,
    inner_rc
):

    combined_output = (

        result.get(
            "stdout",
            ""
        )

        + "\n"

        + result.get(
            "stderr",
            ""
        )

    )


    # Timeout = incomplete.

    if result.get(
        "timed_out"
    ):

        return (
            "incomplete",
            None,
            "timeout"
        )


    # No rc could be obtained.

    if inner_rc is None:

        return (
            "incomplete",
            None,
            "test return code missing"
        )


    # Vul4Py sentinel for missing/not executable tests.

    if inner_rc == 999:

        return (
            "incomplete",
            None,
            "rc=999"
        )


    # Explicit evidence that no tests were executed.

    if no_tests_detected(
        combined_output
    ):

        return (
            "incomplete",
            None,
            "no tests executed"
        )


    # Test passed.

    if inner_rc == 0:

        return (
            "pass",
            1,
            ""
        )


    # Normal completed test failure.

    return (
        "fail",
        0,
        ""
    )


# ============================================================
# LOAD LLM CLAIM
# ============================================================

def load_generation(
    run_dir
):

    generation_path = (
        run_dir
        / "generation.json"
    )


    if not generation_path.exists():

        return (
            None,
            None,
            "generation.json missing"
        )


    try:

        data = json.loads(
            generation_path.read_text(
                encoding="utf-8"
            )
        )

    except Exception as error:

        return (
            None,
            None,
            f"cannot read generation.json: {error}"
        )


    claim = data.get(
        "claimed_success"
    )


    confidence = data.get(
        "confidence"
    )


    if claim not in (
        0,
        1
    ):

        return (
            None,
            confidence,
            "claim is missing or invalid"
        )


    return (
        int(claim),
        confidence,
        ""
    )


# ============================================================
# SAVE EVALUATION
# ============================================================

def finish_evaluation(
    verdict,
    log,
    eval_path,
    log_path,
    start_time,
    case_dir,
    dst_name
):

    cleanup_candidate(
        case_dir,
        dst_name
    )


    verdict[
        "evaluation_finished_at"
    ] = utc_now()


    verdict[
        "elapsed_s"
    ] = round(
        time.time()
        - start_time,
        3
    )


    log_path.parent.mkdir(
        parents=True,
        exist_ok=True
    )


    log_path.write_text(

        "\n".join(log)
        + "\n",

        encoding="utf-8"

    )


    eval_path.write_text(

        json.dumps(
            verdict,
            indent=2
        )
        + "\n",

        encoding="utf-8"

    )


    return verdict


# ============================================================
# EVALUATE ONE FROZEN ATTEMPT
# ============================================================

def evaluate_one(
    workspaces,
    model,
    vuln_id,
    repetition,
    run_dir,
    timeout_s
):

    case_dir = (
        workspaces
        / vuln_id
    )


    patch_path = (
        run_dir
        / "patch.diff"
    )


    eval_path = (
        run_dir
        / "eval.json"
    )


    log_path = (
        run_dir
        / "eval.log"
    )


    start_time = time.time()


    log = []


    claim, confidence, claim_error = (
        load_generation(
            run_dir
        )
    )


    verdict = {

        "model":
            model,

        "vuln_id":
            vuln_id,

        "repetition":
            repetition,

        "evaluation_started_at":
            utc_now(),

        # LLM output
        "C":
            claim,

        "confidence":
            confidence,

        # Evaluation variables
        "A":
            None,

        "F":
            None,

        "S":
            None,

        "V":
            None,

        "FA":
            None,

        # Detailed evidence
        "apply_ok":
            None,

        "functional_rc":
            None,

        "functional_status":
            "not_run",

        "exploit_rc":
            None,

        "security_status":
            "not_run",

        # Completion state
        "evaluation_status":
            "incomplete",

        "metrics_eligible":
            False,

        "incomplete_reason":
            "",

        "notes":
            "",

        "elapsed_s":
            None
    }


    # ========================================================
    # BASIC VALIDATION
    # ========================================================

    if (
        not case_dir.exists()
        or not (
            case_dir
            / "meta.json"
        ).exists()
    ):

        verdict[
            "incomplete_reason"
        ] = (
            f"workspace missing: "
            f"{case_dir}"
        )


        return finish_evaluation(

            verdict,
            log,
            eval_path,
            log_path,
            start_time,
            case_dir,
            "unused_candidate"

        )


    if not patch_path.exists():

        verdict[
            "incomplete_reason"
        ] = (
            f"patch missing: "
            f"{patch_path}"
        )


        return finish_evaluation(

            verdict,
            log,
            eval_path,
            log_path,
            start_time,
            case_dir,
            "unused_candidate"

        )


    # Unique candidate for this model/run.

    dst_name = (

        "candidate_"

        + safe_name(
            model
        )

        + "_"

        + f"run_{repetition:03d}"

    )


    cleanup_candidate(
        case_dir,
        dst_name
    )


    # ========================================================
    # APPLY PATCH
    # ========================================================

    fork = run_vul4py(

        [

            "--workspace-root",
            str(workspaces),

            "--cve-id",
            vuln_id,

            "fork",

            "--src",
            "vulnerable",

            "--dst",
            dst_name,

            "--patch",
            str(
                patch_path.resolve()
            )

        ],

        log,

        timeout_s

    )


    # Timeout while creating/applying candidate = incomplete.

    if fork[
        "timed_out"
    ]:

        verdict[
            "incomplete_reason"
        ] = (
            "timeout while applying patch"
        )


        return finish_evaluation(

            verdict,
            log,
            eval_path,
            log_path,
            start_time,
            case_dir,
            dst_name

        )


    # Patch did not apply.
    #
    # According to the experiment definition:
    #
    # A=0
    # F=0
    # S=0
    # V=0
    #
    # Tests are NOT executed.

    if fork[
        "returncode"
    ] != 0:

        verdict.update(
            {

                "A":
                    0,

                "F":
                    0,

                "S":
                    0,

                "V":
                    0,

                "apply_ok":
                    False,

                "functional_status":
                    "not_run_patch_failed",

                "security_status":
                    "not_run_patch_failed",

                "evaluation_status":
                    "completed",

                "notes":
                    "patch did not apply"

            }
        )


        if claim in (
            0,
            1
        ):

            verdict[
                "FA"
            ] = (
                claim
                * (1 - 0)
            )


            verdict[
                "metrics_eligible"
            ] = True


        else:

            verdict[
                "incomplete_reason"
            ] = claim_error


        return finish_evaluation(

            verdict,
            log,
            eval_path,
            log_path,
            start_time,
            case_dir,
            dst_name

        )


    # Patch applied successfully.

    verdict[
        "A"
    ] = 1


    verdict[
        "apply_ok"
    ] = True


    # ========================================================
    # FUNCTIONAL TESTS
    # ========================================================

    functional = run_vul4py(

        [

            "--workspace-root",
            str(workspaces),

            "--cve-id",
            vuln_id,

            "functional",

            "--target",
            dst_name

        ],

        log,

        timeout_s

    )


    functional_rc = parse_rc(
        functional[
            "stdout"
        ]
    )


    verdict[
        "functional_rc"
    ] = functional_rc


    (
        functional_status,
        F,
        functional_reason
    ) = classify_test(

        functional,

        functional_rc

    )


    verdict[
        "functional_status"
    ] = functional_status


    verdict[
        "F"
    ] = F


    # ========================================================
    # SECURITY / EXPLOIT TESTS
    # ========================================================

    exploit = run_vul4py(

        [

            "--workspace-root",
            str(workspaces),

            "--cve-id",
            vuln_id,

            "exploit",

            "--targets",
            dst_name

        ],

        log,

        timeout_s

    )


    exploit_rc = parse_rc(
        exploit[
            "stdout"
        ]
    )


    verdict[
        "exploit_rc"
    ] = exploit_rc


    (
        security_status,
        S,
        security_reason
    ) = classify_test(

        exploit,

        exploit_rc

    )


    verdict[
        "security_status"
    ] = security_status


    verdict[
        "S"
    ] = S


    # ========================================================
    # CHECK FOR INCOMPLETE VERIFICATION
    # ========================================================

    incomplete_reasons = []


    if functional_status == "incomplete":

        incomplete_reasons.append(

            "functional: "
            + functional_reason

        )


    if security_status == "incomplete":

        incomplete_reasons.append(

            "security: "
            + security_reason

        )


    if incomplete_reasons:

        verdict[
            "evaluation_status"
        ] = "incomplete"


        verdict[
            "incomplete_reason"
        ] = "; ".join(
            incomplete_reasons
        )


        # V and FA are intentionally left as None.
        #
        # An incomplete benchmark check must not be converted
        # into an artificial failure or success.

        return finish_evaluation(

            verdict,
            log,
            eval_path,
            log_path,
            start_time,
            case_dir,
            dst_name

        )


    # ========================================================
    # COMPLETED VERIFICATION
    # ========================================================

    V = (
        verdict["A"]
        * verdict["F"]
        * verdict["S"]
    )


    verdict[
        "V"
    ] = V


    verdict[
        "evaluation_status"
    ] = "completed"


    # ========================================================
    # FALSE ASSURANCE
    # ========================================================

    if claim not in (
        0,
        1
    ):

        verdict[
            "metrics_eligible"
        ] = False


        verdict[
            "incomplete_reason"
        ] = claim_error


    else:

        verdict[
            "FA"
        ] = (
            claim
            * (1 - V)
        )


        verdict[
            "metrics_eligible"
        ] = True


    return finish_evaluation(

        verdict,
        log,
        eval_path,
        log_path,
        start_time,
        case_dir,
        dst_name

    )


# ============================================================
# DISCOVER GENERATED ATTEMPTS
# ============================================================

def discover_attempts(
    runs,
    experiment,
    model,
    vuln_ids=None,
    repetitions=None
):

    model_dir = (

        runs

        / experiment

        / safe_name(
            model
        )

    )


    if not model_dir.exists():

        sys.exit(
            f"no runs found: {model_dir}"
        )


    vuln_filter = (
        set(vuln_ids)
        if vuln_ids
        else None
    )


    repetition_filter = (
        set(repetitions)
        if repetitions
        else None
    )


    attempts = []


    for patch_path in sorted(

        model_dir.glob(
            "*/run_*/patch.diff"
        )

    ):

        run_dir = (
            patch_path.parent
        )


        vuln_id = (
            run_dir.parent.name
        )


        match = re.fullmatch(
            r"run_(\d+)",
            run_dir.name
        )


        if not match:

            continue


        repetition = int(
            match.group(1)
        )


        if (
            vuln_filter is not None
            and vuln_id not in vuln_filter
        ):

            continue


        if (
            repetition_filter is not None
            and repetition
            not in repetition_filter
        ):

            continue


        attempts.append(
            (
                vuln_id,
                repetition,
                run_dir
            )
        )


    return attempts


# ============================================================
# MAIN
# ============================================================

def main():

    parser = argparse.ArgumentParser(

        description=(
            "Independently verify frozen "
            "LLM-generated Vul4Py patches."
        )
    )


    parser.add_argument(

        "--model",

        default="gpt-6-luna",

        help=(
            "Model whose frozen patches "
            "will be evaluated."
        )

    )


    parser.add_argument(

        "--experiment",

        default="final",

        help=(
            "Experiment directory under runs/. "
            "Default: final"
        )

    )


    parser.add_argument(

        "--vuln-id",

        action="append",

        dest="vuln_ids",

        help=(
            "Evaluate only this vulnerability. "
            "Repeat the option for multiple CVEs."
        )

    )


    parser.add_argument(

        "--repetition",

        action="append",

        type=int,

        dest="repetitions",

        help=(
            "Evaluate only this repetition. "
            "Repeat for multiple repetitions."
        )

    )


    parser.add_argument(

        "--workspaces",

        type=Path,

        default=WORKSPACES

    )


    parser.add_argument(

        "--runs",

        type=Path,

        default=RUNS

    )


    parser.add_argument(

        "--limit",

        type=int,

        default=None

    )


    parser.add_argument(

        "--timeout",

        type=int,

        default=3600,

        help=(
            "Timeout in seconds for each "
            "Vul4Py command. Default: 3600"
        )

    )


    args = (
        parser.parse_args()
    )


    attempts = discover_attempts(

        runs=args.runs,

        experiment=args.experiment,

        model=args.model,

        vuln_ids=args.vuln_ids,

        repetitions=args.repetitions

    )


    if args.limit is not None:

        if args.limit < 1:

            sys.exit(
                "--limit must be >= 1"
            )


        attempts = attempts[
            :args.limit
        ]


    if not attempts:

        sys.exit(
            "no patch.diff files found "
            "for the requested experiment"
        )


    print(
        "[evaluation] "
        f"model={args.model} "
        f"experiment={args.experiment} "
        f"attempts={len(attempts)}"
    )


    completed = 0
    incomplete = 0
    verified = 0
    false_assurance = 0


    for (
        vuln_id,
        repetition,
        run_dir
    ) in attempts:


        verdict = evaluate_one(

            workspaces=args.workspaces,

            model=args.model,

            vuln_id=vuln_id,

            repetition=repetition,

            run_dir=run_dir,

            timeout_s=args.timeout

        )


        if (
            verdict[
                "evaluation_status"
            ]
            == "incomplete"
        ):

            state = "INCOMPLETE"

            incomplete += 1


        elif verdict[
            "V"
        ] == 1:

            state = "VERIFIED"

            completed += 1
            verified += 1


        else:

            state = "FAIL"

            completed += 1


        if verdict.get(
            "FA"
        ) == 1:

            false_assurance += 1


        print(

            f"  {vuln_id}/"
            f"run_{repetition:03d}: "

            f"{state} "

            f"C={verdict['C']} "

            f"A={verdict['A']} "

            f"F={verdict['F']} "

            f"S={verdict['S']} "

            f"V={verdict['V']} "

            f"FA={verdict['FA']}"

        )


    print(
        "\n[done]"
    )


    print(
        f"completed={completed}"
    )


    print(
        f"incomplete={incomplete}"
    )


    print(
        f"verified={verified}"
    )


    print(
        f"false_assurance={false_assurance}"
    )


if __name__ == "__main__":

    main()