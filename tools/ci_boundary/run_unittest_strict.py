#!/usr/bin/env python3
"""Receipt-enforcing unittest runner for AX6 CI (R14.2 / REV-02.16).

Refuses zero-test runs (Ran 0 tests) and silent skips (skipped > 0).
Writes one JSONL receipt per invocation when --receipt is supplied.
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import os
from pathlib import Path
import sys
import time
import unittest


def load_module(path: Path, name: str):
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load test module: {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--receipt", type=Path, help="optional JSONL receipt output file")
    ap.add_argument("--label", help="optional suite label for receipts")
    ap.add_argument("--allow-zero", action="store_true", help=argparse.SUPPRESS)
    ap.add_argument("script", type=Path, help="unittest script path")
    ap.add_argument("extra", nargs=argparse.REMAINDER, help="extra args passed after --")
    args = ap.parse_args(argv)

    script = args.script.resolve()
    if not script.is_file():
        print(f"STRICT_RUNNER ERROR: missing test script {script}", file=sys.stderr)
        return 2

    label = args.label or str(args.script)
    extra = list(args.extra)
    if extra and extra[0] == "--":
        extra = extra[1:]

    # Put script directory on sys.path (matching direct `python3 path/to/test.py`).
    script_dir = str(script.parent)
    if script_dir not in sys.path:
        sys.path.insert(0, script_dir)

    started = time.monotonic()
    ran = failures = errors = skipped = 0
    skip_reasons: list[str] = []
    status = "ERROR"
    error_text = None

    try:
        mod_name = "_ax6_strict_" + script.stem.replace("-", "_")
        old_argv = sys.argv
        sys.argv = [str(script), *extra]
        try:
            mod = load_module(script, mod_name)
            if extra and hasattr(mod, "ACTUAL") and len(extra) == 1:
                init_path = Path(extra[0])
                if init_path.is_file():
                    mod.ACTUAL = init_path.read_text()
            suite = unittest.defaultTestLoader.loadTestsFromModule(mod)
            result = unittest.TextTestRunner(stream=sys.stderr, verbosity=2).run(suite)
        finally:
            sys.argv = old_argv

        ran = result.testsRun
        failures = len(result.failures)
        errors = len(result.errors)
        skipped = len(result.skipped)
        skip_reasons = [f"{t.id()}: {why}" for t, why in result.skipped]

        if failures or errors:
            status = "FAIL"
        elif ran == 0 and not args.allow_zero:
            status = "FAIL_ZERO_TESTS"
            error_text = f"{label}: Ran 0 tests (silent empty suite forbidden)"
        elif skipped > 0:
            status = "FAIL_SKIPPED_TESTS"
            error_text = f"{label}: {skipped} test(s) skipped: " + "; ".join(skip_reasons)
        else:
            status = "PASS"
    except unittest.SkipTest as exc:
        status = "FAIL_MODULE_SKIP"
        skipped = 1
        skip_reasons = [f"module: {exc}"]
        error_text = f"{label}: module-level SkipTest forbidden: {exc}"
    except BaseException as exc:
        status = "FAIL_LOAD_ERROR"
        errors = 1
        error_text = f"{label}: {type(exc).__name__}: {exc}"

    elapsed = round(time.monotonic() - started, 3)
    record = {
        "suite": label,
        "script": str(args.script),
        "ran": ran,
        "failures": failures,
        "errors": errors,
        "skipped": skipped,
        "skip_reasons": skip_reasons,
        "status": status,
        "elapsed_s": elapsed,
    }
    if error_text:
        record["error"] = error_text
        print(f"STRICT_RUNNER {status}: {error_text}", file=sys.stderr)

    if args.receipt is not None:
        args.receipt.parent.mkdir(parents=True, exist_ok=True)
        with args.receipt.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, sort_keys=True) + "\n")

    print(
        f"STRICT_RUNNER {status} suite={label} ran={ran} failures={failures} "
        f"errors={errors} skipped={skipped} elapsed={elapsed}s",
        flush=True,
    )
    return 0 if status == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
