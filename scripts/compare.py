#!/usr/bin/env python3
"""Compare both modes against guillotine-compare inside the benchmark container."""
import argparse
import json
from pathlib import Path
import subprocess
import sys

def measure(binary, engine, mode, fixture, options):
    command = [str(binary), "--engine", engine, "--mode", mode, "--workload", str(fixture),
               "--warmup", str(options.warmup), "--min-samples", str(options.min_samples),
               "--max-samples", str(options.max_samples), "--target-ms", str(options.target_ms)]
    run = subprocess.run(command, capture_output=True, text=True)
    if run.returncode:
        raise RuntimeError(f"{fixture.stem} {mode} {engine} exited {run.returncode}: {run.stderr[-500:]}")
    record = json.loads(run.stdout)
    if record["status"] != "ok" or record["success"] is not True:
        raise ValueError(f"{fixture.stem} {mode} {engine} failed")
    if record["workload"] != fixture.stem or record["mode"] != mode or record["engine"] != engine:
        raise ValueError(f"{fixture.stem} {mode} {engine} returned incorrect identity")
    return record

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--zig", type=Path, required=True)
    parser.add_argument("--rust", type=Path, default=Path("target/release/guillotine-rust-bench"))
    parser.add_argument("--warmup", type=int, default=2)
    parser.add_argument("--min-samples", type=int, default=7)
    parser.add_argument("--max-samples", type=int, default=32)
    parser.add_argument("--target-ms", type=int, default=150)
    options = parser.parse_args()
    cases = json.loads(options.manifest.read_text())["workloads"]
    if len(cases) != 45 or len({item["name"] for item in cases}) != 45:
        raise ValueError("expected the 45 distinct canonical workloads")
    failures = 0
    for item in cases:
        fixture = options.manifest.parent / item["file"]
        for mode in ("cold", "warm"):
            try:
                ref = measure(options.zig, "guillotine", mode, fixture, options)
                r = measure(options.rust, "guillotine-rust", mode, fixture, options)
                for key in ("success", "gas_used", "output_hex"):
                    if r[key] != ref[key]:
                        raise ValueError(f'{fixture.stem} {mode} {key} mismatch: rust={r[key]} zig={ref[key]}')
                print(json.dumps({"workload": item["name"], "mode": mode, "gas_used": r["gas_used"],
                    "rust_ns": r["median_ns"], "zig_ns": ref["median_ns"], "samples": r["samples"]}),flush=True)
            except (ValueError, RuntimeError, KeyError) as e:
                print(e, file=sys.stderr, flush=True)
                failures += 1
    print(f"BENCH SUMMARY: passed={90-failures} failed={failures} total=90", flush=True)
    return int(bool(failures))

if __name__ == "__main__":
    raise SystemExit(main())
