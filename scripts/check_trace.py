"""Compare the benchmark's timed, opcode-trace and profiled executions in Cloudflare."""
import argparse
from collections import Counter
import json
from pathlib import Path
import re
import subprocess
import tempfile


def check(binary, path, directory):
    base = [binary, "--workload", path]
    dest = directory / "steps.ndjson"
    subprocess.run([*base, "--trace", dest], check=True)
    with dest.open() as stream:
        records = [json.loads(line) for line in stream]
    summary = records.pop()
    assert summary["summary"] and summary["steps"] == len(records)
    assert summary["engine"] == "guillotine-rust" and summary["workload"] == json.loads(path.read_text())["name"]
    for step, record in enumerate(records):
        assert record["step"] == step and 0 <= record["op"] <= 255
        assert record["opName"].isupper() and record["depth"] >= 1
        assert record["memSize"] % 32 == 0 and record["tier"] == 0
        for field in ("pc", "gas", "gasCost", "refund", "memSize"):
            assert type(record[field]) is int and record[field] >= 0
        assert all(re.fullmatch(r"0x(?:0|[1-9a-f][0-9a-f]*)", w) for w in record["stack"])
    ops = [r["opName"] for r in records]
    counts = Counter(ops)
    triples = Counter(",".join(t) for t in zip(ops, ops[1:], ops[2:]))
    for mode in ("cold", "warm"):
        cmd = [*base, "--mode", mode]
        profile = json.loads(subprocess.check_output([*cmd, "--trace-profile", "-"]))
        timed = json.loads(subprocess.check_output([*cmd, "--warmup", "0", "--min-samples", "1",
                                                    "--max-samples", "1", "--target-ms", "0"]))
        for key in ("engine", "workload", "success", "gas_used", "output_hex"):
            assert summary[key] == profile[key] == timed[key], (path.name, mode, key)
        assert profile["schema_version"] == 1 and profile["mode"] == mode and profile["wall_ns"] > 0
        assert len(records) == profile["total_evm_ops"] == profile["tier0_ops"] + profile["tier1_ops"]
        assert dict(profile["top_opcodes"]) == counts and dict(profile["top_trigrams"]) == triples
        for field in ("total_dispatches", "tier_promotions", "blocks_compiled", "compile_ns", "jumpdest_proofs"):
            assert type(profile[field]) is int and profile[field] >= 0
        for key, names in {"sload": ["SLOAD"], "sstore": ["SSTORE"], "tload": ["TLOAD"], "tstore": ["TSTORE"],
                           "keccak": ["KECCAK256"], "call": ["CALL","STATICCALL","DELEGATECALL","CALLCODE"],
                           "create": ["CREATE","CREATE2"], "log": [f"LOG{i}" for i in range(5)]}.items():
            assert profile[key + "_count"] == sum(counts[name] for name in names)
        assert all(n > 0 for _, n in profile["top_fusions"])
        if path.stem == "loop_staticcall":
            assert max(r["depth"] for r in records) >= 2 and profile["call_count"] > 0
        if path.stem == "precompile_sha256":
            assert profile["precompile_calls"]["0x02"] > 0
    print(f"TRACE OK {path.stem} steps={len(records)}", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary")
    parser.add_argument("fixtures", type=Path, nargs="+")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        for fixture in args.fixtures:
            check(args.binary, fixture, Path(tmp))
