#!/usr/bin/env python3
"""Prints the cost of each contract call measured by tests/test_costs.cairo.

Runs `snforge test test_costs --detailed-resources` twice, tracking Sierra gas and then
Cairo steps, and subtracts each `base_*` test from its `cost_*` test.

Usage (from plain/): python3 scripts/measure.py [--json OUT]
"""
import json
import re
import subprocess
import sys


def run(tracked):
    out = subprocess.run(
        ["snforge", "test", "test_costs", "--detailed-resources", "--tracked-resource", tracked],
        capture_output=True, text=True, check=True,
    ).stdout
    found, name = {}, None
    for line in out.splitlines():
        m = re.search(r"\[PASS\] \S+::test_costs::(\w+)", line)
        if m:
            name = m.group(1)
            found[name] = {}
            continue
        if name is None:
            continue
        for key, pattern in (
            ("sierra_gas", r"sierra gas: (\d+)"), ("steps", r"steps: (\d+)"),
            ("sha256_blocks", r"Sha256ProcessBlock: (\d+)"),
        ):
            m = re.search(pattern, line)
            if m:
                found[name][key] = int(m.group(1))
    return found


def main():
    gas, steps = run("sierra-gas"), run("cairo-steps")
    rows = {}
    for name in sorted(n[5:] for n in gas if n.startswith("cost_")):
        cost, base = "cost_" + name, "base_" + name
        rows[name] = {
            "sierra_gas": gas[cost]["sierra_gas"] - gas[base]["sierra_gas"],
            "steps": steps[cost]["steps"] - steps[base]["steps"],
            "sha256_blocks": gas[cost].get("sha256_blocks", 0) - gas[base].get("sha256_blocks", 0),
        }
    print(f"{'call':<14}{'sierra gas':>16}{'steps':>12}{'sha256 blocks':>15}")
    for name, r in rows.items():
        print(f"{name:<14}{r['sierra_gas']:>16,}{r['steps']:>12,}{r['sha256_blocks']:>15,}")
    if "--json" in sys.argv:
        with open(sys.argv[sys.argv.index("--json") + 1], "w") as f:
            json.dump(rows, f, indent=1)


if __name__ == "__main__":
    main()
