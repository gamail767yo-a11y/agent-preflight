"""Validate Go event coverage: no silently filtered fixture or unexpected skip."""
import argparse
import json
from pathlib import Path

p=argparse.ArgumentParser()
p.add_argument("log",type=Path)
p.add_argument("--suite",required=True)
p.add_argument("--minimum-subtests",type=int,required=True)
p.add_argument("--required-pass",action="append",default=[])
p.add_argument("--allowed-skip",action="append",default=[])
args=p.parse_args()
events=[json.loads(line) for line in args.log.read_text(encoding="utf-8").splitlines() if line.strip()]
names=lambda action: {e["Test"] for e in events if e.get("Action")==action and "Test" in e}
passed,skipped,failed,run=map(names,("pass","skip","fail","run"))
if failed or any(e.get("Action")=="fail" for e in events):
    raise SystemExit(f"go test failed: {sorted(failed)}")
bad=skipped-set(args.allowed_skip)
if bad: raise SystemExit(f"Unexpected skips: {sorted(bad)}")
suite=args.suite
subtests={n for n in passed if n.startswith(suite+"/")}
if not set(args.required_pass).issubset(passed):
    raise SystemExit("Missing explicitly required test passes")
if suite not in passed or len(subtests)<args.minimum_subtests or (run-passed-skipped):
    raise SystemExit(f"Missing native events: {suite} present={suite in passed}, passing descendants={len(subtests)}, unfinished={sorted(run-passed-skipped)}")
print(json.dumps({"required_suite":suite,"passed_tests":len(passed),"passing_descendants":len(subtests),"allowed_skips":sorted(skipped)}))
