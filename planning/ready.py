"""Inspect AuxOS dependencies using reviewed evidence records. Python 3.10+."""
from argparse import ArgumentParser
from hashlib import sha256
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent

def digest(path):
    return sha256(path.read_bytes()).hexdigest()

def graph(path):
    data = json.loads(path.read_text(encoding="utf-8"))
    rows = data["tasks"]
    nodes = {r["id"]: r for r in rows}
    if len(nodes) != len(rows):
        raise ValueError("Duplicate ID")
    ancestors = {}
    def walk(key, stack):
        if key not in nodes:
            raise ValueError("Missing dependency " + key)
        if key in stack:
            raise ValueError("Dependency cycle at " + key)
        if key not in ancestors:
            acc = set()
            for dep in nodes[key]["requires"]:
                acc |= {dep} | walk(dep, stack | {key})
            ancestors[key] = acc
        return ancestors[key]
    for key in nodes:
        walk(key, set())
    for gate in range(6):
        key = f"G{gate}"
        missing = {k for k, r in nodes.items() if r["release"] <= gate} - ancestors[key] - {key}
        if missing:
            raise ValueError(f"{key} lacks coverage for {sorted(missing)}")
    return nodes

def frontier(nodes, passed):
    unknown = passed - nodes.keys()
    if unknown:
        raise ValueError(f"Unknown IDs {sorted(unknown)}")
    ready = []
    for key, row in nodes.items():
        unmet = set(row["requires"]) - passed
        if key in passed and unmet:
            raise ValueError(f"{key} cannot pass without {sorted(unmet)}")
        if key not in passed and not unmet:
            ready.append(key)
    return ready

def reviewed(path, graph_file, roadmap_file):
    state = json.loads(path.read_text(encoding="utf-8"))
    for k, p in (("graph_sha256",graph_file), ("roadmap_sha256",roadmap_file)):
        if state[k] != digest(p):
            raise ValueError(f"Revalidate records for changed {p.name}")
    passed = set()
    root = path.resolve().parent
    for key, row in state["passed"].items():
        for field in ("revision","environment","command","review","artifact","sha256"):
            if not isinstance(row[field],str) or not row[field].strip():
                raise ValueError(f"{key} needs {field}")
        p = (root / row["artifact"]).resolve()
        if not p.is_relative_to(root) or not p.is_file() or p.stat().st_size == 0 or digest(p) != row["sha256"]:
            raise ValueError(f"Invalid or missing evidence for {key}")
        passed.add(key)
    return passed

def main():
    cli = ArgumentParser(description=__doc__)
    cli.add_argument("--state", type=Path, help="Reviewed pass ledger. Defaults to no completed tasks.")
    cli.add_argument("--show", help="Print one task definition by ID")
    args = cli.parse_args()
    path = ROOT / "auxos.graph.json"
    nodes = graph(path)
    if args.show:
        print(json.dumps(nodes[args.show], indent=2, ensure_ascii=False))
        return
    passed = reviewed(args.state, path, ROOT/"AuxOS-Roadmap.md") if args.state else set()
    print(json.dumps(dict(total=len(nodes), reviewed=len(passed), ready=frontier(nodes, passed)), indent=2))

if __name__ == "__main__":
    try:
        main()
    except (ValueError, TypeError, KeyError, OSError) as exc:
        raise SystemExit(f"Invalid graph or evidence record: {exc}")
