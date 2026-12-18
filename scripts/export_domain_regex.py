from __future__ import annotations

import argparse
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from config import load_config


def write(path: Path, values: list[str]) -> None:
    payload = "\n".join(values) + "\n"
    path.write_text(payload, encoding="utf-8", newline="\n")


def main() -> int:
    parser = argparse.ArgumentParser(description="Export domain regex ACL files for Squid")
    parser.add_argument("--config", required=True)
    parser.add_argument("--output", default=str(ROOT / "deployment"))
    args = parser.parse_args()
    config = load_config(args.config)
    destination = Path(args.output).resolve()
    destination.mkdir(parents=True, exist_ok=True)
    candidates = [pattern for service in config["catalog"]["services"] for pattern in service["domain_regex"]]
    approved = config["catalog"].get("approved_domain_regex", [])
    write(destination / "candidate_ai_domain_regex.txt", candidates)
    write(destination / "approved_ai_domain_regex.txt", approved or ["^$"])
    print(f"Wrote {len(candidates)} candidate and {len(approved)} approved patterns to {destination}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
