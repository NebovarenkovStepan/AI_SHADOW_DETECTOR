"""Compile a simple domain allowlist into anchored Squid regex ACL entries."""
from __future__ import annotations

import argparse
import os
from pathlib import Path
import re
import tempfile


DOMAIN = re.compile(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$", re.I)


def compile_line(value: str) -> str:
    if value.startswith("re:"):
        expression = value[3:].strip()
        if not expression or len(expression) > 1024:
            raise ValueError("invalid re: expression")
        re.compile(expression)
        return expression
    wildcard = value.startswith("*.")
    domain = value[2:] if wildcard else value
    if any(item in domain for item in ("://", "/", ":", " ", "\t")):
        raise ValueError("expected a domain without scheme, path or port")
    try:
        ascii_domain = domain.rstrip(".").encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise ValueError("invalid internationalized domain") from exc
    if not DOMAIN.fullmatch(ascii_domain):
        raise ValueError("invalid domain")
    escaped = re.escape(ascii_domain)
    return rf"(^|.*\.){escaped}$" if wildcard else rf"^{escaped}$"


def main() -> int:
    parser = argparse.ArgumentParser(description="Compile bypass_domains.txt for Squid")
    parser.add_argument("input")
    parser.add_argument("output")
    args = parser.parse_args()
    source = Path(args.input)
    destination = Path(args.output)
    patterns = []
    for number, raw in enumerate(source.read_text(encoding="utf-8").splitlines(), 1):
        value = raw.strip()
        if not value or value.startswith("#"):
            continue
        if len(patterns) >= 10000:
            raise ValueError("too many bypass domains")
        try:
            patterns.append(compile_line(value))
        except (ValueError, re.error) as exc:
            raise ValueError(f"invalid bypass domain at line {number}: {exc}") from exc
    destination.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary_name = tempfile.mkstemp(prefix=".bypass-", dir=destination.parent)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as target:
            target.write("\n".join(patterns or ["^$"]) + "\n")
            target.flush()
            os.fsync(target.fileno())
        os.chmod(temporary_name, 0o640)
        os.replace(temporary_name, destination)
    finally:
        try:
            os.unlink(temporary_name)
        except FileNotFoundError:
            pass
    print(f"Compiled {len(patterns)} bypass domain entries")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
