"""Scan distributable project files; never print matched secret values."""
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
EXCLUDED = {".venv",".research",".git","__pycache__","state","logs","ca","test-artifacts","dist"}
PRIVATE_EXTENSIONS = {".pem",".key",".keys",".pfx",".p12",".pcap",".pcapng"}
ALLOWED_BINARY_FILES = {
    "vendor/brotli-1.2.0-cp312-cp312-manylinux2014_x86_64.manylinux_2_17_x86_64.whl",
}
PATTERNS = [
    re.compile(r"-----"+"BEGIN (?:RSA |EC |OPENSSH |ENCRYPTED )?PRIVATE KEY-----"),
    re.compile(r"\b(?:sk-[A-Za-z0-9_-]{20,}|gh[pousr]_[A-Za-z0-9]{30,}|AKIA[A-Z0-9]{16})\b"),
]


def scan():
    findings=[]
    count=0
    for path in ROOT.rglob("*"):
        relative = path.relative_to(ROOT)
        if not path.is_file() or any(p in EXCLUDED for p in relative.parts):
            continue
        if relative.as_posix() in ALLOWED_BINARY_FILES:
            continue
        if path.name == "config.yaml" or path.name.startswith(".env") or ".jsonl" in path.name:
            continue
        count+=1
        if path.suffix.lower() in PRIVATE_EXTENSIONS:
            findings.append((str(relative),"private_or_capture_artifact"))
            continue
        try:
            value=path.read_text(encoding="utf-8")
        except UnicodeError:
            findings.append((str(relative),"unexpected_binary"))
            continue
        if any(pattern.search(value) for pattern in PATTERNS):
            findings.append((str(relative),"secret_pattern"))
    print(f"Scanned {count} distributable files; findings: {len(findings)}")
    print("Excluded: dependencies, research, runtime logs/state, local configs and CA directories.")
    for path,kind in findings:
        print(f"{path}: {kind}")
    return bool(findings)


if __name__=="__main__":
    sys.exit(scan())
