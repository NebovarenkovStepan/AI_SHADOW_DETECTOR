from __future__ import annotations

import re


def canonical_domain(value: str) -> str:
    return value.rstrip(".").lower().encode("idna").decode("ascii")


class Catalog:
    def __init__(self, config: dict):
        self.version = str(config["version"])
        self.services = config["services"]
        self.approved = [re.compile(item, re.IGNORECASE) for item in config.get("approved_domain_regex", [])]
        for service in self.services:
            if not service.get("owner") or not service.get("updated_at"):
                raise ValueError("Catalog entry requires owner and updated_at")
            patterns = service.get("domain_regex")
            if not patterns:
                raise ValueError("Catalog entry requires domain_regex")
            service["compiled_regex"] = [re.compile(item, re.IGNORECASE) for item in patterns]

    def match(self, domain: str | None) -> dict | None:
        if not domain:
            return None
        host = canonical_domain(domain)
        for service in self.services:
            if any(pattern.fullmatch(host) for pattern in service["compiled_regex"]):
                result = {key: value for key, value in service.items() if key != "compiled_regex"}
                result["approved"] = any(pattern.fullmatch(host) for pattern in self.approved)
                result["category"] = "approved" if result["approved"] else "unapproved"
                result["action"] = "LOG"
                return result
        return None
