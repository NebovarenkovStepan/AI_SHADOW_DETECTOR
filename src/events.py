from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import uuid


def event_base(context: dict, object_type: str, event_id: str | None = None) -> dict:
    service = context.get("service") or {}
    return {
        "event_id": event_id or str(uuid.uuid4()),
        "event_time": datetime.now(timezone.utc).isoformat(),
        "source": "squid_icap",
        "sensor_id": context["sensor_id"],
        "user_id": context.get("user_name"),
        "user_name": context.get("user_name"),
        "device_id": None,
        "device_ip": context.get("device_ip"),
        "device_mac": context.get("device_mac"),
        "process_name": None,
        "destination_ip": None,
        "destination_port": context.get("destination_port"),
        "domain": context.get("domain"),
        "url": context.get("url"),
        "http_method": context.get("method"),
        "ai_service_id": service.get("id"),
        "ai_service_name": service.get("name"),
        "object_type": object_type,
        "file_name": None,
        "file_name_source": None,
        "file_sha256": None,
        "file_size": None,
        "mime": None,
        "prompt_length": None,
        "prompt_hash": None,
        "classifications": [],
        "masked_evidence": None,
        "content_visibility": "METADATA_ONLY",
        "detection_method": "squid_icap_reqmod",
        "confidence": 1.0,
        "action": "LOG",
        "policy_id": context["policy_id"],
        "policy_version": context["policy_version"],
        "source_event_id": context.get("squid_transaction_id"),
        "correlation_id": context.get("root_event_id"),
        "correlation_confidence": 1.0,
        "limitations": [],
        "user_agent": context.get("user_agent"),
        "multipart_field": None,
        "catalog_version": context["catalog_version"],
        "ai_service_category": service.get("category"),
        "content_length": context.get("content_length"),
        "request_body": None,
        "request_body_format": None,
        "request_body_encoding": None,
        "request_body_status": "DISABLED",
        "request_body_reason": "not_a_request_body_event",
        "request_body_length": None,
        "request_body_sha256": None,
        "request_body_truncated": False,
        "request_body_redacted": False,
        "file_content": None,
        "file_content_format": None,
        "file_content_scope": None,
        "file_content_encoding": None,
        "file_content_status": "DISABLED",
        "file_content_reason": "not_a_file",
        "file_content_truncated": False,
        "file_content_redacted": False,
        "stored_file_id": None,
        "stored_file_available": False,
        "stored_file_reason": "not_a_file",
    }


def digest_text(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()
