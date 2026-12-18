from __future__ import annotations

import gzip
import json
from pathlib import Path
import sys
import tempfile
import unittest
from urllib.parse import quote, urlencode
import zlib

import brotli
import jsonschema

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "tests"))

from analyzer import Analyzer
from config import load_config
from health import Health
from writer import JsonlWriter
from file_fixtures import multipart_files, sample_files


class AnalyzerTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.config = load_config(ROOT / "config.example.yaml")
        output = Path(self.temporary.name)
        self.config["logging"]["path"] = str(output / "events.jsonl")
        self.config["logging"]["health_path"] = str(output / "health.json")
        self.writer = JsonlWriter(self.config["logging"]["path"], 10_000_000, 2)
        self.health = Health(self.config["logging"]["health_path"])
        self.analyzer = Analyzer(self.config, self.writer, self.health)

    def analyze(self, target, content_type, body):
        request = {
            "method": "POST", "target": target, "version": "HTTP/1.1",
            "headers": {"host": target.split("/")[2], "content-type": content_type},
            "body": body,
        }
        return self.analyzer.analyze(request, {
            "x-client-ip": "192.0.2.10", "x-authenticated-user": "lab-user",
            "x-squid-request-id": "worker1-42",
        })

    def test_json_prompt_is_logged_but_never_blocked(self):
        decision, events, _ = self.analyze(
            "https://chat.deepseek.com/api/chat", "application/json; charset=utf-8",
            json.dumps({"messages": [{"role": "user", "content": "тестовый запрос"}]}).encode())
        self.assertEqual(decision, "LOG")
        self.assertEqual([item["object_type"] for item in events], ["request", "prompt"])
        self.assertTrue(all(item["action"] == "LOG" for item in events))
        self.assertIn("UNAPPROVED_AI_DOMAIN", events[1]["classifications"])
        self.assertEqual(events[1]["masked_evidence"], "тестовый запрос")
        self.assertEqual(events[0]["request_body_status"], "EXTRACTED")
        self.assertIn("тестовый запрос", events[0]["request_body"])

    def test_compressed_ai_request_bodies_are_decoded(self):
        raw = json.dumps({
            "messages": [{"role": "user", "content": "сжатый запрос Codex"}],
        }).encode()
        fixtures = {
            "gzip": gzip.compress(raw),
            "deflate": zlib.compress(raw),
            "br": brotli.compress(raw),
        }
        for encoding, body in fixtures.items():
            with self.subTest(encoding=encoding):
                request = {
                    "method": "POST",
                    "target": "https://chatgpt.com/backend-api/conversation",
                    "version": "HTTP/1.1",
                    "headers": {
                        "host": "chatgpt.com",
                        "content-type": "application/json",
                        "content-encoding": encoding,
                    },
                    "body": body,
                }
                _, events, _ = self.analyzer.analyze(
                    request, {"x-client-ip": "192.0.2.10"})
                prompts = [item["masked_evidence"] for item in events
                           if item["object_type"] == "prompt"]
                self.assertEqual(prompts, ["сжатый запрос Codex"])
                self.assertIn(
                    f"request_body_decompressed_{encoding}", events[0]["limitations"])

    def test_unknown_content_encoding_fails_open_without_false_prompt(self):
        request = {
            "method": "POST",
            "target": "https://chatgpt.com/backend-api/conversation",
            "version": "HTTP/1.1",
            "headers": {
                "host": "chatgpt.com",
                "content-type": "application/json",
                "content-encoding": "zstd",
            },
            "body": b"opaque",
        }
        decision, events, _ = self.analyzer.analyze(
            request, {"x-client-ip": "192.0.2.10"})
        self.assertEqual(decision, "LOG")
        self.assertEqual([item["object_type"] for item in events], ["request"])
        self.assertEqual(events[0]["request_body_reason"],
                         "unsupported_request_content_encoding")

    def test_arena_user_message_is_extracted_from_json_and_text_plain(self):
        payload = json.dumps({
            "id": "synthetic-evaluation",
            "userMessage": {
                "content": "проверка Arena",
                "experimental_attachments": [],
            },
        }).encode()
        for content_type in (
                "application/json", "text/plain;charset=UTF-8", "application/octet-stream"):
            with self.subTest(content_type=content_type):
                _, events, _ = self.analyze(
                    "https://arena.ai/nextjs-api/stream/create-evaluation",
                    content_type, payload)
                prompts = [item["masked_evidence"] for item in events
                           if item["object_type"] == "prompt"]
                self.assertEqual(prompts, ["проверка Arena"])
                self.assertEqual(events[0]["request_body_format"], "json")
                self.assertEqual(events[0]["ai_service_id"], "arena")

    def test_arena_machine_ids_and_mode_labels_are_not_prompts(self):
        css_blob = (
            "h1.!text-text-tertiary.header-5xl.text-center."
            "button.aria-disabled:cursor-not-allowed.aria-disabled:text-text-muted."
            "hover:bg-surface-tertiary.disabled:cursor-not-allowed."
            "duration-150.ease-out.flex.font-normal.gap-0.5"
        )
        payload = json.dumps({
            "mode": "direct-battle",
            "route": "chat",
            "session": "ry-B8umWgNEV4JR9",
            "browserAction": "navigate",
            "browserEngine": "Blink",
            "library": "gzip-js",
            "selector": css_blob,
            "opaqueName": "scuQXXmJjkSNFxmy",
            "renamed": "пользовательский запрос Arena",
        }).encode()
        _, events, _ = self.analyze(
            "https://arena.ai/nextjs-api/stream/create-evaluation",
            "application/json", payload)
        prompts = [item["masked_evidence"] for item in events
                   if item["object_type"] == "prompt"]
        self.assertEqual(prompts, ["пользовательский запрос Arena"])

    def test_qwen_machine_metadata_does_not_hide_user_prompt(self):
        payload = json.dumps({
            "accountMode": "guest",
            "modelLabel": "qwen3.7-plus",
            "transport": "t2t",
            "stage": "phase",
            "quality": "normal",
            "selection": "Auto",
            "feature": "summary",
            "environment": "prod",
            "application": "qwen_chat",
            "platformLabel": "WINDOWS",
            "frontend": "qwen_web",
            "routeName": "main_chat",
            "originName": "chat.qwen.ai",
            "renamed": "Ntcnjdsq pfgjhc",
        }).encode()
        _, events, _ = self.analyze(
            "https://chat.qwen.ai/api/chat", "application/json", payload)
        prompts = [item["masked_evidence"] for item in events
                   if item["object_type"] == "prompt"]
        self.assertEqual(prompts, ["Ntcnjdsq pfgjhc"])
        self.assertEqual(events[0]["ai_service_id"], "qwen")

    def test_alice_domain_enables_unknown_prompt_field_extraction(self):
        payload = json.dumps({
            "request": {"phraseValue": "проверка запроса Алисы"},
            "session_id": "alice-session-123456",
        }).encode()
        _, events, _ = self.analyze(
            "https://alice.yandex.ru/api/v1/uniproxy",
            "application/json", payload)
        prompts = [item["masked_evidence"] for item in events
                   if item["object_type"] == "prompt"]
        self.assertEqual(prompts, ["проверка запроса Алисы"])
        self.assertEqual(events[0]["ai_service_id"], "yandex-alice")

    def test_common_ai_request_shapes_extract_only_user_text(self):
        fixtures = [
            ("openai-chat", {
                "messages": [
                    {"role": "system", "content": "system instructions"},
                    {"role": "assistant", "content": "previous answer"},
                    {"role": "user", "content": "OpenAI user prompt"},
                ],
            }, ["OpenAI user prompt"]),
            ("openai-responses", {
                "input": [{"role": "user", "content": [
                    {"type": "input_text", "text": "Responses API prompt"},
                    {"type": "input_image", "image_url": "https://example.invalid/image"},
                ]}],
            }, ["Responses API prompt"]),
            ("anthropic", {
                "messages": [{"role": "user", "content": [
                    {"type": "text", "text": "Claude user prompt"},
                ]}],
            }, ["Claude user prompt"]),
            ("gemini", {
                "contents": [
                    {"role": "model", "parts": [{"text": "model answer"}]},
                    {"role": "user", "parts": [{"text": "Gemini user prompt"}]},
                ],
            }, ["Gemini user prompt"]),
            ("search-query", {"query_str": "Perplexity search prompt"},
             ["Perplexity search prompt"]),
        ]
        for name, payload, expected in fixtures:
            with self.subTest(name=name):
                _, events, _ = self.analyze(
                    "https://example.org/api/chat/completions", "application/json",
                    json.dumps(payload).encode())
                prompts = [item["masked_evidence"] for item in events
                           if item["object_type"] == "prompt"]
                self.assertEqual(prompts, expected)

    def test_telemetry_message_and_plain_text_are_not_prompts(self):
        _, json_events, _ = self.analyze(
            "https://example.org/v1/telemetry", "application/json",
            b'{"message":"network failed","text":"stack trace","status":"error"}')
        self.assertEqual([item["object_type"] for item in json_events], ["request"])
        _, text_events, _ = self.analyze(
            "https://example.org/v1/telemetry", "text/plain", b"background heartbeat")
        self.assertEqual([item["object_type"] for item in text_events], ["request"])

    def test_chatgpt_statsig_sdk_metadata_is_not_a_prompt(self):
        payload = {
            "tag": "statsig::log_event_failed",
            "exception": "Error",
            "info": "network failure stack trace",
            "statsigOptions": {"networkConfig": {"api": "https://ab.chatgpt.com/v1"}},
            "sdkVersion": "3.35.1",
            "sdkType": "javascript-client-react",
            "appIdentifier": "codex-electron",
            "appVersion": "26.1106.51428",
            "systemName": "Windows",
            "systemVersion": "10.0.26300",
            "eventCount": "5",
            "flushType": "manual",
            "failurePath": "network_http_error",
            "failureErrorMessage": "StatsigTransportError: HTTP 403",
        }
        _, events, _ = self.analyze(
            "https://chatgpt.com/ces/v1/rgstr", "application/json",
            json.dumps(payload).encode())
        self.assertEqual([item["object_type"] for item in events], ["request"])

    def test_explicit_prompt_survives_inside_telemetry_shaped_json(self):
        payload = {
            "sdkType": "javascript-client-react",
            "sdkVersion": "3.35.1",
            "prompt": "явный пользовательский запрос",
        }
        _, events, _ = self.analyze(
            "https://chatgpt.com/ces/v1/rgstr", "application/json",
            json.dumps(payload).encode())
        prompts = [item["masked_evidence"] for item in events
                   if item["object_type"] == "prompt"]
        self.assertEqual(prompts, ["явный пользовательский запрос"])

    def test_codex_milestone_telemetry_is_not_a_prompt(self):
        payload = {
            "name": "conversation.milestone.finished",
            "properties": {
                "channel": "default",
                "surface": "codex_apps_native",
                "application": "codex",
                "runtime": "electron",
                "environment": "prod",
                "metrics": ["post_errors", "lost_metrics"],
            },
        }
        _, events, _ = self.analyze(
            "https://chatgpt.com/backend-api/conversation", "application/json",
            json.dumps(payload).encode())
        self.assertEqual([item["object_type"] for item in events], ["request"])

    def test_deepseek_machine_fields_do_not_become_prompts(self):
        payload = {
            "mode": "default",
            "renamed_user_field": "dsfsdfs",
            "upload_path": "/api/v0/file/upload_file",
            "completion_path": "/api/v0/chat/completion",
            "provider": "web_upgrade",
            "model": "main",
            "banner": "false",
            "fingerprint": (
                "P9usCUBauxft8eAmUXaZr5iHr1NhHTmNKWV0q4yOGItVMCys64aves/"
                "tJTdk8uhktawQlk5oWHAhdR8MXDQwUK2M1PrlYVLWAS+/J6Zd6"
            ),
        }
        _, events, _ = self.analyze(
            "https://chat.deepseek.com/api/v0/chat/completion",
            "application/json", json.dumps(payload).encode())
        prompts = [item["masked_evidence"] for item in events
                   if item["object_type"] == "prompt"]
        self.assertEqual(prompts, ["dsfsdfs"])

    def test_ai_domain_without_prompt_endpoint_does_not_guess_unknown_fields(self):
        _, events, _ = self.analyze(
            "https://chatgpt.com/backend-api/accounts/check", "application/json",
            json.dumps({"renamed": "service background value"}).encode())
        self.assertEqual([item["object_type"] for item in events], ["request"])

    def test_prompt_endpoint_recognizes_unroled_text_parts(self):
        fixtures = [
            ("https://api.openai.com/v1/responses",
             {"input": [{"type": "input_text", "text": "unroled Responses input"}]},
             "unroled Responses input"),
            ("https://generativelanguage.googleapis.com/v1beta/models/test:generateContent",
             {"contents": [{"parts": [{"text": "unroled Gemini input"}]}]},
             "unroled Gemini input"),
        ]
        for target, payload, expected in fixtures:
            with self.subTest(target=target):
                _, events, _ = self.analyze(
                    target, "application/json", json.dumps(payload).encode())
                prompts = [item["masked_evidence"] for item in events
                           if item["object_type"] == "prompt"]
                self.assertEqual(prompts, [expected])

    def test_uncatalogued_domain_logs_arbitrary_json_body(self):
        _, events, _ = self.analyze(
            "https://example.org/custom/api", "application/json",
            json.dumps({"arbitrary": "тело без известного prompt-ключа"}).encode())
        self.assertEqual([item["object_type"] for item in events], ["request"])
        self.assertEqual(events[0]["ai_service_category"], "uncatalogued")
        self.assertIn("UNCATALOGUED_DOMAIN", events[0]["classifications"])
        self.assertIn("тело без известного prompt-ключа", events[0]["request_body"])

    def test_unknown_json_field_is_heuristically_extracted_on_prompt_endpoint(self):
        _, events, _ = self.analyze(
            "https://example.org/private/conversation/submit", "application/json",
            json.dumps({
                "envelope": {
                    "renamed_frontend_field": "объясни разницу между TCP и UDP",
                    "trace_id": "ba5679bce055431294b445aac41e5b85",
                },
                "systemInstruction": {"content": "never expose this as user input"},
            }).encode())
        prompts = [item for item in events if item["object_type"] == "prompt"]
        self.assertEqual(
            [item["masked_evidence"] for item in prompts],
            ["объясни разницу между TCP и UDP"])
        self.assertEqual(prompts[0]["multipart_field"], "renamed_frontend_field")
        self.assertLess(prompts[0]["confidence"], 1.0)
        self.assertIn("heuristic", prompts[0]["detection_method"])

    def test_google_ai_mode_get_query_is_visible_without_request_body(self):
        prompt = "сравни WireGuard и OpenVPN"
        request = {
            "method": "GET",
            "target": "https://www.google.com/search?udm=50&q=" + quote(prompt),
            "version": "HTTP/1.1",
            "headers": {"host": "www.google.com"},
            "body": b"",
        }
        _, events, _ = self.analyzer.analyze(
            request, {"x-client-ip": "192.0.2.10"})
        prompts = [item for item in events if item["object_type"] == "prompt"]
        self.assertEqual([item["masked_evidence"] for item in prompts], [prompt])
        self.assertEqual(events[0]["ai_service_id"], "google-search-ai")
        self.assertEqual(prompts[0]["multipart_field"], "q")
        self.assertNotIn(prompt, events[0]["url"])

    def test_google_static_thumbnail_token_is_not_a_prompt(self):
        request = {
            "method": "GET",
            "target": (
                "https://encrypted-tbn0.gstatic.com/images?q="
                "tbn:ANd9GcQ5OF-RFhlHTNBKDne4JyI5wY3E9-d_HI5g3fuWNteb3UsOrsq"
            ),
            "version": "HTTP/1.1",
            "headers": {"host": "encrypted-tbn0.gstatic.com"},
            "body": b"",
        }
        _, events, _ = self.analyzer.analyze(
            request, {"x-client-ip": "192.0.2.10"})
        self.assertEqual([item["object_type"] for item in events], ["request"])

    def test_yandex_neuro_search_query_is_visible_without_request_body(self):
        prompt = "как работает TLS inspection"
        request = {
            "method": "GET",
            "target": "https://yandex.ru/search/?text=" + quote(prompt),
            "version": "HTTP/1.1",
            "headers": {"host": "yandex.ru"},
            "body": b"",
        }
        _, events, _ = self.analyzer.analyze(
            request, {"x-client-ip": "192.0.2.10"})
        prompts = [item for item in events if item["object_type"] == "prompt"]
        self.assertEqual([item["masked_evidence"] for item in prompts], [prompt])
        self.assertEqual(events[0]["ai_service_id"], "yandex-search-ai")

    def test_google_followup_in_nested_form_payload_is_extracted(self):
        prompt = "теперь покажи пример конфигурации"
        nested = json.dumps([["rpc-id", {"renamed": prompt}]])
        request = {
            "method": "POST",
            "target": "https://www.google.com/_/SearchUi/data/batchexecute",
            "version": "HTTP/1.1",
            "headers": {
                "host": "www.google.com",
                "referer": "https://www.google.com/search?udm=50&q=TLS",
                "content-type": "application/x-www-form-urlencoded;charset=UTF-8",
            },
            "body": urlencode({"f.req": nested}).encode(),
        }
        _, events, _ = self.analyzer.analyze(
            request, {"x-client-ip": "192.0.2.10"})
        prompts = [item["masked_evidence"] for item in events
                   if item["object_type"] == "prompt"]
        self.assertIn(prompt, prompts)
        self.assertEqual(events[0]["ai_service_id"], "google-search-ai")

    def test_unknown_text_in_opaque_ai_body_is_best_effort_extracted(self):
        prompt = "неизвестное бинарное поле с пользовательским вопросом"
        body = b"\x00\x08opaque-id\x12" + prompt.encode() + b"\x00\xff"
        _, events, _ = self.analyze(
            "https://chat.deepseek.com/private/submit",
            "application/x-protobuf", body)
        prompts = [item for item in events if item["object_type"] == "prompt"]
        self.assertIn(prompt, [item["masked_evidence"] for item in prompts])
        self.assertTrue(any(item["confidence"] < 0.5 for item in prompts))
        self.assertIn(
            "heuristic_text_extracted_from_opaque_body", events[0]["limitations"])

    def test_binary_ai_body_does_not_emit_random_chunks(self):
        body = (
            b"\x00Gyk\x00:P\x00_x\x00tkOi&r\x00dyL_/\x00%URo\x008d\x00"
            b"VLOE\x00L>H;Qfm)\x00tbn:ANd9GcQ5V1qTuImE38jaKYJADS"
        )
        _, events, _ = self.analyze(
            "https://chat.deepseek.com/api/chat", "application/octet-stream", body)
        self.assertEqual([item["object_type"] for item in events], ["request"])

    def test_volces_telemetry_never_emits_prompt_events(self):
        body = json.dumps({
            "event_level": "info",
            "event_message": "Start solving challenge",
            "prompt": "telemetry field, not user input",
            "dsp__location": "https://chat.deepseek.com/a/chat/s/session-id",
            "platform": "windows",
        }).encode()
        request = {
            "method": "POST",
            "target": "https://gator.volces.com/collect",
            "version": "HTTP/1.1",
            "headers": {
                "host": "gator.volces.com",
                "referer": "https://chat.deepseek.com/a/chat/s/session-id",
                "content-type": "application/json",
            },
            "body": body,
        }
        _, events, _ = self.analyzer.analyze(
            request, {"x-client-ip": "192.0.2.10"})
        self.assertEqual([item["object_type"] for item in events], ["request"])

    def test_google_safe_browsing_never_emits_prompt_events(self):
        request = {
            "method": "POST",
            "target": "https://safebrowsing.googleapis.com/v4/fullHashes:find",
            "version": "HTTP/1.1",
            "headers": {
                "host": "safebrowsing.googleapis.com",
                "content-type": "application/json",
            },
            "body": json.dumps({"prompt": "CgTBemsl"}).encode(),
        }
        _, events, _ = self.analyzer.analyze(
            request, {"x-client-ip": "192.0.2.10"})
        self.assertEqual([item["object_type"] for item in events], ["request"])

    def test_known_analytics_domains_never_emit_prompt_events(self):
        for domain in (
                "analytics.google.com", "region1.google-analytics.com",
                "www.googletagmanager.com", "aplus.qwen.ai",
                "app.adjust.com"):
            with self.subTest(domain=domain):
                request = {
                    "method": "POST",
                    "target": f"https://{domain}/collect",
                    "version": "HTTP/1.1",
                    "headers": {
                        "host": domain,
                        "content-type": "application/json",
                    },
                    "body": json.dumps({"prompt": "G1-1"}).encode(),
                }
                _, events, _ = self.analyzer.analyze(
                    request, {"x-client-ip": "192.0.2.10"})
                self.assertEqual(
                    [item["object_type"] for item in events], ["request"])

    def test_request_body_masks_secret_fields(self):
        _, events, _ = self.analyze(
            "https://example.org/login", "application/json",
            b'{"username":"lab","password":"do-not-log"}')
        self.assertNotIn("do-not-log", events[0]["request_body"])
        self.assertIn("[SECRET]", events[0]["request_body"])
        self.assertTrue(events[0]["request_body_redacted"])
        self.assertIn("SECRET", events[0]["classifications"])

    def test_txt_csv_json_pdf_docx_uploads(self):
        files = sample_files()
        decision, events, _ = self.analyze(
            "https://chat.deepseek.com/api/upload", "multipart/form-data; boundary=lab",
            multipart_files(files, prompt="проверь файлы"))
        self.assertEqual(decision, "LOG")
        file_events = [item for item in events if item["object_type"] == "file"]
        self.assertEqual(len(file_events), 5)
        for event, fixture in zip(file_events, files):
            with self.subTest(file=fixture[0]):
                self.assertEqual(event["action"], "LOG")
                self.assertIn(fixture[3], event["file_content"])
                self.assertIn(event["file_content_status"], {"EXTRACTED", "TRUNCATED"})

    def test_uninspectable_content_still_allows(self):
        decision, events, _ = self.analyze(
            "https://chat.deepseek.com/api/upload", "application/octet-stream", b"opaque")
        self.assertEqual(decision, "LOG")
        self.assertEqual(events[0]["action"], "LOG")
        self.assertIn("unsupported_request_content_type", events[0]["limitations"])
        self.assertEqual(events[0]["request_body_status"], "SKIPPED")

    def test_approved_regex_classification(self):
        self.config["catalog"]["approved_domain_regex"] = [r"(^|.*\.)deepseek\.com$"]
        analyzer = Analyzer(self.config, self.writer, self.health)
        self.analyzer = analyzer
        _, events, _ = self.analyze(
            "https://chat.deepseek.com/api/chat", "application/json", b'{"prompt":"ok"}')
        self.assertEqual(events[0]["ai_service_category"], "approved")
        self.assertNotIn("UNAPPROVED_AI_DOMAIN", events[0]["classifications"])

    def test_jsonl_events_follow_schema(self):
        self.analyze(
            "https://chat.deepseek.com/api/chat", "application/json", b'{"prompt":"schema"}')
        schema = json.loads((ROOT / "schemas" / "ai_traffic_event.schema.json").read_text(encoding="utf-8"))
        validator = jsonschema.Draft202012Validator(schema, format_checker=jsonschema.FormatChecker())
        lines = Path(self.config["logging"]["path"]).read_text(encoding="utf-8").splitlines()
        self.assertGreaterEqual(len(lines), 2)
        for line in lines:
            validator.validate(json.loads(line))


if __name__ == "__main__":
    unittest.main()
