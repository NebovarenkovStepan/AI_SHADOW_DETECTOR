from __future__ import annotations

import base64
import http.client
import json
from pathlib import Path
import sys
import tempfile
import threading
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "tests"))

from analyzer import Analyzer
from config import load_config
from file_fixtures import multipart_files
from health import Health
from web import DASHBOARD_HTML, create_web_server
from writer import JsonlWriter


class WebTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        root = Path(self.temporary.name)
        self.config = load_config(ROOT / "config.example.yaml")
        self.config["logging"]["path"] = str(root / "events.jsonl")
        self.config["logging"]["health_path"] = str(root / "health.json")
        arp_table = root / "arp"
        arp_table.write_text(
            "IP address       HW type     Flags       HW address            Mask     Device\n"
            "192.0.2.44       0x1         0x2         02:42:ac:11:00:2c     *        eth0\n",
            encoding="ascii",
        )
        self.config["device_identity"].update(
            arp_lookup_enabled=True, arp_table_path=str(arp_table), cache_ttl_seconds=60)
        self.config["stored_files"].update(
            enabled=True, directory=str(root / "files"), max_file_bytes=1024 * 1024,
            max_total_bytes=4 * 1024 * 1024, retention_days=1)
        self.config["web"].update(
            enabled=True, host="127.0.0.1", port=0, username="viewer",
            password="correct-horse-battery-staple")
        writer = JsonlWriter(self.config["logging"]["path"], 10_000_000, 2)
        health = Health(self.config["logging"]["health_path"])
        self.analyzer = Analyzer(self.config, writer, health)
        payload = b"synthetic downloadable content"
        request = {
            "method": "POST", "target": "https://example.org/upload", "version": "HTTP/1.1",
            "headers": {"host": "example.org", "content-type": "multipart/form-data; boundary=lab"},
            "body": multipart_files([("hello.txt", "text/plain", payload)], prompt="inspect"),
        }
        _, self.events, _ = self.analyzer.analyze(request, {
            "x-client-ip": "192.0.2.44", "x-authenticated-user": "LAB\\alice",
        })
        self.payload = payload
        self.server = create_web_server(self.config, self.analyzer.file_store)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.addCleanup(self.stop)

    def stop(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)

    def request(self, method, path, authenticated=True):
        headers = {}
        if authenticated:
            token = base64.b64encode(b"viewer:correct-horse-battery-staple").decode()
            headers["Authorization"] = "Basic " + token
        connection = http.client.HTTPConnection(*self.server.server_address, timeout=2)
        connection.request(method, path, headers=headers)
        response = connection.getresponse()
        body = response.read()
        connection.close()
        return response.status, response.getheaders(), body

    def test_api_requires_authentication(self):
        status, _, _ = self.request("GET", "/api/requests", authenticated=False)
        self.assertEqual(status, 401)

    def test_dashboard_embeds_valid_newline_escape(self):
        self.assertNotIn("join('\n')", DASHBOARD_HTML)
        self.assertIn("join('\\n')", DASHBOARD_HTML)
        self.assertIn('id="autoRefresh"', DASHBOARD_HTML)
        self.assertIn('id="period"', DASHBOARD_HTML)
        self.assertIn('id="pageSize"', DASHBOARD_HTML)
        self.assertIn("new URLSearchParams", DASHBOARD_HTML)
        self.assertNotIn("data.filter(", DASHBOARD_HTML)
        self.assertIn("Устройство", DASHBOARD_HTML)
        self.assertIn('id="deviceDetail"', DASHBOARD_HTML)

    def test_api_paginates_filtered_requests(self):
        for index in range(34):
            request = {
                "method": "POST", "target": "https://chat.deepseek.com/api/chat",
                "version": "HTTP/1.1",
                "headers": {"host": "chat.deepseek.com", "content-type": "application/json"},
                "body": json.dumps({"prompt": f"request-{index}"}).encode(),
            }
            self.analyzer.analyze(request, {"x-client-ip": "192.0.2.44"})
        status, _, body = self.request(
            "GET", "/api/requests?page=2&page_size=20&period=24h")
        self.assertEqual(status, 200)
        result = json.loads(body)
        self.assertEqual(result["pagination"]["total"], 35)
        self.assertEqual(result["pagination"]["page"], 2)
        self.assertEqual(len(result["requests"]), 15)

    def test_api_searches_all_matching_records_before_pagination(self):
        for index in range(45):
            prompt = "global-needle" if index == 0 else f"ordinary-{index}"
            request = {
                "method": "POST", "target": "https://chat.deepseek.com/api/chat",
                "version": "HTTP/1.1",
                "headers": {"host": "chat.deepseek.com", "content-type": "application/json"},
                "body": json.dumps({"prompt": prompt}).encode(),
            }
            self.analyzer.analyze(request, {"x-client-ip": "192.0.2.44"})
        status, _, body = self.request(
            "GET", "/api/requests?page=1&page_size=20&period=24h&search=GLOBAL-NEEDLE")
        self.assertEqual(status, 200)
        result = json.loads(body)
        self.assertEqual(result["search"], "GLOBAL-NEEDLE")
        self.assertEqual(result["pagination"]["total"], 1)
        self.assertEqual(result["pagination"]["total_pages"], 1)
        self.assertEqual(result["requests"][0]["request_text"], "global-needle")

    def test_api_displays_search_ai_query_prompt(self):
        request = {
            "method": "GET",
            "target": "https://www.google.com/search?udm=50&q=visible-ai-mode-prompt",
            "version": "HTTP/1.1",
            "headers": {"host": "www.google.com"},
            "body": b"",
        }
        self.analyzer.analyze(request, {"x-client-ip": "192.0.2.99"})
        status, _, body = self.request(
            "GET", "/api/requests?search=visible-ai-mode-prompt&period=24h")
        self.assertEqual(status, 200)
        result = json.loads(body)
        self.assertEqual(result["pagination"]["total"], 1)
        self.assertEqual(
            result["requests"][0]["request_text"], "visible-ai-mode-prompt")
        self.assertEqual(result["requests"][0]["domain"], "www.google.com")

    def test_api_collapses_incremental_google_query_burst(self):
        values = ["в", "вы", "выа", "выаы", "выаыва"]
        for value in values:
            request = {
                "method": "GET",
                "target": "https://www.google.com/search?udm=50&q=" + value,
                "version": "HTTP/1.1",
                "headers": {"host": "www.google.com"},
                "body": b"",
            }
            self.analyzer.analyze(request, {"x-client-ip": "192.0.2.99"})
        status, _, body = self.request(
            "GET", "/api/requests?search=www.google.com&period=24h")
        self.assertEqual(status, 200)
        result = json.loads(body)
        self.assertEqual(result["pagination"]["total"], 1)
        self.assertEqual(result["requests"][0]["request_text"], values[-1])

    def test_api_selects_user_text_from_noisy_google_body(self):
        values = ["в", "ва", "ваы", "ваыаыв"]
        for value in values:
            request = {
                "method": "POST",
                "target": "https://www.google.com/search?udm=50",
                "version": "HTTP/1.1",
                "headers": {
                    "host": "www.google.com",
                    "content-type": "application/x-protobuf",
                },
                "body": (b"\x00" + value.encode() +
                         b"\x00EgZjahJvbWUuYBggAEEUYOdlBBzYwOGowajeoAgCwAgA"
                         b"\x00chrome.ob\x00UTF-8"),
            }
            self.analyzer.analyze(request, {"x-client-ip": "192.0.2.101"})
        status, _, body = self.request(
            "GET", "/api/requests?search=192.0.2.101&period=24h")
        self.assertEqual(status, 200)
        result = json.loads(body)
        self.assertEqual(result["pagination"]["total"], 1)
        self.assertEqual(result["requests"][0]["request_text"], values[-1])

    def test_api_collapses_google_suggestion_endpoint_queries(self):
        values = ["df", "dfs", "dfsdf", "dfsdfsdfsdf"]
        for value in values:
            request = {
                "method": "GET",
                "target": "https://www.google.com/complete/search?q=" + value,
                "version": "HTTP/1.1",
                "headers": {"host": "www.google.com"},
                "body": b"",
            }
            _, events, _ = self.analyzer.analyze(
                request, {"x-client-ip": "192.0.2.102"})
            self.assertEqual(events[0]["ai_service_id"], "google-search-ai")
        status, _, body = self.request(
            "GET", "/api/requests?search=192.0.2.102&period=24h")
        self.assertEqual(status, 200)
        result = json.loads(body)
        self.assertEqual(result["pagination"]["total"], 1)
        self.assertEqual(result["requests"][0]["request_text"], values[-1])

    def test_api_hides_legacy_telemetry_heuristic_prompt(self):
        prompt = {
            "object_type": "prompt",
            "masked_evidence": "javascript-client-react",
            "multipart_field": "sdkType",
            "detection_method": "squid_icap_reqmod_json_text_heuristic",
        }
        self.assertFalse(self.server.repository._visible_prompt(prompt))
        prompt.update(
            multipart_field="prompt",
            masked_evidence="настоящий запрос",
        )
        self.assertTrue(self.server.repository._visible_prompt(prompt))

    def test_api_hides_legacy_codex_milestone_group(self):
        root = {
            "url": "https://chatgpt.com/backend-api/conversation",
            "request_body": '{"name":"conversation.milestone.finished"}',
        }
        related = []
        for value in ("default", "conversation.milestone.finished", "codex_apps_native"):
            related.append({
                "object_type": "prompt",
                "masked_evidence": value,
                "multipart_field": "property",
                "detection_method": "squid_icap_reqmod_json_text_heuristic",
            })
        self.assertEqual(self.server.repository._visible_prompts(root, related), [])

    def test_api_lists_request_and_downloads_file(self):
        telemetry = {
            "method": "POST", "target": "https://telemetry.example/status", "version": "HTTP/1.1",
            "headers": {"host": "telemetry.example", "content-type": "application/json"},
            "body": b'{"tag":"background_event","status":"ok"}',
        }
        self.analyzer.analyze(telemetry, {"x-client-ip": "192.0.2.44"})
        status, _, body = self.request("GET", "/api/requests")
        self.assertEqual(status, 200)
        result = json.loads(body)
        self.assertEqual(len(result["requests"]), 1)
        self.assertEqual(result["requests"][0]["device_ip"], "192.0.2.44")
        self.assertEqual(result["requests"][0]["device_mac"], "02:42:ac:11:00:2c")
        self.assertEqual(result["requests"][0]["user_name"], "LAB\\alice")
        self.assertEqual(result["requests"][0]["request_text"], "inspect")
        self.assertEqual(result["requests"][0]["files"][0]["name"], "hello.txt")
        identifier = result["requests"][0]["files"][0]["id"]
        status, _, body = self.request("GET", f"/api/files/{identifier}/download")
        self.assertEqual(status, 200)
        self.assertEqual(body, self.payload)

    def test_api_hides_default_microsoft_service_domains(self):
        fixtures = [
            ("https://login.microsoftonline.com/oauth2/authorize?prompt=none", "none"),
            ("https://substrate.office.com/cache?query=peoplecache", "peoplecache"),
        ]
        for target, value in fixtures:
            request = {
                "method": "GET", "target": target, "version": "HTTP/1.1",
                "headers": {"host": target.split("/")[2]}, "body": b"",
            }
            self.analyzer.analyze(request, {"x-client-ip": "192.0.2.44"})
        status, _, body = self.request("GET", "/api/requests?period=24h")
        self.assertEqual(status, 200)
        result = json.loads(body)
        domains = {item["domain"] for item in result["requests"]}
        self.assertNotIn("login.microsoftonline.com", domains)
        self.assertNotIn("substrate.office.com", domains)

    def test_api_hides_google_static_asset_domains(self):
        request = {
            "method": "GET",
            "target": "https://encrypted-tbn0.gstatic.com/images?q=tbn:ANd9GcToken",
            "version": "HTTP/1.1",
            "headers": {"host": "encrypted-tbn0.gstatic.com"},
            "body": b"",
        }
        self.analyzer.analyze(request, {"x-client-ip": "192.0.2.44"})
        self.assertTrue(self.server.repository._hidden_domain(
            "encrypted-tbn0.gstatic.com"))

    def test_api_hides_challenge_and_fingerprint_domains(self):
        self.assertTrue(self.server.repository._hidden_domain(
            "challenges.cloudflare.com"))
        self.assertTrue(self.server.repository._hidden_domain(
            "fp-it-acc.portal101.cn"))
        self.assertTrue(self.server.repository._hidden_domain(
            "gator.volces.com"))
        self.assertTrue(self.server.repository._hidden_domain(
            "safebrowsing.googleapis.com"))
        for domain in (
                "analytics.google.com", "region1.google-analytics.com",
                "www.googletagmanager.com", "aplus.qwen.ai",
                "app.adjust.com"):
            self.assertTrue(self.server.repository._hidden_domain(domain), domain)

    def test_api_hides_legacy_deepseek_machine_values(self):
        for value in (
                "default", "/api/v0/chat/completion", "banner", "false",
                "provider", "web_upgrade", "model", "main",
                "P9usCUBauxft8eAmUXaZr5iHr1NhHTmNKWV0q4yOGItVMCys64aves/tJTdk8uhktawQlk5oWHAhdR8MXDQwUK2M1PrlYVLWAS+/J6Zd6"):
            event = {
                "object_type": "prompt",
                "masked_evidence": value,
                "multipart_field": "renamed",
                "detection_method": "squid_icap_reqmod_json_text_heuristic",
            }
            self.assertFalse(self.server.repository._visible_prompt(event), value)
        event["masked_evidence"] = "dsfsdfs"
        self.assertTrue(self.server.repository._visible_prompt(event))

    def test_arena_dashboard_keeps_only_human_prompt(self):
        root = {"ai_service_id": "arena", "domain": "arena.ai"}
        related = []
        for value in (
                "direct-battle", "chat", "ry-B8umWgNEV4JR9", "navigate",
                "Blink", "gzip-js", "scuQXXmJjkSNFxmy",
                "h1.!text-text-tertiary.header-5xl.text-center."
                "button.aria-disabled:cursor-not-allowed.hover:bg-surface-tertiary."
                "disabled:text-text-muted.duration-150.ease-out.flex.font-normal.gap-0.5",
                "пользовательский запрос Arena"):
            related.append({
                "object_type": "prompt",
                "masked_evidence": value,
                "multipart_field": "renamed",
                "detection_method": "squid_icap_reqmod_json_text_heuristic",
                "confidence": 0.65,
            })
        prompts = self.server.repository._visible_prompts(root, related)
        self.assertEqual(
            [item["masked_evidence"] for item in prompts],
            ["пользовательский запрос Arena"])

    def test_qwen_dashboard_hides_machine_metadata(self):
        root = {"ai_service_id": "uncatalogued", "domain": "chat.qwen.ai"}
        related = []
        for value in (
                "guest", "qwen3.7-plus", "t2t", "phase", "normal", "Auto",
                "summary", "prod", "qwen_chat", "product", "WINDOWS",
                "qwen_web", "main_chat", "chat.qwen.ai", "Ntcnjdsq pfgjhc"):
            related.append({
                "object_type": "prompt",
                "masked_evidence": value,
                "multipart_field": "renamed",
                "detection_method": "squid_icap_reqmod_json_text_heuristic",
                "confidence": 0.65,
            })
        prompts = self.server.repository._visible_prompts(root, related)
        self.assertEqual(
            [item["masked_evidence"] for item in prompts],
            ["Ntcnjdsq pfgjhc"])

        known_prompt = {
            "object_type": "prompt",
            "masked_evidence": "summary",
            "multipart_field": "prompt",
            "detection_method": "squid_icap_reqmod_json_known_field",
            "confidence": 1.0,
        }
        self.assertEqual(
            self.server.repository._visible_prompts(root, [known_prompt]),
            [known_prompt])

    def test_dashboard_hides_common_analytics_values(self):
        for value in ("G1-1", "dataLayer", "1600x1000"):
            event = {
                "object_type": "prompt",
                "masked_evidence": value,
                "multipart_field": "renamed",
                "detection_method": "squid_icap_reqmod_json_text_heuristic",
            }
            self.assertFalse(self.server.repository._visible_prompt(event), value)


if __name__ == "__main__":
    unittest.main()
