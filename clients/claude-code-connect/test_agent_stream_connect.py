import base64
import datetime
import hashlib
import json
import os
import re
import stat
import subprocess
import tempfile
import unittest
from unittest import mock

import agent_stream_connect as connect

NOW = datetime.datetime(2026, 12, 1, tzinfo=datetime.timezone.utc)
ISSUED = {
    "key": "ask_live_abc123",
    "key_id": "key_1",
    "header": "X-Agent-Stream-Key",
    "identity": "dana@example.com",
    "expires_at": "2027-03-01T00:00:00Z",
    "projects": ["payments", "search"],
}
BOOTSTRAP = {
    "auth": {
        "provider": "entra",
        "tenant_id": "contoso.onmicrosoft.com",
        "client_id": "00000000-0000-0000-0000-000000000001",
        "scopes": ["api://agent-stream/access_as_user"],
    },
    "models_path": "/v1/models",
    "chat_path": "/v1/chat/completions",
    "personal_key_path": "/v1/personal-key",
}


def setUpModule():
    os.environ["GIT_CONFIG_GLOBAL"] = os.devnull
    os.environ["GIT_CONFIG_NOSYSTEM"] = "1"


class ValidateEndpointTest(unittest.TestCase):
    def test_accepts_https_and_strips_trailing_slashes(self):
        self.assertEqual(connect.validate_endpoint(" https://gw.example.com/ide// "), "https://gw.example.com/ide")
        self.assertEqual(connect.validate_endpoint("https://gw.example.com:8443"), "https://gw.example.com:8443")

    def test_accepts_plain_http_to_loopback_only(self):
        for url in ("http://localhost:8080/ide", "http://127.0.0.1:8080", "http://[::1]:8080"):
            self.assertEqual(connect.validate_endpoint(url), url)

    def test_rejects_unsafe_urls(self):
        cases = {
            "": "empty",
            "http://gw.example.com": "https",
            "http://10.0.0.5": "https",
            "ftp://gw.example.com": "https",
            "https://user:pass@gw.example.com": "credentials",
            "https://user@gw.example.com": "credentials",
            "https://gw.example.com/ide?next=x": "query",
            "https://gw.example.com/ide#frag": "query",
            "https://gw example.com": "ASCII",
            "https://gw.ex\u00e4mple.com": "ASCII",
            "https://gw.example.com\\@evil.example.com": "ASCII",
            "https://gw.example.com:99999": "port",
            "https://gw.example.com/ide/../admin": "segments",
            "https://gw.example.com/ide/%2e%2e/admin": "segments",
            "https://": "host",
            "gw.example.com": "host",
        }
        for url, reason in cases.items():
            with self.subTest(url=url):
                with self.assertRaisesRegex(connect.ConnectError, reason):
                    connect.validate_endpoint(url)


class EndpointUrlTest(unittest.TestCase):
    def test_joins_a_path_under_the_endpoint(self):
        self.assertEqual(
            connect.endpoint_url("https://gw.example.com/ide", "/v1/personal-key"),
            "https://gw.example.com/ide/v1/personal-key",
        )
        self.assertEqual(
            connect.endpoint_url("https://gw.example.com/ide", "v1/personal-key"),
            "https://gw.example.com/ide/v1/personal-key",
        )

    def test_rejects_paths_that_leave_the_endpoint(self):
        for path in (
            "https://evil.example.com/collect",
            "//evil.example.com/collect",
            "/../admin",
            "/v1/%252e%252e/admin",
            "/v1/personal-key?x=1",
            "/v1/personal-key#x",
            "/v1/\\evil",
            "",
            None,
        ):
            with self.subTest(path=path):
                with self.assertRaises(connect.ConnectError):
                    connect.endpoint_url("https://gw.example.com/ide", path)


class ExpiryTest(unittest.TestCase):
    def test_parse_rfc3339(self):
        self.assertEqual(
            connect.parse_rfc3339("2027-01-01T02:00:00.5+02:00"),
            datetime.datetime(2027, 1, 1, 0, 0, 0, 500000, tzinfo=datetime.timezone.utc),
        )
        for value in ("2027-01-01", "next week", "2027-13-01T00:00:00Z", 12, None):
            with self.subTest(value=value):
                self.assertIsNone(connect.parse_rfc3339(value))

    def test_needs_renewal_only_when_seven_days_or_less_remain(self):
        def at(delta):
            return (NOW + delta).strftime("%Y-%m-%dT%H:%M:%SZ")

        self.assertFalse(connect.needs_renewal(at(datetime.timedelta(days=8)), NOW))
        self.assertTrue(connect.needs_renewal(at(datetime.timedelta(days=7)), NOW))
        self.assertTrue(connect.needs_renewal(at(datetime.timedelta(days=1)), NOW))
        self.assertTrue(connect.needs_renewal(at(-datetime.timedelta(days=1)), NOW))
        self.assertTrue(connect.needs_renewal("garbage", NOW))


class KeyRecordTest(unittest.TestCase):
    def test_accepts_the_gateway_response(self):
        record = connect.parse_key_record(dict(ISSUED, projects=["payments", "bad\nname", 42, " search "]))
        self.assertEqual(record, ISSUED)

    def test_missing_projects_mean_none(self):
        payload = {k: v for k, v in ISSUED.items() if k != "projects"}
        self.assertEqual(connect.parse_key_record(payload)["projects"], [])

    def test_rejects_values_that_could_break_a_header_line(self):
        cases = [
            (dict(ISSUED, key="abc\nX-Other: 1"), "usable key"),
            (dict(ISSUED, key=""), "usable key"),
            (dict(ISSUED, header="X-Key: injected"), "valid request header"),
            (dict(ISSUED, header="x-agent-stream-project"), "as its header"),
            (dict(ISSUED, expires_at="soon"), "valid expiry"),
            (["not", "an", "object"], "JSON object"),
        ]
        for payload, reason in cases:
            with self.subTest(reason=reason):
                with self.assertRaisesRegex(connect.ConnectError, reason):
                    connect.parse_key_record(payload)


class HeaderMergeTest(unittest.TestCase):
    def test_replaces_key_and_project_lines_and_keeps_committed_lines(self):
        committed = "X-Team-Trace: on\nx-agent-stream-key: old\nX-AGENT-STREAM-PROJECT: legacy\r\n\nAnthropic-Beta: tools"
        self.assertEqual(
            connect.merge_custom_headers(committed, "X-Agent-Stream-Key", "new", "payments"),
            "X-Team-Trace: on\nAnthropic-Beta: tools\nX-Agent-Stream-Key: new\nX-Agent-Stream-Project: payments",
        )

    def test_writes_only_the_key_line_without_committed_headers_or_project(self):
        self.assertEqual(connect.merge_custom_headers(None, "X-Agent-Stream-Key", "k", None), "X-Agent-Stream-Key: k")
        self.assertEqual(connect.merge_custom_headers(7, "X-Agent-Stream-Key", "k", None), "X-Agent-Stream-Key: k")

    def test_reads_header_values_case_insensitively(self):
        settings = {"env": {"ANTHROPIC_CUSTOM_HEADERS": "x-agent-stream-project:  search \nX-Agent-Stream-Key: k1"}}
        self.assertEqual(connect.project_from_settings(settings), "search")
        self.assertEqual(connect.custom_header_value(settings, "x-agent-stream-key"), "k1")
        self.assertIsNone(connect.project_from_settings({"env": {"ANTHROPIC_CUSTOM_HEADERS": "X-Other: 1"}}))
        self.assertIsNone(connect.project_from_settings({"env": "nope"}))
        self.assertIsNone(connect.project_from_settings(None))

    def test_base_url_comparison_ignores_trailing_slashes(self):
        self.assertEqual(
            connect.base_url_from_settings({"env": {"ANTHROPIC_BASE_URL": "https://gw.example.com/"}}),
            "https://gw.example.com/",
        )
        self.assertIsNone(connect.base_url_from_settings({"env": {"ANTHROPIC_BASE_URL": 3}}))
        self.assertTrue(connect.same_base_url("https://gw.example.com/", "https://gw.example.com"))
        self.assertFalse(connect.same_base_url("https://evil.example.com", "https://gw.example.com"))


class ProjectChoiceTest(unittest.TestCase):
    def test_explicit_then_declared_then_only_project(self):
        self.assertEqual(connect.choose_project("search", "payments", ["payments", "search"]), ("search", False))
        self.assertEqual(connect.choose_project(None, " Payments ", ["payments", "search"]), ("Payments", False))
        self.assertEqual(connect.choose_project(None, None, ["payments"]), ("payments", False))

    def test_asks_with_several_projects_and_sends_none_without_projects(self):
        self.assertEqual(connect.choose_project(None, None, ["payments", "search"]), (None, True))
        self.assertEqual(connect.choose_project(None, None, []), (None, False))

    def test_rejects_names_the_gateway_cannot_read(self):
        for name in ("caf\u00e9", "x" * 257, "   ", "a\nb"):
            with self.subTest(name=name):
                with self.assertRaises(connect.ConnectError):
                    connect.choose_project(name, None, [])

    def test_is_listed_ignores_case(self):
        self.assertTrue(connect.is_listed("PAYMENTS", ["payments"]))
        self.assertFalse(connect.is_listed("billing", ["payments"]))

    def test_prompt_accepts_a_listed_number(self):
        answers = iter(["9", "x", "2"])
        with mock.patch("builtins.print"):
            self.assertEqual(connect.prompt_project(["payments", "search"], lambda _: next(answers)), "search")

    def test_prompt_gives_up_after_three_bad_answers_or_end_of_input(self):
        def eof(_):
            raise EOFError

        with mock.patch("builtins.print"):
            with self.assertRaisesRegex(connect.ConnectError, "--project"):
                connect.prompt_project(["payments", "search"], lambda _: "0")
            with self.assertRaisesRegex(connect.ConnectError, "--project"):
                connect.prompt_project(["payments", "search"], eof)


class SettingsMergeTest(unittest.TestCase):
    def test_keeps_other_keys_and_overrides_committed_headers(self):
        local = {
            "permissions": {"allow": ["Bash(ls)"]},
            "env": {"FOO": "bar", "ANTHROPIC_CUSTOM_HEADERS": "X-Agent-Stream-Key: old"},
        }
        committed = {
            "env": {
                "ANTHROPIC_BASE_URL": "https://committed.example.com",
                "ANTHROPIC_CUSTOM_HEADERS": "X-Trace: 1\nX-Agent-Stream-Project: payments",
            }
        }
        merged = connect.merge_local_settings(
            local, committed, "https://gw.example.com/ide", "X-Agent-Stream-Key", "fresh", "payments"
        )
        self.assertEqual(
            merged,
            {
                "permissions": {"allow": ["Bash(ls)"]},
                "env": {
                    "FOO": "bar",
                    "ANTHROPIC_BASE_URL": "https://gw.example.com/ide",
                    "ANTHROPIC_CUSTOM_HEADERS": "X-Trace: 1\nX-Agent-Stream-Key: fresh\nX-Agent-Stream-Project: payments",
                },
            },
        )
        self.assertEqual(local["env"]["ANTHROPIC_CUSTOM_HEADERS"], "X-Agent-Stream-Key: old")

    def test_starts_an_empty_document_and_rejects_a_non_object_env(self):
        self.assertEqual(
            connect.merge_local_settings(None, None, "https://gw.example.com", "X-K", "k", None),
            {"env": {"ANTHROPIC_BASE_URL": "https://gw.example.com", "ANTHROPIC_CUSTOM_HEADERS": "X-K: k"}},
        )
        with self.assertRaisesRegex(connect.ConnectError, "not a JSON object"):
            connect.merge_local_settings({"env": ["x"]}, None, "https://gw.example.com", "X-K", "k", None)


class PkceTest(unittest.TestCase):
    def test_challenge_is_the_unpadded_s256_of_the_verifier(self):
        verifier, challenge = connect.pkce_pair()
        self.assertRegex(verifier, r"^[A-Za-z0-9_-]{43,128}$")
        expected = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest()).rstrip(b"=")
        self.assertEqual(challenge, expected.decode("ascii"))
        self.assertEqual(len(challenge), 43)
        self.assertNotIn("=", challenge)

    def test_each_pair_is_fresh(self):
        self.assertNotEqual(connect.pkce_pair()[0], connect.pkce_pair()[0])


class TempDirTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.dir = os.path.realpath(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def git(self, *args, cwd=None):
        return subprocess.run(
            ["git"] + list(args), cwd=cwd or self.dir, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE
        ).stdout.decode().strip()


class FilesTest(TempDirTest):
    def test_write_local_settings_is_owner_only_and_leaves_no_temp_file(self):
        path = connect.write_local_settings(self.dir, {"env": {"A": "1"}})
        self.assertEqual(path, os.path.join(self.dir, ".claude", "settings.local.json"))
        with open(path, encoding="utf-8") as handle:
            self.assertEqual(json.load(handle), {"env": {"A": "1"}})
        self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)
        self.assertEqual([n for n in os.listdir(os.path.dirname(path)) if n.endswith(".tmp")], [])

    def test_write_local_settings_refuses_symbolic_links(self):
        elsewhere = os.path.join(self.dir, "elsewhere")
        os.mkdir(elsewhere)
        repo = os.path.join(self.dir, "repo")
        os.mkdir(repo)
        os.symlink(elsewhere, os.path.join(repo, ".claude"))
        with self.assertRaisesRegex(connect.ConnectError, "symbolic link"):
            connect.write_local_settings(repo, {})
        other = os.path.join(self.dir, "other")
        os.makedirs(os.path.join(other, ".claude"))
        os.symlink(os.path.join(elsewhere, "target.json"), os.path.join(other, ".claude", "settings.local.json"))
        with self.assertRaisesRegex(connect.ConnectError, "symbolic link"):
            connect.write_local_settings(other, {})
        self.assertFalse(os.path.exists(os.path.join(elsewhere, "target.json")))

    def test_read_json_refuses_invalid_documents(self):
        path = os.path.join(self.dir, "s.json")
        self.assertIsNone(connect.read_json(path, "s.json"))
        with open(path, "w", encoding="utf-8") as handle:
            handle.write("{nope")
        with self.assertRaisesRegex(connect.ConnectError, "not valid JSON"):
            connect.read_json(path, "s.json")
        with open(path, "w", encoding="utf-8") as handle:
            handle.write("[]")
        with self.assertRaisesRegex(connect.ConnectError, "JSON object"):
            connect.read_json(path, "s.json")

    def test_config_is_private_and_cached_keys_are_validated(self):
        with mock.patch.dict(os.environ, {"XDG_CONFIG_HOME": self.dir}):
            path = connect.config_path()
        self.assertEqual(path, os.path.join(self.dir, "agent-stream", "claude-code-connect.json"))
        config = {"endpoint": "https://gw.example.com", "keys": {"https://gw.example.com": ISSUED}}
        connect.save_config(path, config)
        self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(os.stat(os.path.dirname(path)).st_mode), 0o700)
        loaded = connect.load_config(path)
        self.assertEqual(connect.cached_key(loaded, "https://gw.example.com"), ISSUED)
        self.assertIsNone(connect.cached_key(loaded, "https://other.example.com"))
        self.assertIsNone(connect.cached_key({"keys": {"https://gw.example.com": {"key": "a\nb"}}}, "https://gw.example.com"))

    def test_config_path_ignores_a_relative_xdg_config_home(self):
        with mock.patch.dict(os.environ, {"XDG_CONFIG_HOME": "relative/dir"}):
            self.assertEqual(
                connect.config_path(),
                os.path.join(os.path.expanduser("~"), ".config", "agent-stream", "claude-code-connect.json"),
            )


class GitTest(TempDirTest):
    def setUp(self):
        super().setUp()
        self.git("init", "-q")

    def exclude_lines(self):
        with open(os.path.join(self.dir, ".git", "info", "exclude"), encoding="utf-8") as handle:
            return handle.read().splitlines()

    def test_adds_the_file_to_info_exclude_once(self):
        self.assertEqual(connect.protect_from_git(self.dir), "excluded")
        self.assertEqual(connect.protect_from_git(self.dir), "already-ignored")
        self.assertEqual(self.exclude_lines().count(".claude/settings.local.json"), 1)

    def test_anchors_the_pattern_for_a_subfolder(self):
        sub = os.path.join(self.dir, "services", "api")
        os.makedirs(sub)
        self.assertEqual(connect.protect_from_git(sub), "excluded")
        self.assertIn("services/api/.claude/settings.local.json", self.exclude_lines())
        self.assertEqual(self.git("check-ignore", ".claude/settings.local.json", cwd=sub), ".claude/settings.local.json")

    def test_refuses_a_tracked_file(self):
        os.mkdir(os.path.join(self.dir, ".claude"))
        with open(os.path.join(self.dir, ".claude", "settings.local.json"), "w", encoding="utf-8") as handle:
            handle.write("{}")
        self.git("add", ".claude/settings.local.json")
        with self.assertRaisesRegex(connect.ConnectError, "tracked by git"):
            connect.protect_from_git(self.dir)

    def test_refuses_when_a_gitignore_re_includes_the_file(self):
        with open(os.path.join(self.dir, ".gitignore"), "w", encoding="utf-8") as handle:
            handle.write("!.claude/settings.local.json\n")
        with self.assertRaisesRegex(connect.ConnectError, "still not ignored"):
            connect.protect_from_git(self.dir)

    def test_does_nothing_outside_a_repository(self):
        with tempfile.TemporaryDirectory() as outside:
            self.assertEqual(connect.protect_from_git(outside), "not-a-repository")

    def test_gitignore_literal_escapes_glob_characters(self):
        self.assertEqual(connect.gitignore_literal("a[1]*?/x"), "a\\[1\\]\\*\\?/x")
        self.assertEqual(connect.gitignore_literal("#team/x"), "\\#team/x")
        self.assertEqual(connect.gitignore_literal("!team/x"), "\\!team/x")


class GatewayTest(unittest.TestCase):
    def test_bootstrap_without_personal_key_path_is_refused(self):
        payload = {k: v for k, v in BOOTSTRAP.items() if k != "personal_key_path"}
        with mock.patch.object(connect, "http_json", return_value=(200, payload)):
            with self.assertRaisesRegex(connect.ConnectError, "does not issue personal keys"):
                connect.fetch_bootstrap("https://gw.example.com")

    def test_bootstrap_404_means_no_sign_in(self):
        with mock.patch.object(connect, "http_json", return_value=(404, None)):
            with self.assertRaisesRegex(connect.ConnectError, "publishes no sign-in"):
                connect.fetch_bootstrap("https://gw.example.com")

    def test_bootstrap_with_an_unsafe_tenant_is_refused(self):
        payload = json.loads(json.dumps(BOOTSTRAP))
        payload["auth"]["tenant_id"] = "evil.example.com/../x"
        with mock.patch.object(connect, "http_json", return_value=(200, payload)):
            with self.assertRaisesRegex(connect.ConnectError, "tenant id"):
                connect.fetch_bootstrap("https://gw.example.com")

    def test_bootstrap_returns_sign_in_details(self):
        with mock.patch.object(connect, "http_json", return_value=(200, BOOTSTRAP)) as http:
            auth = connect.fetch_bootstrap("https://gw.example.com/ide")
        http.assert_called_once_with("GET", "https://gw.example.com/ide/.well-known/agent-stream")
        self.assertEqual(auth["personal_key_path"], "/v1/personal-key")
        self.assertEqual(auth["scopes"], ["api://agent-stream/access_as_user"])

    def test_issue_key_sends_the_token_and_reports_the_gateway_message(self):
        refusal = {"error": {"message": "You are not permitted to use this IDE Surface.", "code": "sign_in_refused"}}
        with mock.patch.object(connect, "http_json", return_value=(403, refusal)) as http:
            with self.assertRaisesRegex(connect.ConnectError, "^You are not permitted to use this IDE Surface.$"):
                connect.issue_key("https://gw.example.com/ide", "/v1/personal-key", "entra-token")
        method, url = http.call_args[0]
        self.assertEqual((method, url), ("POST", "https://gw.example.com/ide/v1/personal-key"))
        self.assertEqual(http.call_args[1]["headers"]["Authorization"], "Bearer entra-token")
        self.assertEqual(http.call_args[1]["body"], b"{}")

    def test_issue_key_falls_back_to_the_status(self):
        with mock.patch.object(connect, "http_json", return_value=(503, None)):
            with self.assertRaisesRegex(connect.ConnectError, "HTTP 503"):
                connect.issue_key("https://gw.example.com", "/v1/personal-key", "t")

    def test_issue_key_returns_a_validated_record(self):
        with mock.patch.object(connect, "http_json", return_value=(200, ISSUED)):
            self.assertEqual(connect.issue_key("https://gw.example.com", "/v1/personal-key", "t"), ISSUED)


class DeviceCodeTest(unittest.TestCase):
    AUTH = {"tenant_id": "contoso.onmicrosoft.com", "client_id": "client", "scopes": ["api://x/access_as_user"]}

    def test_polls_through_pending_and_slow_down(self):
        responses = iter(
            [
                (200, {"device_code": "dc", "message": "Go to https://microsoft.com/devicelogin", "interval": 2, "expires_in": 600}),
                (400, {"error": "authorization_pending"}),
                (400, {"error": "slow_down"}),
                (200, {"access_token": "token"}),
            ]
        )
        sleeps = []
        with mock.patch.object(connect, "http_json", side_effect=lambda *a, **k: next(responses)):
            with mock.patch("builtins.print"):
                self.assertEqual(connect.sign_in_device_code(self.AUTH, sleeps.append), "token")
        self.assertEqual(sleeps, [2, 2, 7])

    def test_stops_on_a_declined_sign_in(self):
        responses = iter(
            [
                (200, {"device_code": "dc", "message": "m", "interval": 1, "expires_in": 600}),
                (400, {"error": "authorization_declined", "error_description": "AADSTS70000: declined.\nTrace ID: x"}),
            ]
        )
        with mock.patch.object(connect, "http_json", side_effect=lambda *a, **k: next(responses)):
            with mock.patch("builtins.print"):
                with self.assertRaisesRegex(connect.ConnectError, "^Sign-in failed: AADSTS70000: declined.$"):
                    connect.sign_in_device_code(self.AUTH, lambda _: None)


class MessageTest(unittest.TestCase):
    def test_printable_strips_control_characters_and_truncates(self):
        self.assertEqual(connect.printable("a\x1b[31mb\r\nc"), "a [31mb c")
        self.assertEqual(len(connect.printable("x" * 1000)), connect.MAX_MESSAGE_LENGTH)
        self.assertTrue(re.match(r"^[ -~]*$", connect.printable("\x00\x07ok")))


if __name__ == "__main__":
    unittest.main()
