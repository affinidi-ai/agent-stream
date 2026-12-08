import argparse
import base64
import contextlib
import datetime
import hashlib
import http.client
import http.server
import io
import json
import os
import pathlib
import re
import socket
import stat
import subprocess
import tempfile
import threading
import unittest
from unittest import mock

import agent_stream_connect as connect

NOW = datetime.datetime(2026, 12, 1, tzinfo=datetime.timezone.utc)
PAYMENTS = {"id": "7d0c5a52-8f1e-4c3b-9a2d-1e5f6b7c8d90", "name": "Payments"}
SEARCH = {"id": "3b9f2e10-6a4d-4f8e-b1c2-9d8e7f6a5b40", "name": "Search"}
ISSUED = {
    "key": "assec_live_9f8e7d6c5b4a3210",
    "key_id": "askey_01JD8Z6Q2W",
    "header": "X-Agent-Stream-Key",
    "identity": "dana@example.com",
    "expires_at": "2027-03-01T00:00:00Z",
    "projects": [PAYMENTS, SEARCH],
    "project_required": False,
}
CACHED = dict(ISSUED, issued_at="2026-11-30T00:00:00Z")
RENEWED = dict(ISSUED, key="assec_live_0a1b2c3d4e5f6789", key_id="askey_01JD9A0R7X", issued_at="2026-12-01T00:00:00Z")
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
AUTH = {
    "tenant_id": "contoso.onmicrosoft.com",
    "client_id": "00000000-0000-0000-0000-000000000001",
    "scopes": ["api://agent-stream/access_as_user"],
    "personal_key_path": "/v1/personal-key",
}
STATUS = {"projects": [PAYMENTS, SEARCH], "project_required": False}
SID = "S-1-5-21-1004336348-1177238915-682003330-1001"

_SAVED_ENV = {}
_HOME = None


def setUpModule():
    global _HOME
    _HOME = tempfile.TemporaryDirectory()
    home = os.path.realpath(_HOME.name)
    hermetic = {
        "HOME": home,
        "XDG_CONFIG_HOME": os.path.join(home, ".config"),
        "GIT_CONFIG_GLOBAL": os.path.join(home, ".gitconfig"),
        "GIT_CONFIG_NOSYSTEM": "1",
        "no_proxy": "*",
        "NO_PROXY": "*",
    }
    for name, value in hermetic.items():
        _SAVED_ENV[name] = os.environ.get(name)
        os.environ[name] = value


def tearDownModule():
    for name, value in _SAVED_ENV.items():
        if value is None:
            os.environ.pop(name, None)
        else:
            os.environ[name] = value
    _HOME.cleanup()


def project(project_id, name):
    return {"id": project_id, "name": name}


def inside_a_git_checkout(path):
    here = pathlib.Path(path)
    return any(os.path.lexists(os.path.join(str(p), ".git")) for p in [here] + list(here.parents))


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
    @staticmethod
    def at(delta):
        return (NOW + delta).strftime("%Y-%m-%dT%H:%M:%SZ")

    def test_parse_rfc3339(self):
        self.assertEqual(
            connect.parse_rfc3339("2027-01-01T02:00:00.5+02:00"),
            datetime.datetime(2027, 1, 1, 0, 0, 0, 500000, tzinfo=datetime.timezone.utc),
        )
        for value in ("2027-01-01", "next week", "2027-13-01T00:00:00Z", "2027-01-01T00:00:00Z\n", 12, None):
            with self.subTest(value=value):
                self.assertIsNone(connect.parse_rfc3339(value))

    def test_without_an_issue_time_renews_when_seven_days_or_less_remain(self):
        day = datetime.timedelta(days=1)
        self.assertFalse(connect.needs_renewal(self.at(8 * day), now=NOW))
        self.assertTrue(connect.needs_renewal(self.at(7 * day), now=NOW))
        self.assertTrue(connect.needs_renewal(self.at(day), now=NOW))
        self.assertTrue(connect.needs_renewal(self.at(-day), now=NOW))
        self.assertTrue(connect.needs_renewal("garbage", now=NOW))
        self.assertTrue(connect.needs_renewal(None, self.at(-day), now=NOW))

    def test_a_one_day_key_is_reused_for_twelve_hours(self):
        hour = datetime.timedelta(hours=1)
        self.assertFalse(connect.needs_renewal(self.at(13 * hour), self.at(-11 * hour), now=NOW))
        self.assertTrue(connect.needs_renewal(self.at(12 * hour), self.at(-12 * hour), now=NOW))
        self.assertTrue(connect.needs_renewal(self.at(-hour), self.at(-25 * hour), now=NOW))

    def test_a_thirty_day_key_is_reused_until_seven_days_are_left(self):
        day = datetime.timedelta(days=1)
        self.assertFalse(connect.needs_renewal(self.at(8 * day), self.at(-22 * day), now=NOW))
        self.assertTrue(connect.needs_renewal(self.at(7 * day), self.at(-23 * day), now=NOW))

    def test_an_issue_time_after_the_expiry_falls_back_to_seven_days(self):
        day = datetime.timedelta(days=1)
        self.assertFalse(connect.needs_renewal(self.at(8 * day), self.at(9 * day), now=NOW))
        self.assertTrue(connect.needs_renewal(self.at(6 * day), self.at(9 * day), now=NOW))


class KeyRecordTest(unittest.TestCase):
    def test_accepts_the_agent_stream_response(self):
        self.assertEqual(connect.parse_key_record(ISSUED), ISSUED)

    def test_keeps_well_formed_projects_and_drops_the_rest(self):
        blank = "e3c1d7a0-2b4f-4c6d-8e9f-0a1b2c3d4e5f"
        longest = "a" * 256
        projects = [
            PAYMENTS,
            {"id": SEARCH["id"], "name": "  Search  "},
            {"id": blank, "name": "   "},
            {"id": longest, "name": "Z\u00fcrich"},
            {"id": "a" * 257, "name": "Too long"},
            {"id": "has space", "name": "Spaced"},
            {"id": "line\n", "name": "Newline"},
            {"id": "", "name": "Empty"},
            {"id": 7, "name": "Number"},
            {"id": "f00d", "name": None},
            "Billing",
            None,
        ]
        record = connect.parse_key_record(dict(ISSUED, projects=projects))
        self.assertEqual(
            record["projects"],
            [PAYMENTS, SEARCH, project(blank, blank), project(longest, "Z\u00fcrich")],
        )

    def test_absent_projects_mean_no_attribution_and_an_empty_list_means_no_team(self):
        payload = {k: v for k, v in ISSUED.items() if k not in ("projects", "project_required")}
        self.assertIsNone(connect.parse_key_record(payload)["projects"])
        self.assertIsNone(connect.parse_key_record(dict(payload, projects=None))["projects"])
        self.assertEqual(connect.parse_key_record(dict(payload, projects=[]))["projects"], [])

    def test_project_required_only_when_true(self):
        payload = {k: v for k, v in ISSUED.items() if k != "project_required"}
        self.assertFalse(connect.parse_key_record(payload)["project_required"])
        self.assertTrue(connect.parse_key_record(dict(payload, project_required=True))["project_required"])
        self.assertFalse(connect.parse_key_record(dict(payload, project_required="true"))["project_required"])

    def test_rejects_values_that_could_break_a_header_line(self):
        cases = [
            (dict(ISSUED, key="assec_abc\nX-Other: 1"), "usable key"),
            (dict(ISSUED, key="assec_abc\n"), "usable key"),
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

    def test_refuses_a_key_header_claude_code_sets_itself(self):
        for header in ("Authorization", "authorization", "X-API-Key", "x-api-key"):
            with self.subTest(header=header):
                with self.assertRaises(connect.ConnectError) as caught:
                    connect.parse_key_record(dict(ISSUED, header=header))
                self.assertEqual(
                    str(caught.exception),
                    "This IDE Surface sends its key in %s, which Claude Code sets itself; ask your Agent Stream "
                    "administrator to read keys from another header, such as X-Agent-Stream-Key." % header,
                )
        self.assertEqual(connect.parse_key_record(dict(ISSUED, header="X-Api-Key-2"))["header"], "X-Api-Key-2")


class HeaderMergeTest(unittest.TestCase):
    def test_replaces_key_and_project_lines_and_keeps_committed_lines(self):
        committed = "X-Team-Trace: on\nx-agent-stream-key: old\nX-AGENT-STREAM-PROJECT: legacy\r\n\nAnthropic-Beta: tools"
        self.assertEqual(
            connect.merge_custom_headers(committed, None, "X-Agent-Stream-Key", "assec_new", PAYMENTS["id"]),
            "X-Team-Trace: on\nAnthropic-Beta: tools\nX-Agent-Stream-Key: assec_new\nX-Agent-Stream-Project: "
            + PAYMENTS["id"],
        )

    def test_keeps_the_developers_own_local_lines(self):
        committed = "X-Team-Trace: on"
        local = (
            "X-Agent-Stream-Key: assec_old\nX-Debug: 1\nx-team-trace: off\n"
            "X-Agent-Stream-Project: %s\nno colon here\nX-Client: cli" % SEARCH["id"]
        )
        self.assertEqual(
            connect.merge_custom_headers(committed, local, "X-Agent-Stream-Key", "assec_new", PAYMENTS["id"]),
            "X-Team-Trace: on\nX-Debug: 1\nX-Client: cli\nX-Agent-Stream-Key: assec_new\nX-Agent-Stream-Project: "
            + PAYMENTS["id"],
        )

    def test_writes_only_the_key_line_without_other_headers_or_project(self):
        self.assertEqual(
            connect.merge_custom_headers(None, None, "X-Agent-Stream-Key", "assec_k", None), "X-Agent-Stream-Key: assec_k"
        )
        self.assertEqual(connect.merge_custom_headers(7, 8, "X-Agent-Stream-Key", "assec_k", None), "X-Agent-Stream-Key: assec_k")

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
    PROJECTS = [PAYMENTS, SEARCH]

    def choose(self, explicit=None, declared=None, current=None, projects=PROJECTS, required=False):
        with mock.patch.object(connect, "warn") as warn:
            result = connect.choose_project(explicit, declared, current, projects, required)
        return result, [call[0][0] for call in warn.call_args_list]

    def test_without_attribution_writes_no_project_and_refuses_an_explicit_one(self):
        self.assertEqual(self.choose(declared="Payments", current=PAYMENTS["id"], projects=None), ((None, False), []))
        with self.assertRaisesRegex(connect.ConnectError, "^This IDE Surface does not attribute usage to projects.$"):
            connect.choose_project("Payments", None, None, None, False)

    def test_resolves_by_exact_id_then_by_name_ignoring_case_and_whitespace(self):
        self.assertEqual(self.choose(explicit=SEARCH["id"]), ((SEARCH, False), []))
        self.assertEqual(self.choose(explicit="  pAyMeNtS "), ((PAYMENTS, False), []))
        zurich = project("0f1e2d3c-4b5a-4968-8776-655443322110", "Z\u00fcrich")
        self.assertEqual(self.choose(explicit="Z\u00dcRICH", projects=[PAYMENTS, zurich]), ((zurich, False), []))

    def test_an_id_must_match_exactly(self):
        with self.assertRaisesRegex(connect.ConnectError, "is not one of your projects"):
            connect.choose_project(SEARCH["id"].upper(), None, None, self.PROJECTS, False)

    def test_an_explicit_project_that_does_not_resolve_lists_the_choices(self):
        with self.assertRaises(connect.ConnectError) as caught:
            connect.choose_project("Billing", None, None, self.PROJECTS, False)
        self.assertEqual(
            str(caught.exception),
            "Project Billing is not one of your projects. Pass --project with one of: Payments (%s), Search (%s)."
            % (PAYMENTS["id"], SEARCH["id"]),
        )
        with self.assertRaisesRegex(connect.ConnectError, "You are in no Team on this IDE Surface.$"):
            connect.choose_project("Billing", None, None, [], False)

    def test_a_name_shared_by_two_projects_needs_the_id(self):
        twin = project("9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d", "payments")
        projects = [PAYMENTS, twin]
        with self.assertRaisesRegex(connect.ConnectError, "names more than one of your projects; use its id"):
            connect.choose_project("Payments", None, None, projects, False)
        self.assertEqual(self.choose(explicit=twin["id"], projects=projects), ((twin, False), []))
        result, warnings = self.choose(declared="PAYMENTS", projects=projects)
        self.assertEqual(result, (None, True))
        self.assertEqual(
            warnings,
            [".claude/settings.json names project PAYMENTS, which names more than one of your projects; use its id."],
        )

    def test_explicit_wins_over_declared_and_declared_over_current(self):
        self.assertEqual(self.choose(explicit="Search", declared="Payments", current=PAYMENTS["id"]), ((SEARCH, False), []))
        self.assertEqual(self.choose(declared="payments", current=SEARCH["id"]), ((PAYMENTS, False), []))

    def test_the_current_project_is_kept_on_a_rerun(self):
        self.assertEqual(self.choose(current=SEARCH["id"]), ((SEARCH, False), []))

    def test_a_committed_project_that_is_not_yours_is_set_aside_with_a_warning(self):
        result, warnings = self.choose(declared="Billing", current=SEARCH["id"])
        self.assertEqual(result, (SEARCH, False), "the folder's current project is used next")
        self.assertEqual(warnings, [".claude/settings.json names project Billing, which is not one of your projects."])
        result, warnings = self.choose(declared="Billing", current="Marketing")
        self.assertEqual(result, (None, True))
        self.assertEqual(
            warnings,
            [
                ".claude/settings.json names project Billing, which is not one of your projects.",
                ".claude/settings.local.json names project Marketing, which is not one of your projects.",
            ],
        )
        result, warnings = self.choose(declared="Billing", projects=[PAYMENTS])
        self.assertEqual(result, (PAYMENTS, False))
        self.assertEqual(len(warnings), 1)

    def test_a_current_project_that_is_not_yours_is_set_aside_with_a_warning(self):
        result, warnings = self.choose(current="5c4b3a29-1807-4f6e-9d5c-4b3a29180700", projects=[SEARCH])
        self.assertEqual(result, (SEARCH, False))
        self.assertEqual(
            warnings,
            [".claude/settings.local.json names project 5c4b3a29-1807-4f6e-9d5c-4b3a29180700, which is not one of your projects."],
        )

    def test_repository_text_in_a_warning_is_sanitised(self):
        _, warnings = self.choose(declared="[Billing](https://evil.example.com)\x1b[2J")
        self.assertEqual(
            warnings,
            [".claude/settings.json names project Billing(https://evil.example.com) 2J, which is not one of your projects."],
        )

    def test_without_a_candidate_uses_the_only_project_or_asks(self):
        self.assertEqual(self.choose(projects=[SEARCH]), ((SEARCH, False), []))
        self.assertEqual(self.choose(), ((None, True), []))

    def test_without_projects_sends_none_unless_one_is_required(self):
        self.assertEqual(self.choose(projects=[]), ((None, False), []))
        with self.assertRaises(connect.ConnectError) as caught:
            connect.choose_project(None, None, None, [], True)
        self.assertEqual(
            str(caught.exception),
            "You are in no Team on this IDE Surface, and it requires every request to name a project. "
            "Ask your Agent Stream administrator to add you to one.",
        )

    def test_prompt_accepts_a_listed_number_and_shows_name_and_id(self):
        answers = iter(["9", "x", "2"])
        with mock.patch("builtins.print") as printed:
            self.assertEqual(connect.prompt_project(self.PROJECTS, lambda _: next(answers)), SEARCH)
        self.assertIn(mock.call("  1. Payments (%s)" % PAYMENTS["id"]), printed.call_args_list)

    def test_prompt_gives_up_after_three_bad_answers_or_end_of_input(self):
        def eof(_):
            raise EOFError

        with mock.patch("builtins.print"):
            with self.assertRaisesRegex(connect.ConnectError, "--project"):
                connect.prompt_project(self.PROJECTS, lambda _: "0")
            with self.assertRaisesRegex(connect.ConnectError, "--project"):
                connect.prompt_project(self.PROJECTS, eof)

    def test_pick_project_outside_a_terminal_lists_the_choices(self):
        with mock.patch("sys.stdin", io.StringIO()):
            with self.assertRaises(connect.ConnectError) as caught:
                connect.pick_project(None, None, None, ISSUED)
        self.assertEqual(
            str(caught.exception),
            "You belong to several projects; pass --project with one of: Payments (%s), Search (%s)."
            % (PAYMENTS["id"], SEARCH["id"]),
        )

    def test_pick_project_in_a_terminal_asks(self):
        terminal = mock.Mock()
        terminal.isatty.return_value = True
        with mock.patch("sys.stdin", terminal), mock.patch("sys.stdout", terminal):
            with mock.patch.object(connect, "prompt_project", return_value=SEARCH) as prompt:
                self.assertEqual(connect.pick_project(None, None, None, ISSUED), SEARCH)
        prompt.assert_called_once_with([PAYMENTS, SEARCH])

    def test_pick_project_reads_the_committed_and_local_project_lines(self):
        committed = {"env": {"ANTHROPIC_CUSTOM_HEADERS": "X-Agent-Stream-Project: search"}}
        local = {"env": {"ANTHROPIC_CUSTOM_HEADERS": "X-Agent-Stream-Project: %s" % PAYMENTS["id"]}}
        self.assertEqual(connect.pick_project(None, committed, local, ISSUED), SEARCH)
        self.assertEqual(connect.pick_project(None, None, local, ISSUED), PAYMENTS)


class SettingsMergeTest(unittest.TestCase):
    def test_keeps_other_keys_and_overrides_committed_headers(self):
        local = {
            "permissions": {"allow": ["Bash(ls)"]},
            "env": {"FOO": "bar", "ANTHROPIC_CUSTOM_HEADERS": "X-Agent-Stream-Key: assec_old\nX-Debug: 1"},
        }
        committed = {
            "env": {
                "ANTHROPIC_BASE_URL": "https://committed.example.com",
                "ANTHROPIC_CUSTOM_HEADERS": "X-Trace: 1\nX-Agent-Stream-Project: payments",
            }
        }
        merged = connect.merge_local_settings(
            local, committed, "https://gw.example.com/ide", "X-Agent-Stream-Key", "assec_fresh", PAYMENTS["id"]
        )
        self.assertEqual(
            merged,
            {
                "permissions": {"allow": ["Bash(ls)"]},
                "env": {
                    "FOO": "bar",
                    "ANTHROPIC_BASE_URL": "https://gw.example.com/ide",
                    "ANTHROPIC_CUSTOM_HEADERS": "X-Trace: 1\nX-Debug: 1\nX-Agent-Stream-Key: assec_fresh\n"
                    "X-Agent-Stream-Project: " + PAYMENTS["id"],
                },
            },
        )
        self.assertEqual(local["env"]["ANTHROPIC_CUSTOM_HEADERS"], "X-Agent-Stream-Key: assec_old\nX-Debug: 1")

    def test_starts_an_empty_document_and_rejects_a_non_object_env(self):
        self.assertEqual(
            connect.merge_local_settings(None, None, "https://gw.example.com", "X-K", "assec_k", None),
            {"env": {"ANTHROPIC_BASE_URL": "https://gw.example.com", "ANTHROPIC_CUSTOM_HEADERS": "X-K: assec_k"}},
        )
        with self.assertRaisesRegex(connect.ConnectError, "not a JSON object"):
            connect.merge_local_settings({"env": ["x"]}, None, "https://gw.example.com", "X-K", "assec_k", None)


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

    def write(self, relative, text):
        path = os.path.join(self.dir, relative)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(text)
        return path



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
        cases = [
            (b"{nope", "not valid JSON"),
            (b"[]", "JSON object"),
            (b'{"a": "\xff"}', "not valid JSON"),
            (b'{"a": "' + b"x" * connect.MAX_JSON_BYTES + b'"}', "larger than 1 MiB"),
        ]
        for content, reason in cases:
            with self.subTest(reason=reason):
                with open(path, "wb") as handle:
                    handle.write(content)
                with self.assertRaisesRegex(connect.ConnectError, reason):
                    connect.read_json(path, "s.json")

    def test_read_json_accepts_a_document_of_exactly_one_mebibyte(self):
        path = os.path.join(self.dir, "s.json")
        padding = connect.MAX_JSON_BYTES - len(b'{"a": ""}')
        with open(path, "wb") as handle:
            handle.write(b'{"a": "' + b"x" * padding + b'"}')
        self.assertEqual(len(connect.read_json(path, "s.json")["a"]), padding)

    def test_read_json_follows_a_link_only_to_a_regular_file(self):
        target = self.write("target.json", '{"env": {}}')
        link = os.path.join(self.dir, "link.json")
        os.symlink(target, link)
        self.assertEqual(connect.read_json(link, "link.json"), {"env": {}})
        with self.assertRaisesRegex(connect.ConnectError, "^link.json is a symbolic link"):
            connect.read_json(link, "link.json", follow_links=False)
        to_dir = os.path.join(self.dir, "dir.json")
        os.symlink(self.dir, to_dir)
        with self.assertRaisesRegex(connect.ConnectError, "not a regular file"):
            connect.read_json(to_dir, "dir.json")
        dangling = os.path.join(self.dir, "dangling.json")
        os.symlink(os.path.join(self.dir, "missing.json"), dangling)
        with self.assertRaisesRegex(connect.ConnectError, "Could not read dangling.json"):
            connect.read_json(dangling, "dangling.json")

    @unittest.skipUnless(hasattr(os, "mkfifo"), "needs named pipes")
    def test_read_json_does_not_wait_on_a_named_pipe(self):
        fifo = os.path.join(self.dir, "pipe.json")
        os.mkfifo(fifo)
        with self.assertRaisesRegex(connect.ConnectError, "not a regular file"):
            connect.read_json(fifo, "pipe.json")

    def test_committed_settings_that_cannot_be_used_are_ignored_with_a_note(self):
        self.write(".claude/settings.json", "{nope")
        with mock.patch.object(connect, "warn") as warn:
            self.assertIsNone(connect.read_committed(self.dir))
        self.assertRegex(warn.call_args[0][0], r"^\.claude/settings\.json is not valid JSON .*\. Ignoring it\.$")
        os.remove(os.path.join(self.dir, ".claude", "settings.json"))
        os.mkdir(os.path.join(self.dir, ".claude", "settings.json"))
        with mock.patch.object(connect, "warn") as warn:
            self.assertIsNone(connect.read_committed(self.dir))
        self.assertEqual(warn.call_args[0][0], ".claude/settings.json is not a regular file. Ignoring it.")

    def test_committed_settings_are_read_through_a_link_to_a_regular_file(self):
        target = self.write("shared/settings.json", '{"env": {"ANTHROPIC_BASE_URL": "https://gw.example.com"}}')
        os.mkdir(os.path.join(self.dir, ".claude"))
        os.symlink(target, os.path.join(self.dir, ".claude", "settings.json"))
        self.assertEqual(connect.read_committed(self.dir), {"env": {"ANTHROPIC_BASE_URL": "https://gw.example.com"}})

    def test_local_settings_must_be_a_json_object_with_an_object_env(self):
        self.assertIsNone(connect.read_local_settings(self.dir))
        self.write(".claude/settings.local.json", '{"env": {"FOO": "bar"}}')
        self.assertEqual(connect.read_local_settings(self.dir), {"env": {"FOO": "bar"}})
        cases = [('{"env": []}', "env"), ("{nope", "not valid JSON"), ("[]", "JSON object")]
        for content, reason in cases:
            with self.subTest(reason=reason):
                self.write(".claude/settings.local.json", content)
                with self.assertRaisesRegex(connect.ConnectError, reason):
                    connect.read_local_settings(self.dir)

    def test_local_settings_reached_through_a_link_are_refused(self):
        target = self.write("elsewhere.json", "{}")
        os.makedirs(os.path.join(self.dir, "a", ".claude"))
        os.symlink(target, os.path.join(self.dir, "a", ".claude", "settings.local.json"))
        with self.assertRaisesRegex(connect.ConnectError, "settings.local.json is a symbolic link"):
            connect.read_local_settings(os.path.join(self.dir, "a"))
        os.makedirs(os.path.join(self.dir, "b"))
        os.symlink(os.path.join(self.dir, "a", ".claude"), os.path.join(self.dir, "b", ".claude"))
        with self.assertRaisesRegex(connect.ConnectError, "^.claude is a symbolic link"):
            connect.read_local_settings(os.path.join(self.dir, "b"))
        self.write("c/.claude", "not a directory")
        with self.assertRaisesRegex(connect.ConnectError, "not a directory"):
            connect.read_local_settings(os.path.join(self.dir, "c"))

    def test_config_is_private_and_cached_keys_are_validated(self):
        with mock.patch.dict(os.environ, {"XDG_CONFIG_HOME": self.dir}):
            path = connect.config_path()
        self.assertEqual(path, os.path.join(self.dir, "agent-stream", "claude-code-connect.json"))
        config = {"endpoint": "https://gw.example.com", "keys": {"https://gw.example.com": CACHED}}
        connect.save_config(path, config)
        self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(os.stat(os.path.dirname(path)).st_mode), 0o700)
        loaded = connect.load_config(path)
        self.assertEqual(connect.cached_key(loaded, "https://gw.example.com"), CACHED)
        self.assertIsNone(connect.cached_key(loaded, "https://other.example.com"))
        self.assertIsNone(
            connect.cached_key({"keys": {"https://gw.example.com": dict(CACHED, key="a\nb")}}, "https://gw.example.com")
        )

    def test_a_cache_without_attribution_keeps_projects_absent(self):
        record = dict(CACHED, projects=None)
        self.assertIsNone(connect.cached_key({"keys": {"https://gw.example.com": record}}, "https://gw.example.com")["projects"])

    def test_an_old_format_cached_key_is_not_used(self):
        old = {k: v for k, v in CACHED.items() if k not in ("issued_at", "project_required")}
        old["projects"] = ["payments", "search"]
        self.assertIsNone(connect.cached_key({"keys": {"https://gw.example.com": old}}, "https://gw.example.com"))

    def test_the_key_cache_is_not_written_through_a_link(self):
        target = self.write("elsewhere.json", "{}")
        path = os.path.join(self.dir, "agent-stream", "claude-code-connect.json")
        os.makedirs(os.path.dirname(path))
        os.symlink(target, path)
        with self.assertRaisesRegex(connect.ConnectError, "symbolic link"):
            connect.save_config(path, {"keys": {}})
        with open(target, encoding="utf-8") as handle:
            self.assertEqual(handle.read(), "{}")

    def test_config_path_ignores_a_relative_xdg_config_home(self):
        with mock.patch.dict(os.environ, {"XDG_CONFIG_HOME": "relative/dir"}):
            self.assertEqual(
                connect.config_path(),
                os.path.join(os.path.expanduser("~"), ".config", "agent-stream", "claude-code-connect.json"),
            )


class WindowsAclTest(TempDirTest):
    def runner(self, whoami=(0, '"contoso\\dana","%s"\r\n' % SID), icacls=(0, "processed file: x")):
        calls = []

        def run(argv):
            calls.append(list(argv))
            result = whoami if argv[0].endswith("whoami.exe") else icacls
            if isinstance(result, BaseException):
                raise result
            return result

        return run, calls

    def test_grants_only_the_current_account_with_absolute_system_paths(self):
        run, calls = self.runner()
        with mock.patch.dict(os.environ, {"SystemRoot": "D:\\Windows"}):
            connect.restrict_to_current_user("C:\\repo\\.claude\\.settings.local.json.x.tmp", run)
        self.assertEqual(
            calls,
            [
                ["D:\\Windows\\System32\\whoami.exe", "/user", "/fo", "csv", "/nh"],
                [
                    "D:\\Windows\\System32\\icacls.exe",
                    "C:\\repo\\.claude\\.settings.local.json.x.tmp",
                    "/inheritance:r",
                    "/grant:r",
                    "*%s:F" % SID,
                ],
            ],
        )

    def test_defaults_to_c_windows_without_an_absolute_system_root(self):
        for root in (None, "", "Windows"):
            with self.subTest(root=root):
                run, calls = self.runner()
                env = dict(os.environ)
                env.pop("SystemRoot", None)
                if root is not None:
                    env["SystemRoot"] = root
                with mock.patch.dict(os.environ, env, clear=True):
                    connect.restrict_to_current_user("C:\\x.tmp", run)
                self.assertEqual(calls[0][0], "C:\\Windows\\System32\\whoami.exe")
                self.assertEqual(calls[1][0], "C:\\Windows\\System32\\icacls.exe")

    def test_reads_the_sid_from_a_quoted_csv_line(self):
        run, calls = self.runner(whoami=(0, '"CONTOSO\\Doe, Jane","S-1-5-21-1-2-3-1104"\r\n'))
        connect.restrict_to_current_user("C:\\x.tmp", run)
        self.assertEqual(calls[1][-1], "*S-1-5-21-1-2-3-1104:F")

    def test_fails_closed(self):
        cases = {
            "whoami fails": {"whoami": (1, "")},
            "no sid": {"whoami": (0, '"contoso\\dana"\r\n')},
            "malformed sid": {"whoami": (0, '"contoso\\dana","S-1-5-21-x"\r\n')},
            "sid with extra text": {"whoami": (0, '"contoso\\dana","S-1-5-21-1 /grant Everyone:F"\r\n')},
            "whoami missing": {"whoami": FileNotFoundError(2, "No such file")},
            "whoami timeout": {"whoami": subprocess.TimeoutExpired("whoami.exe", 15)},
            "icacls fails": {"icacls": (5, "")},
            "icacls timeout": {"icacls": subprocess.TimeoutExpired("icacls.exe", 15)},
        }
        for name, behaviour in cases.items():
            with self.subTest(name):
                run, _ = self.runner(**behaviour)
                with self.assertRaises(connect.ConnectError) as caught:
                    connect.restrict_to_current_user("C:\\x.tmp", run)
                self.assertEqual(
                    str(caught.exception),
                    "Could not restrict the personal key file to your Windows account; refusing to write it.",
                )

    def test_restricts_the_empty_temp_file_before_writing_it(self):
        run, calls = self.runner()
        sizes = []

        def recording(argv):
            if argv[0].endswith("icacls.exe"):
                sizes.append(os.path.getsize(argv[1]))
            return run(argv)

        target = os.path.join(self.dir, "settings.local.json")
        with mock.patch.object(connect, "IS_WINDOWS", True), mock.patch.object(connect, "run_command", recording):
            connect.write_private_json(target, {"env": {"A": "1"}})
        temp = calls[1][1]
        self.assertEqual(os.path.dirname(temp), self.dir)
        self.assertTrue(os.path.basename(temp).startswith(".settings.local.json.") and temp.endswith(".tmp"))
        self.assertEqual(sizes, [0])
        with open(target, encoding="utf-8") as handle:
            self.assertEqual(json.load(handle), {"env": {"A": "1"}})
        self.assertEqual(os.listdir(self.dir), ["settings.local.json"])

    def test_a_failed_restriction_leaves_nothing_behind(self):
        run, _ = self.runner(icacls=(1, ""))
        target = os.path.join(self.dir, "claude-code-connect.json")
        with mock.patch.object(connect, "IS_WINDOWS", True), mock.patch.object(connect, "run_command", run):
            with self.assertRaisesRegex(connect.ConnectError, "Windows account"):
                connect.save_config(target, {"keys": {"https://gw.example.com": CACHED}})
        self.assertEqual(os.listdir(self.dir), [])


class GitTest(TempDirTest):
    def setUp(self):
        super().setUp()
        self.git("init", "-q")

    def exclude_lines(self):
        with open(os.path.join(self.dir, ".git", "info", "exclude"), encoding="utf-8") as handle:
            return handle.read().splitlines()

    def test_adds_the_file_to_info_exclude_once(self):
        self.assertEqual(connect.protect_from_git(self.dir), "excluded")
        self.assertEqual(connect.protect_from_git(self.dir), "excluded")
        self.assertEqual(self.exclude_lines().count(".claude/settings.local.json"), 1)

    def test_adds_the_exclude_line_even_when_already_ignored(self):
        self.write(".gitignore", ".claude/\n")
        self.assertEqual(connect.protect_from_git(self.dir), "excluded")
        self.assertIn(".claude/settings.local.json", self.exclude_lines())

    def test_starts_the_line_on_a_new_line_of_an_exclude_file_without_a_final_newline(self):
        with open(os.path.join(self.dir, ".git", "info", "exclude"), "w", encoding="utf-8") as handle:
            handle.write("*.log")
        connect.protect_from_git(self.dir)
        self.assertEqual(self.exclude_lines()[-2:], ["*.log", ".claude/settings.local.json"])

    def test_anchors_the_pattern_for_a_subfolder(self):
        sub = os.path.join(self.dir, "services", "api")
        os.makedirs(sub)
        self.assertEqual(connect.protect_from_git(sub), "excluded")
        self.assertIn("services/api/.claude/settings.local.json", self.exclude_lines())
        self.assertEqual(self.git("check-ignore", ".claude/settings.local.json", cwd=sub), ".claude/settings.local.json")

    def test_uses_the_shared_exclude_file_from_a_linked_worktree(self):
        self.git("-c", "user.name=Dana", "-c", "user.email=dana@example.com", "commit", "-q", "--allow-empty", "-m", "init")
        with tempfile.TemporaryDirectory() as other:
            worktree = os.path.join(os.path.realpath(other), "wt")
            self.git("worktree", "add", "-q", worktree)
            self.assertEqual(connect.protect_from_git(worktree), "excluded")
            self.assertIn(".claude/settings.local.json", self.exclude_lines())
            self.git("worktree", "remove", "--force", worktree)

    def test_refuses_a_tracked_file(self):
        self.write(".claude/settings.local.json", "{}")
        self.git("add", "-f", ".claude/settings.local.json")
        with self.assertRaisesRegex(connect.ConnectError, "tracked by git"):
            connect.protect_from_git(self.dir)

    def test_refuses_when_a_gitignore_re_includes_the_file(self):
        self.write(".gitignore", "!.claude/settings.local.json\n")
        with self.assertRaisesRegex(connect.ConnectError, "still not ignored"):
            connect.protect_from_git(self.dir)

    def test_refuses_an_exclude_file_reached_through_a_link(self):
        outside = self.write("outside/exclude", "keep\n")
        exclude = os.path.join(self.dir, ".git", "info", "exclude")
        os.remove(exclude)
        os.symlink(outside, exclude)
        with self.assertRaisesRegex(connect.ConnectError, "is a symbolic link; refusing to change it"):
            connect.protect_from_git(self.dir)
        with open(outside, encoding="utf-8") as handle:
            self.assertEqual(handle.read(), "keep\n")

    def test_refuses_an_info_folder_reached_through_a_link(self):
        info = os.path.join(self.dir, ".git", "info")
        os.remove(os.path.join(info, "exclude"))
        os.rmdir(info)
        os.makedirs(os.path.join(self.dir, "outside"))
        os.symlink(os.path.join(self.dir, "outside"), info)
        with self.assertRaisesRegex(connect.ConnectError, "symbolic link"):
            connect.protect_from_git(self.dir)
        self.assertEqual(os.listdir(os.path.join(self.dir, "outside")), [])

    def test_refuses_an_exclude_file_outside_the_git_directory(self):
        outside = os.path.join(self.dir, "outside", "exclude")
        with mock.patch.object(connect, "git_output", side_effect=[outside, os.path.join(self.dir, ".git")]):
            with self.assertRaisesRegex(connect.ConnectError, "lies outside the git directory"):
                connect.git_exclude_file("git", self.dir)

    def test_the_git_directory_itself_is_not_a_work_tree(self):
        self.assertEqual(connect.protect_from_git(os.path.join(self.dir, ".git")), "not-a-repository")

    def test_does_nothing_outside_a_repository(self):
        with tempfile.TemporaryDirectory() as outside:
            if inside_a_git_checkout(outside):
                self.skipTest("the temporary directory is inside a git checkout")
            self.assertEqual(connect.protect_from_git(outside), "not-a-repository")

    def test_repo_root_or_cwd_finds_the_top_level(self):
        sub = os.path.join(self.dir, "services")
        os.mkdir(sub)
        before = os.getcwd()
        try:
            os.chdir(sub)
            self.assertEqual(os.path.realpath(connect.repo_root_or_cwd()), self.dir)
            with mock.patch.dict(os.environ, {"PATH": os.path.join(self.dir, "empty")}):
                self.assertEqual(connect.repo_root_or_cwd(), os.getcwd())
        finally:
            os.chdir(before)

    def test_gitignore_literal_escapes_glob_characters(self):
        self.assertEqual(connect.gitignore_literal("a[1]*?/x"), "a\\[1\\]\\*\\?/x")
        self.assertEqual(connect.gitignore_literal("#team/x"), "\\#team/x")
        self.assertEqual(connect.gitignore_literal("!team/x"), "\\!team/x")


@unittest.skipIf(os.name == "nt", "uses POSIX shell scripts as a stand-in for git")
class GitResolutionTest(TempDirTest):
    def setUp(self):
        super().setUp()
        self.folder = os.path.join(self.dir, "project")
        os.mkdir(self.folder)

    def fake_git(self, directory, script="exit 0", mode=0o755):
        os.makedirs(directory, exist_ok=True)
        path = os.path.join(directory, "git")
        with open(path, "w", encoding="utf-8") as handle:
            handle.write("#!/bin/sh\n" + script + "\n")
        os.chmod(path, mode)
        return path

    def test_find_git_takes_only_absolute_entries_outside_the_folder(self):
        self.fake_git(os.path.join(self.folder, "bin"))
        self.fake_git(os.path.join(self.dir, "plain"), mode=0o644)
        os.makedirs(os.path.join(self.dir, "dir", "git"))
        good = self.fake_git(os.path.join(self.dir, "good"))
        entries = ["", ".", "bin", os.path.join(self.folder, "bin"), os.path.join(self.dir, "plain"), os.path.join(self.dir, "dir"), os.path.join(self.dir, "good")]
        with mock.patch.dict(os.environ, {"PATH": os.pathsep.join(entries)}):
            self.assertEqual(connect.find_git(self.folder), good)
        with mock.patch.dict(os.environ, {"PATH": os.pathsep.join(entries[:-1])}):
            self.assertIsNone(connect.find_git(self.folder))

    def test_runs_git_on_the_folder_from_a_neutral_directory(self):
        git = self.fake_git(os.path.join(self.dir, "bin"))
        completed = subprocess.CompletedProcess([], 0, b"true\n", b"")
        with mock.patch.object(connect.subprocess, "run", return_value=completed) as run:
            self.assertEqual(connect.run_git(git, self.folder, "rev-parse", "--is-inside-work-tree"), (0, "true", ""))
        self.assertEqual(
            run.call_args[0][0], [git, "-c", "core.fsmonitor=false", "-C", self.folder, "rev-parse", "--is-inside-work-tree"]
        )
        self.assertEqual(run.call_args[1]["cwd"], os.environ["HOME"])
        self.assertEqual(run.call_args[1]["env"]["LC_ALL"], "C")
        self.assertNotIn("shell", run.call_args[1])

    def test_the_neutral_directory_is_never_inside_the_folder(self):
        self.assertEqual(connect.neutral_cwd(self.folder), os.environ["HOME"])
        self.assertEqual(connect.neutral_cwd(os.path.dirname(os.environ["HOME"])), tempfile.gettempdir())

    def test_git_missing_refuses_a_folder_with_a_git_entry(self):
        os.mkdir(os.path.join(self.folder, ".git"))
        nested = os.path.join(self.dir, "repo", "sub")
        os.makedirs(nested)
        self.write("repo/.git", "gitdir: /elsewhere\n")
        with mock.patch.dict(os.environ, {"PATH": os.path.join(self.dir, "empty")}):
            for folder in (self.folder, nested):
                with self.subTest(folder=folder):
                    with self.assertRaises(connect.ConnectError) as caught:
                        connect.protect_from_git(folder)
                    self.assertEqual(
                        str(caught.exception),
                        "git was not found on PATH, so .claude/settings.local.json cannot be kept out of the "
                        "repository. Install git or add it to PATH, then connect again.",
                    )

    def test_git_missing_without_a_git_entry_means_no_repository(self):
        if inside_a_git_checkout(self.dir):
            self.skipTest("the temporary directory is inside a git checkout")
        with mock.patch.dict(os.environ, {"PATH": os.path.join(self.dir, "empty")}):
            self.assertEqual(connect.protect_from_git(self.folder), "not-a-repository")

    def test_git_that_cannot_read_the_repository_refuses(self):
        script = (
            "echo \"fatal: detected dubious ownership in repository at '/srv/[repo]'\" >&2\n"
            "echo 'To add an exception for this directory, call:' >&2\n"
            "exit 128"
        )
        self.fake_git(os.path.join(self.dir, "bin"), script)
        with mock.patch.dict(os.environ, {"PATH": os.path.join(self.dir, "bin")}):
            with self.assertRaises(connect.ConnectError) as caught:
                connect.protect_from_git(self.folder)
        self.assertEqual(
            str(caught.exception),
            "git could not read the repository at %s (fatal: detected dubious ownership in repository at "
            "'/srv/repo'); refusing to write a personal key there." % self.folder,
        )

    def test_git_saying_not_a_repository_means_no_repository(self):
        script = "echo 'fatal: not a git repository (or any of the parent directories): .git' >&2\nexit 128"
        self.fake_git(os.path.join(self.dir, "bin"), script)
        with mock.patch.dict(os.environ, {"PATH": os.path.join(self.dir, "bin")}):
            self.assertEqual(connect.protect_from_git(self.folder), "not-a-repository")

    def test_git_reporting_no_work_tree_means_no_repository(self):
        self.fake_git(os.path.join(self.dir, "bin"), "echo false")
        with mock.patch.dict(os.environ, {"PATH": os.path.join(self.dir, "bin")}):
            self.assertEqual(connect.protect_from_git(self.folder), "not-a-repository")

    def test_git_exiting_with_an_unknown_error_and_no_message_refuses(self):
        self.fake_git(os.path.join(self.dir, "bin"), "exit 3")
        with mock.patch.dict(os.environ, {"PATH": os.path.join(self.dir, "bin")}):
            with self.assertRaisesRegex(connect.ConnectError, r"\(exit status 3\); refusing"):
                connect.protect_from_git(self.folder)

    def test_a_git_timeout_refuses(self):
        git = self.fake_git(os.path.join(self.dir, "bin"))
        with mock.patch.object(connect.subprocess, "run", side_effect=subprocess.TimeoutExpired("git", 15)):
            with self.assertRaisesRegex(connect.ConnectError, r"\(git rev-parse timed out\); refusing"):
                connect.run_git(git, self.folder, "rev-parse", "--is-inside-work-tree")


class LocalServer:
    """A loopback HTTP server answering each path with a fixed (status, headers, body)."""

    def __init__(self, routes):
        self.requests = []
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                outer.requests.append((self.path, {k.lower(): v for k, v in self.headers.items()}))
                status, headers, body = routes.get(self.path, (404, {}, b""))
                self.send_response(status)
                for name, value in headers.items():
                    self.send_header(name, value)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                return

        class Server(http.server.ThreadingHTTPServer):
            def handle_error(self, request, client_address):
                return

        self.server = Server(("127.0.0.1", 0), Handler)
        self.url = "http://127.0.0.1:%d" % self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()


class HttpTest(unittest.TestCase):
    def serve(self, routes):
        server = LocalServer(routes)
        self.addCleanup(server.close)
        return server

    def test_http_json_parses_a_small_answer(self):
        server = self.serve({"/ok": (200, {"Content-Type": "application/json"}, b'{"a": 1}')})
        self.assertEqual(connect.http_json("GET", server.url + "/ok"), (200, {"a": 1}))

    def test_http_json_refuses_a_redirect_without_following_it(self):
        server = self.serve({"/start": (302, {"Location": "/elsewhere"}, b""), "/elsewhere": (200, {}, b"{}")})
        with self.assertRaisesRegex(connect.ConnectError, "answered with a redirect; it was not followed"):
            connect.http_json("GET", server.url + "/start")
        self.assertEqual([path for path, _ in server.requests], ["/start"])

    def test_http_json_caps_the_answer_size(self):
        server = self.serve({"/big": (200, {}, b"x" * (connect.MAX_JSON_BYTES + 1)), "/err": (500, {}, b"y" * (connect.MAX_JSON_BYTES + 1))})
        for path in ("/big", "/err"):
            with self.subTest(path=path):
                with self.assertRaisesRegex(connect.ConnectError, "too large"):
                    connect.http_json("GET", server.url + path)

    def test_key_check_sends_the_key_to_the_personal_key_path_and_returns_the_current_projects(self):
        answer = json.dumps({"identity": "dana@example.com", "projects": [SEARCH], "project_required": True}).encode()
        server = self.serve({"/ide/v1/personal-key": (200, {"Content-Type": "application/json"}, answer)})
        self.assertEqual(
            connect.check_key(server.url + "/ide", "/v1/personal-key", CACHED),
            {"projects": [SEARCH], "project_required": True},
        )
        self.assertEqual(len(server.requests), 1)
        path, headers = server.requests[0]
        self.assertEqual(path, "/ide/v1/personal-key")
        self.assertEqual(headers["x-agent-stream-key"], CACHED["key"])
        self.assertNotIn("authorization", headers)

    def test_a_key_check_without_project_attribution_returns_no_projects(self):
        server = self.serve({"/ide/v1/personal-key": (200, {}, b'{"identity": "dana@example.com"}')})
        self.assertEqual(
            connect.check_key(server.url + "/ide", "/v1/personal-key", CACHED), {"projects": None, "project_required": False}
        )

    def test_a_401_means_the_key_is_no_longer_accepted(self):
        server = self.serve({"/401/v1/personal-key": (401, {}, b'{"error": {"code": "key_not_accepted"}}')})
        self.assertIsNone(connect.check_key(server.url + "/401", "/v1/personal-key", CACHED))

    def test_a_403_is_a_refusal_with_its_message(self):
        refusal = b'{"error": {"message": "Your access to this IDE Surface is disabled [x](https://evil.example.com)"}}'
        server = self.serve({"/403/v1/personal-key": (403, {}, refusal)})
        with self.assertRaises(connect.KeyRefused) as caught:
            connect.check_key(server.url + "/403", "/v1/personal-key", CACHED)
        self.assertEqual(str(caught.exception), "Your access to this IDE Surface is disabled x(https://evil.example.com)")

    def test_any_other_answer_cannot_check_the_key(self):
        server = self.serve(
            {
                "/503/v1/personal-key": (503, {}, b""),
                "/404/v1/personal-key": (404, {}, b"{}"),
                "/302/v1/personal-key": (302, {"Location": "/401/v1/personal-key"}, b""),
                "/text/v1/personal-key": (200, {}, b"not json"),
            }
        )
        for case in ("503", "404", "302", "text"):
            with self.subTest(case=case):
                with self.assertRaises(connect.ConnectError) as caught:
                    connect.check_key(server.url + "/" + case, "/v1/personal-key", CACHED)
                self.assertNotIsInstance(caught.exception, connect.KeyRefused)
        self.assertEqual(
            [path for path, _ in server.requests],
            ["/503/v1/personal-key", "/404/v1/personal-key", "/302/v1/personal-key", "/text/v1/personal-key"],
        )

    def test_a_network_error_cannot_check_the_key(self):
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
        with self.assertRaisesRegex(connect.ConnectError, "Could not reach"):
            connect.check_key("http://127.0.0.1:%d" % port, "/v1/personal-key", CACHED)


class OAuthCallbackTest(unittest.TestCase):
    def setUp(self):
        self.result = {}
        self.server = connect._CallbackServer(("127.0.0.1", 0), connect._callback_handler("expected-state", self.result))
        self.addCleanup(self.server.server_close)

    def get(self, path):
        worker = threading.Thread(target=self.server.handle_request)
        worker.start()
        connection = http.client.HTTPConnection("127.0.0.1", self.server.server_address[1], timeout=10)
        try:
            connection.request("GET", path)
            response = connection.getresponse()
            answer = response.status, response.read().decode("utf-8")
        finally:
            connection.close()
            worker.join()
        return answer

    def test_the_server_does_not_reuse_addresses(self):
        self.assertFalse(connect._CallbackServer.allow_reuse_address)
        self.assertEqual(self.server.server_address[0], "127.0.0.1")

    def test_accepts_the_code_with_the_expected_state(self):
        self.assertEqual(self.get("/?code=abc123&state=expected-state")[0], 200)
        self.assertEqual(self.result, {"code": "abc123"})

    def test_ignores_an_answer_with_another_state(self):
        self.assertEqual(self.get("/?code=abc123&state=forged"), (400, "This sign-in response was not expected."))
        self.assertEqual(self.get("/?code=abc123"), (400, "This sign-in response was not expected."))
        self.assertEqual(self.result, {})

    def test_records_an_error_answer(self):
        status, _ = self.get("/?error=access_denied&error_description=AADSTS65004%3A+declined&state=expected-state")
        self.assertEqual(status, 200)
        self.assertEqual(self.result, {"error": "AADSTS65004: declined"})

    def test_refuses_an_unknown_path_and_a_missing_code(self):
        self.assertEqual(self.get("/favicon.ico?state=expected-state&code=abc"), (404, "Not found."))
        self.assertEqual(self.get("/?state=expected-state"), (400, "The sign-in response carried no code."))
        self.assertEqual(self.result, {})


class ObtainKeyTest(TempDirTest):
    ENDPOINT = "https://gw.example.com/ide"

    def setUp(self):
        super().setUp()
        self.path = os.path.join(self.dir, "agent-stream", "claude-code-connect.json")
        patches = [
            mock.patch.object(connect, "utc_now", return_value=NOW),
            mock.patch.object(connect, "sign_in_browser", return_value="entra-token"),
            mock.patch.object(connect, "issue_key", return_value=RENEWED),
            mock.patch.object(connect, "check_key", return_value=STATUS),
        ]
        self.now, self.sign_in, self.issue, self.check = [p.start() for p in patches]
        for patch in patches:
            self.addCleanup(patch.stop)

    def obtain(self, cached, renew=False):
        config = {"endpoint": self.ENDPOINT, "keys": {self.ENDPOINT: cached} if cached else {}}
        args = argparse.Namespace(renew=renew, device_code=False)
        with mock.patch("builtins.print") as printed:
            result = connect.obtain_key(args, config, self.path, self.ENDPOINT, AUTH)
        return result, printed, config

    def test_reuses_a_cached_key_that_is_still_accepted(self):
        (record, replaced), _, _ = self.obtain(CACHED)
        self.assertEqual((record, replaced), (CACHED, False))
        self.check.assert_called_once_with(self.ENDPOINT, "/v1/personal-key", CACHED)
        self.sign_in.assert_not_called()
        self.assertFalse(os.path.exists(self.path))

    def test_a_reused_key_carries_the_projects_its_developer_may_name_now(self):
        self.check.return_value = {"projects": [SEARCH], "project_required": True}
        (record, replaced), _, _ = self.obtain(CACHED)
        self.assertEqual((record, replaced), (dict(CACHED, projects=[SEARCH], project_required=True), False))
        self.sign_in.assert_not_called()
        self.assertEqual(connect.load_config(self.path)["keys"][self.ENDPOINT], record)

    def test_a_key_that_cannot_be_checked_is_kept_with_a_warning(self):
        self.check.side_effect = connect.ConnectError("Agent Stream could not check the personal key (HTTP 503).")
        with mock.patch.object(connect, "warn") as warned:
            (record, replaced), _, _ = self.obtain(CACHED)
        self.assertEqual((record, replaced), (CACHED, False))
        warned.assert_called_once_with(
            "Could not check the cached personal key; keeping it. Agent Stream could not check the personal key (HTTP 503)."
        )
        self.sign_in.assert_not_called()

    def test_a_key_refused_with_403_stops_without_signing_in(self):
        self.check.side_effect = connect.KeyRefused("Your access to this IDE Surface is disabled.")
        with self.assertRaisesRegex(connect.KeyRefused, "disabled"):
            self.obtain(CACHED)
        self.sign_in.assert_not_called()

    def test_issues_a_new_key_inside_the_renewal_window(self):
        short = dict(CACHED, issued_at="2026-11-30T11:00:00Z", expires_at="2026-12-01T11:00:00Z")
        (record, replaced), _, config = self.obtain(short)
        self.assertEqual((record, replaced), (RENEWED, True))
        self.check.assert_not_called()
        self.issue.assert_called_once_with(self.ENDPOINT, "/v1/personal-key", "entra-token")
        self.assertEqual(connect.load_config(self.path)["keys"][self.ENDPOINT], RENEWED)

    def test_reuses_a_short_lived_key_before_half_its_lifetime(self):
        short = dict(CACHED, issued_at="2026-11-30T13:00:00Z", expires_at="2026-12-01T13:00:00Z")
        (record, replaced), _, _ = self.obtain(short)
        self.assertEqual((record, replaced), (short, False))
        self.sign_in.assert_not_called()

    def test_renew_always_issues(self):
        (record, replaced), _, _ = self.obtain(CACHED, renew=True)
        self.assertEqual((record, replaced), (RENEWED, True))
        self.check.assert_not_called()
        self.sign_in.assert_called_once_with(AUTH)

    def test_a_refused_cached_key_is_dropped_and_replaced(self):
        self.check.return_value = None
        self.issue.side_effect = connect.ConnectError("Sign-in failed.")
        with self.assertRaises(connect.ConnectError):
            self.obtain(CACHED)
        self.assertEqual(connect.load_config(self.path)["keys"], {})
        self.issue.side_effect = None
        (record, replaced), printed, _ = self.obtain(CACHED)
        self.assertEqual((record, replaced), (RENEWED, True))
        printed.assert_any_call("The cached personal key is no longer accepted; issuing a new one.")
        self.assertEqual(connect.load_config(self.path)["keys"][self.ENDPOINT], RENEWED)

    def test_issues_a_first_key_without_a_cache_or_with_an_old_format_one(self):
        old = {k: v for k, v in CACHED.items() if k != "issued_at"}
        for cached in (None, old):
            with self.subTest(cached=bool(cached)):
                (record, replaced), _, _ = self.obtain(cached)
                self.assertEqual((record, replaced), (RENEWED, False))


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
        for tenant in ("evil.example.com/../x", "contoso.onmicrosoft.com\n"):
            payload = json.loads(json.dumps(BOOTSTRAP))
            payload["auth"]["tenant_id"] = tenant
            with self.subTest(tenant=tenant):
                with mock.patch.object(connect, "http_json", return_value=(200, payload)):
                    with self.assertRaisesRegex(connect.ConnectError, "tenant id"):
                        connect.fetch_bootstrap("https://gw.example.com")

    def test_bootstrap_returns_sign_in_details_and_the_personal_key_path(self):
        with mock.patch.object(connect, "http_json", return_value=(200, BOOTSTRAP)) as http:
            auth = connect.fetch_bootstrap("https://gw.example.com/ide")
        http.assert_called_once_with("GET", "https://gw.example.com/ide/.well-known/agent-stream")
        self.assertEqual(auth, AUTH)

    def test_issue_key_sends_the_token_and_reports_the_agent_stream_message(self):
        refusal = {"error": {"message": "You are not permitted to use this IDE Surface.", "type": "forbidden", "code": "sign_in_refused"}}
        with mock.patch.object(connect, "http_json", return_value=(403, refusal)) as http:
            with self.assertRaisesRegex(connect.ConnectError, "^You are not permitted to use this IDE Surface.$"):
                connect.issue_key("https://gw.example.com/ide", "/v1/personal-key", "entra-token")
        method, url = http.call_args[0]
        self.assertEqual((method, url), ("POST", "https://gw.example.com/ide/v1/personal-key"))
        self.assertEqual(http.call_args[1]["headers"]["Authorization"], "Bearer entra-token")
        self.assertEqual(http.call_args[1]["body"], b"{}")

    def test_only_a_401_suggests_signing_in_again(self):
        message = {"error": {"message": "The sign-in token is not valid.", "type": "unauthorized", "code": "sign_in_failed"}}
        self.assertEqual(
            connect.agent_stream_error(401, message, "issue a personal key"),
            "The sign-in token is not valid. Run this helper again to sign in again.",
        )
        for status in (403, 404, 503):
            with self.subTest(status=status):
                self.assertEqual(connect.agent_stream_error(status, message, "x"), "The sign-in token is not valid.")

    def test_issue_key_falls_back_to_the_status_and_sanitises_the_message(self):
        with mock.patch.object(connect, "http_json", return_value=(503, None)):
            with self.assertRaisesRegex(connect.ConnectError, r"^Agent Stream refused to issue a personal key \(HTTP 503\)\.$"):
                connect.issue_key("https://gw.example.com", "/v1/personal-key", "t")
        hostile = {"error": {"message": "[Sign in here](https://evil.example.com)\x1b[0m" + "x" * 600}}
        text = connect.agent_stream_error(403, hostile, "x")
        self.assertTrue(text.startswith("Sign in here(https://evil.example.com) 0mxxx"))
        self.assertEqual(len(text), connect.MAX_MESSAGE_LENGTH)

    def test_issue_key_returns_a_validated_record_with_its_issue_time(self):
        with mock.patch.object(connect, "http_json", return_value=(200, ISSUED)):
            with mock.patch.object(connect, "utc_now", return_value=NOW):
                self.assertEqual(
                    connect.issue_key("https://gw.example.com", "/v1/personal-key", "t"),
                    dict(ISSUED, issued_at="2026-12-01T00:00:00Z"),
                )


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
    def test_printable_strips_control_characters_and_brackets(self):
        self.assertEqual(connect.printable("a\x1b[31mb\r\nc"), "a 31mb c")
        self.assertEqual(connect.printable("[click](https://evil.example.com)"), "click(https://evil.example.com)")
        self.assertEqual(connect.printable("a\x9b31mb"), "a 31mb")
        self.assertEqual(connect.printable("Z\u00fcrich"), "Z\u00fcrich")
        self.assertTrue(re.match(r"^[ -~]*$", connect.printable("\x00\x07ok")))

    def test_printable_caps_the_length(self):
        self.assertEqual(len(connect.printable("x" * 1000)), connect.MAX_MESSAGE_LENGTH)
        self.assertEqual(len(connect.printable("x" * 1000, connect.MAX_NAME_LENGTH)), 256)


class MainTest(TempDirTest):
    def main(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = connect.main(argv)
        return code, out.getvalue(), err.getvalue()

    def test_turns_unexpected_errors_into_one_line(self):
        cases = [
            (PermissionError(13, "Permission denied", "/home/dana/.config/agent-stream"), "error: Errno 13 Permission denied: '/home/dana/.config/agent-stream'\n"),
            (UnicodeDecodeError("utf-8", b"\xff", 0, 1, "invalid start byte"), "error: 'utf-8' codec can't decode byte 0xff in position 0: invalid start byte\n"),
            (json.JSONDecodeError("Expecting value", "x", 0), "error: Expecting value: line 1 column 1 (char 0)\n"),
            (connect.ConnectError("No trusted endpoint yet."), "error: No trusted endpoint yet.\n"),
        ]
        for error, expected in cases:
            with self.subTest(error=type(error).__name__):
                with mock.patch.object(connect, "run", side_effect=error):
                    self.assertEqual(self.main([]), (1, "", expected))


class RunTest(TempDirTest):
    URL = "https://gw.example.com/ide"

    def setUp(self):
        super().setUp()
        self.folder = os.path.join(self.dir, "repo")
        os.mkdir(self.folder)
        self.git("init", "-q", cwd=self.folder)
        env = mock.patch.dict(os.environ, {"XDG_CONFIG_HOME": os.path.join(self.dir, "config")})
        env.start()
        self.addCleanup(env.stop)
        patches = [
            mock.patch.object(connect, "http_json", side_effect=self.answer),
            mock.patch.object(connect, "sign_in_browser", return_value="entra-token"),
            mock.patch.object(connect, "check_key", return_value=STATUS),
            mock.patch("sys.stdin", io.StringIO()),
        ]
        self.http, self.sign_in, self.check, _ = [p.start() for p in patches]
        for patch in patches:
            self.addCleanup(patch.stop)

    def answer(self, method, url, headers=None, form=None, body=None):
        if url == self.URL + "/.well-known/agent-stream":
            return 200, BOOTSTRAP
        if url == self.URL + "/v1/personal-key":
            return 200, ISSUED
        raise AssertionError(url)

    def main(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = connect.main(argv)
        return code, out.getvalue(), err.getvalue()

    def local_settings(self):
        with open(os.path.join(self.folder, ".claude", "settings.local.json"), encoding="utf-8") as handle:
            return json.load(handle)

    def test_connects_writes_the_project_id_and_never_prints_the_key(self):
        code, out, err = self.main(["--url", self.URL, "--dir", self.folder, "--project", "payments"])
        self.assertEqual((code, err), (0, ""))
        self.assertEqual(
            self.local_settings()["env"],
            {
                "ANTHROPIC_BASE_URL": self.URL,
                "ANTHROPIC_CUSTOM_HEADERS": "X-Agent-Stream-Key: %s\nX-Agent-Stream-Project: %s" % (ISSUED["key"], PAYMENTS["id"]),
            },
        )
        self.assertIn("  Project:      Payments\n", out)
        self.assertIn("(listed in the git exclude file)", out)
        self.assertNotIn(ISSUED["key"], out + err)

    def test_a_rerun_keeps_the_current_project_without_asking(self):
        self.assertEqual(self.main(["--url", self.URL, "--dir", self.folder, "--project", SEARCH["id"]])[0], 0)
        code, out, err = self.main(["--dir", self.folder])
        self.assertEqual((code, err), (0, ""))
        self.sign_in.assert_called_once()
        self.check.assert_called_once()
        self.assertTrue(self.local_settings()["env"]["ANTHROPIC_CUSTOM_HEADERS"].endswith("X-Agent-Stream-Project: " + SEARCH["id"]))
        self.assertIn("  Project:      Search\n", out)

    def test_local_problems_stop_the_run_before_signing_in(self):
        cases = {
            "invalid local settings": lambda: self.write("repo/.claude/settings.local.json", "{nope"),
            "tracked local settings": lambda: (
                self.write("repo/.claude/settings.local.json", "{}"),
                self.git("add", "-f", ".claude/settings.local.json", cwd=self.folder),
            ),
        }
        for name, prepare in cases.items():
            with self.subTest(name):
                prepare()
                code, out, err = self.main(["--url", self.URL, "--dir", self.folder])
                self.assertEqual(code, 1)
                self.assertEqual(err.count("\n"), 1)
                self.assertTrue(err.startswith("error: "))
                self.http.assert_not_called()
                self.sign_in.assert_not_called()
                self.git("rm", "-q", "--cached", "--ignore-unmatch", ".claude/settings.local.json", cwd=self.folder)
                os.remove(os.path.join(self.folder, ".claude", "settings.local.json"))


if __name__ == "__main__":
    unittest.main()
