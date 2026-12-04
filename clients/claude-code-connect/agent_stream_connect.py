#!/usr/bin/env python3
"""Connect Claude Code in a folder to an Agent Stream IDE Surface.

Signs the developer in with Microsoft Entra ID, asks the IDE Surface for a
personal key, and writes the endpoint, the key and the project into the
folder's .claude/settings.local.json so Claude Code sends them on every request.

Standard library only; runs on Python 3.9 or later.
"""

import argparse
import base64
import datetime
import hashlib
import hmac
import http.client
import http.server
import ipaddress
import json
import os
import re
import secrets
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import webbrowser
from typing import Any, Callable, Dict, List, Optional, Tuple

PROJECT_HEADER = "X-Agent-Stream-Project"
CUSTOM_HEADERS_VAR = "ANTHROPIC_CUSTOM_HEADERS"
BASE_URL_VAR = "ANTHROPIC_BASE_URL"
LOCAL_SETTINGS_PATH = ".claude/settings.local.json"
COMMITTED_SETTINGS_PATH = ".claude/settings.json"
BOOTSTRAP_PATH = "/.well-known/agent-stream"
AUTHORITY = "https://login.microsoftonline.com/{tenant}/oauth2/v2.0/"
DEVICE_CODE_GRANT = "urn:ietf:params:oauth:grant-type:device_code"

RENEW_WITHIN = datetime.timedelta(days=7)
HTTP_TIMEOUT_SECONDS = 30
GIT_TIMEOUT_SECONDS = 15
SIGN_IN_TIMEOUT_SECONDS = 300
MAX_RESPONSE_BYTES = 1024 * 1024
MAX_PROJECT_LENGTH = 256
MAX_KEY_LENGTH = 4096
MAX_MESSAGE_LENGTH = 500

LOOPBACK_HOSTS = ("localhost", "127.0.0.1", "::1")
HEADER_NAME = re.compile(r"^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")
KEY_VALUE = re.compile(r"^[\x21-\x7e]+$")
PROJECT_NAME = re.compile(r"^[\x20-\x7e]+$")
TENANT_ID = re.compile(r"^[A-Za-z0-9.-]+$")
CLIENT_ID = re.compile(r"^[A-Za-z0-9.-]+$")
HOST_NAME = re.compile(r"^[A-Za-z0-9.-]+$")
RFC3339 = re.compile(
    r"^(\d{4})-(\d{2})-(\d{2})[Tt ](\d{2}):(\d{2}):(\d{2})(\.\d+)?([Zz]|[+-]\d{2}:\d{2})$"
)


class ConnectError(Exception):
    """A failure to report to the developer, without a traceback."""


def printable(text: Any) -> str:
    cleaned = re.sub(r"[\x00-\x1f\x7f]+", " ", str(text)).strip()
    return cleaned[:MAX_MESSAGE_LENGTH]


def validate_endpoint(raw: str) -> str:
    """Return the endpoint without trailing slashes, or raise ConnectError.

    Only https is accepted, apart from plain http to a loopback host for local
    testing. Embedded credentials, queries and fragments are refused.
    """
    value = (raw or "").strip()
    if not value:
        raise ConnectError("The endpoint URL must not be empty.")
    if not value.isascii() or re.search(r"[\x00-\x20\x7f\\]", value):
        raise ConnectError("The endpoint URL must be plain ASCII without spaces or backslashes.")
    parts = urllib.parse.urlsplit(value)
    scheme = parts.scheme.lower()
    if "@" in parts.netloc:
        raise ConnectError("The endpoint URL must not embed credentials.")
    if "?" in value or "#" in value:
        raise ConnectError("The endpoint URL must not carry a query or fragment.")
    host = parts.hostname or ""
    if not host:
        raise ConnectError("The endpoint URL must name a host.")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        if not HOST_NAME.match(host):
            raise ConnectError("The endpoint URL host is not a valid host name.")
    try:
        parts.port
    except ValueError:
        raise ConnectError("The endpoint URL port is not valid.")
    if scheme == "http" and host.lower() not in LOOPBACK_HOSTS:
        raise ConnectError("The endpoint must use https (plain http is allowed for localhost only).")
    if scheme not in ("https", "http"):
        raise ConnectError("The endpoint must be an https URL.")
    if any(segment in (".", "..") for segment in _decoded(parts.path).split("/")):
        raise ConnectError("The endpoint URL path must not contain . or .. segments.")
    return value.rstrip("/")


def _decoded(path: str) -> str:
    current = path
    for _ in range(4):
        decoded = urllib.parse.unquote(current)
        if decoded == current:
            break
        current = decoded
    return current


def endpoint_url(endpoint: str, path: Any) -> str:
    """Join a path from the bootstrap onto the trusted endpoint, keeping it under that endpoint."""
    if not isinstance(path, str) or not path.strip():
        raise ConnectError("The IDE Surface published an empty path.")
    path = path.strip()
    if re.match(r"^[A-Za-z][A-Za-z0-9+.-]*:", path) or path.startswith("//"):
        raise ConnectError("The IDE Surface published an absolute URL where a path was expected.")
    decoded = _decoded(path)
    if any(ch in decoded for ch in ("\x00", "?", "#", "\\")) or re.search(r"[\x00-\x20\x7f]", decoded):
        raise ConnectError("The IDE Surface published a path with a query, fragment or control character.")
    if any(segment in (".", "..") for segment in decoded.split("/")):
        raise ConnectError("The IDE Surface published a path that leaves the endpoint.")
    return endpoint + (path if path.startswith("/") else "/" + path)


def parse_rfc3339(value: Any) -> Optional[datetime.datetime]:
    if not isinstance(value, str):
        return None
    match = RFC3339.match(value)
    if not match:
        return None
    year, month, day, hour, minute, second = (int(match.group(i)) for i in range(1, 7))
    fraction = match.group(7)
    micro = int((fraction[1:] + "000000")[:6]) if fraction else 0
    zone = match.group(8)
    if zone in ("Z", "z"):
        offset = datetime.timedelta(0)
    else:
        sign = 1 if zone[0] == "+" else -1
        offset = sign * datetime.timedelta(hours=int(zone[1:3]), minutes=int(zone[4:6]))
    try:
        return datetime.datetime(
            year, month, day, hour, minute, second, micro, tzinfo=datetime.timezone(offset)
        )
    except ValueError:
        return None


def utc_now() -> datetime.datetime:
    return datetime.datetime.now(datetime.timezone.utc)


def needs_renewal(expires_at: Any, now: Optional[datetime.datetime] = None) -> bool:
    """True when the key expires within seven days, or its expiry cannot be read."""
    expiry = parse_rfc3339(expires_at)
    return expiry is None or expiry - (now or utc_now()) <= RENEW_WITHIN


def normalize_project(raw: Any) -> Optional[str]:
    if not isinstance(raw, str):
        return None
    name = raw.strip()
    if not name or len(name) > MAX_PROJECT_LENGTH or not PROJECT_NAME.match(name):
        return None
    return name


def parse_key_record(payload: Any) -> Dict[str, Any]:
    """Validate a personal-key document, from the gateway or from the cache."""
    if not isinstance(payload, dict):
        raise ConnectError("The personal key response is not a JSON object.")
    key = payload.get("key")
    header = payload.get("header")
    expires_at = payload.get("expires_at")
    if not isinstance(key, str) or len(key) > MAX_KEY_LENGTH or not KEY_VALUE.match(key):
        raise ConnectError("The personal key response carries no usable key.")
    if not isinstance(header, str) or not HEADER_NAME.match(header):
        raise ConnectError("The personal key response names no valid request header.")
    if header.lower() == PROJECT_HEADER.lower():
        raise ConnectError("The personal key response names %s as its header." % PROJECT_HEADER)
    if parse_rfc3339(expires_at) is None:
        raise ConnectError("The personal key response carries no valid expiry.")
    projects = payload.get("projects")
    names = [normalize_project(p) for p in projects] if isinstance(projects, list) else []
    key_id = payload.get("key_id")
    identity = payload.get("identity")
    return {
        "key": key,
        "key_id": key_id if isinstance(key_id, str) else "",
        "header": header,
        "identity": identity if isinstance(identity, str) else "",
        "expires_at": expires_at,
        "projects": [name for name in names if name is not None],
    }


def header_lines(value: Any) -> List[str]:
    if not isinstance(value, str):
        return []
    lines = [line[:-1] if line.endswith("\r") else line for line in value.split("\n")]
    return [line for line in lines if line.strip()]


def _line_name(line: str) -> Optional[str]:
    colon = line.find(":")
    return line[:colon].strip().lower() if colon > 0 else None


def merge_custom_headers(committed: Any, key_header: str, key: str, project: Optional[str]) -> str:
    """The committed header lines without key or project lines, then the key line and project line."""
    replaced = {key_header.lower(), PROJECT_HEADER.lower()}
    kept = [line for line in header_lines(committed) if _line_name(line) not in replaced]
    kept.append("%s: %s" % (key_header, key))
    if project:
        kept.append("%s: %s" % (PROJECT_HEADER, project))
    return "\n".join(kept)


def _env(settings: Any) -> Dict[str, Any]:
    if isinstance(settings, dict) and isinstance(settings.get("env"), dict):
        return settings["env"]
    return {}


def custom_header_value(settings: Any, name: str) -> Optional[str]:
    wanted = name.lower()
    for line in header_lines(_env(settings).get(CUSTOM_HEADERS_VAR)):
        if _line_name(line) == wanted:
            value = line[line.find(":") + 1 :].strip()
            return value or None
    return None


def project_from_settings(settings: Any) -> Optional[str]:
    return custom_header_value(settings, PROJECT_HEADER)


def base_url_from_settings(settings: Any) -> Optional[str]:
    value = _env(settings).get(BASE_URL_VAR)
    return value.strip() if isinstance(value, str) and value.strip() else None


def same_base_url(a: str, b: str) -> bool:
    return a.strip().rstrip("/") == b.strip().rstrip("/")


def is_listed(project: str, projects: List[str]) -> bool:
    wanted = project.lower()
    return any(p.lower() == wanted for p in projects)


def choose_project(
    explicit: Optional[str], declared: Optional[str], projects: List[str]
) -> Tuple[Optional[str], bool]:
    """Return (project, must_ask).

    An explicit choice wins, then the project the committed settings declare,
    then the caller's only project. With several projects and nothing chosen
    the caller must be asked; with none, no project is sent.
    """
    chosen = explicit if explicit is not None else declared
    if chosen is not None:
        project = normalize_project(chosen)
        if project is None:
            raise ConnectError(
                "A project name must be visible ASCII text of at most %d characters." % MAX_PROJECT_LENGTH
            )
        return project, False
    if len(projects) == 1:
        return projects[0], False
    return None, len(projects) > 1


def merge_local_settings(
    local: Any, committed: Any, base_url: str, key_header: str, key: str, project: Optional[str]
) -> Dict[str, Any]:
    """Merge the gateway settings into settings.local.json, keeping every other key and variable."""
    merged = dict(local) if isinstance(local, dict) else {}
    env = merged.get("env", {})
    if not isinstance(env, dict):
        raise ConnectError('The "env" entry in %s is not a JSON object.' % LOCAL_SETTINGS_PATH)
    env = dict(env)
    env[BASE_URL_VAR] = base_url
    env[CUSTOM_HEADERS_VAR] = merge_custom_headers(
        _env(committed).get(CUSTOM_HEADERS_VAR), key_header, key, project
    )
    merged["env"] = env
    return merged


def pkce_pair() -> Tuple[str, str]:
    verifier = secrets.token_urlsafe(64)
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
    return verifier, challenge


def config_path() -> str:
    base = os.environ.get("XDG_CONFIG_HOME", "")
    if not base or not os.path.isabs(base):
        base = os.path.join(os.path.expanduser("~"), ".config")
    return os.path.join(base, "agent-stream", "claude-code-connect.json")


def read_json(path: str, label: str) -> Optional[Dict[str, Any]]:
    try:
        with open(path, "r", encoding="utf-8") as handle:
            text = handle.read()
    except FileNotFoundError:
        return None
    except OSError as error:
        raise ConnectError("Could not read %s (%s)." % (label, error.strerror or error))
    try:
        data = json.loads(text)
    except ValueError as error:
        raise ConnectError("%s is not valid JSON (%s)." % (label, error))
    if not isinstance(data, dict):
        raise ConnectError("%s does not hold a JSON object." % label)
    return data


def write_private_json(path: str, data: Dict[str, Any]) -> None:
    """Write JSON atomically to an owner-only (0600) file."""
    directory = os.path.dirname(path)
    fd, temp = tempfile.mkstemp(dir=directory, prefix="." + os.path.basename(path) + ".", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(data, handle, indent=2)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(temp, 0o600)
        os.replace(temp, path)
    except BaseException:
        try:
            os.unlink(temp)
        except OSError:
            pass
        raise


def load_config(path: str) -> Dict[str, Any]:
    return read_json(path, path) or {}


def save_config(path: str, config: Dict[str, Any]) -> None:
    directory = os.path.dirname(path)
    os.makedirs(directory, mode=0o700, exist_ok=True)
    os.chmod(directory, 0o700)
    write_private_json(path, config)


def cached_key(config: Dict[str, Any], endpoint: str) -> Optional[Dict[str, Any]]:
    keys = config.get("keys")
    record = keys.get(endpoint) if isinstance(keys, dict) else None
    if record is None:
        return None
    try:
        return parse_key_record(record)
    except ConnectError:
        return None


def write_local_settings(folder: str, settings: Dict[str, Any]) -> str:
    claude_dir = os.path.join(folder, ".claude")
    if os.path.islink(claude_dir):
        raise ConnectError(".claude is a symbolic link; refusing to write a personal key through it.")
    if os.path.exists(claude_dir) and not os.path.isdir(claude_dir):
        raise ConnectError(".claude exists and is not a directory.")
    os.makedirs(claude_dir, exist_ok=True)
    target = os.path.join(folder, *LOCAL_SETTINGS_PATH.split("/"))
    if os.path.islink(target):
        raise ConnectError("%s is a symbolic link; refusing to replace it." % LOCAL_SETTINGS_PATH)
    write_private_json(target, settings)
    return target


def run_git(folder: str, *args: str) -> Optional[Tuple[int, str]]:
    """Run git without a shell; None when git is not installed."""
    try:
        proc = subprocess.run(
            ["git", "-c", "core.fsmonitor=false"] + list(args),
            cwd=folder,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=GIT_TIMEOUT_SECONDS,
            check=False,
        )
    except FileNotFoundError:
        return None
    except subprocess.TimeoutExpired:
        raise ConnectError("git %s timed out." % args[0])
    return proc.returncode, proc.stdout.decode("utf-8", "replace").strip()


def repo_root_or_cwd() -> str:
    cwd = os.getcwd()
    result = run_git(cwd, "rev-parse", "--show-toplevel")
    return result[1] if result and result[0] == 0 and result[1] else cwd


def gitignore_literal(relative: str) -> str:
    escaped = re.sub(r"([\\*?\[\]])", r"\\\1", relative)
    return "\\" + escaped if escaped[:1] in ("#", "!") else escaped


def _is_ignored(folder: str) -> bool:
    result = run_git(folder, "check-ignore", "-q", "--", LOCAL_SETTINGS_PATH)
    if result is None or result[0] not in (0, 1):
        raise ConnectError("Could not ask git whether %s is ignored." % LOCAL_SETTINGS_PATH)
    return result[0] == 0


def protect_from_git(folder: str) -> str:
    """Keep the settings file out of git: refuse a tracked file, add it to info/exclude otherwise."""
    inside = run_git(folder, "rev-parse", "--is-inside-work-tree")
    if inside is None or inside[0] != 0 or inside[1] != "true":
        return "not-a-repository"
    tracked = run_git(folder, "ls-files", "--error-unmatch", "--", LOCAL_SETTINGS_PATH)
    if tracked is not None and tracked[0] == 0:
        raise ConnectError(
            "%s is tracked by git, so a personal key written there could be committed. "
            "Stop tracking it first: git rm --cached %s" % (LOCAL_SETTINGS_PATH, LOCAL_SETTINGS_PATH)
        )
    if _is_ignored(folder):
        return "already-ignored"
    exclude = run_git(folder, "rev-parse", "--git-path", "info/exclude")
    prefix = run_git(folder, "rev-parse", "--show-prefix")
    if not exclude or exclude[0] != 0 or not exclude[1] or not prefix or prefix[0] != 0:
        raise ConnectError("Could not locate the git exclude file for this folder.")
    exclude_file = os.path.normpath(os.path.join(folder, exclude[1]))
    pattern = gitignore_literal(prefix[1] + LOCAL_SETTINGS_PATH)
    try:
        with open(exclude_file, "r", encoding="utf-8") as handle:
            existing = handle.read()
    except FileNotFoundError:
        existing = ""
    if pattern not in (line.strip() for line in existing.splitlines()):
        os.makedirs(os.path.dirname(exclude_file), exist_ok=True)
        separator = "\n" if existing and not existing.endswith("\n") else ""
        with open(exclude_file, "a", encoding="utf-8") as handle:
            handle.write(separator + pattern + "\n")
    if not _is_ignored(folder):
        raise ConnectError(
            "%s is still not ignored by git (a .gitignore rule re-includes it); "
            "refusing to write a personal key there." % LOCAL_SETTINGS_PATH
        )
    return "excluded"


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


_OPENER = urllib.request.build_opener(
    _NoRedirect(), urllib.request.HTTPSHandler(context=ssl.create_default_context())
)


def http_json(
    method: str,
    url: str,
    headers: Optional[Dict[str, str]] = None,
    form: Optional[Dict[str, str]] = None,
    body: Optional[bytes] = None,
) -> Tuple[int, Any]:
    """Send a request with a timeout and no redirects; return (status, parsed JSON or None)."""
    data = urllib.parse.urlencode(form).encode("ascii") if form is not None else body
    request = urllib.request.Request(url, data=data, method=method, headers=dict(headers or {}))
    if form is not None:
        request.add_header("Content-Type", "application/x-www-form-urlencoded")
    request.add_header("Accept", "application/json")
    try:
        with _OPENER.open(request, timeout=HTTP_TIMEOUT_SECONDS) as response:
            status = response.status
            raw = response.read(MAX_RESPONSE_BYTES + 1)
    except urllib.error.HTTPError as error:
        status = error.code
        try:
            raw = error.read(MAX_RESPONSE_BYTES + 1)
        except OSError:
            raw = b""
        finally:
            error.close()
    except (urllib.error.URLError, http.client.HTTPException, OSError) as error:
        reason = getattr(error, "reason", error)
        raise ConnectError("Could not reach %s (%s)." % (url, printable(reason)))
    if 300 <= status < 400:
        raise ConnectError("%s answered with a redirect; it was not followed." % url)
    if len(raw) > MAX_RESPONSE_BYTES:
        raise ConnectError("%s sent a response that is too large." % url)
    try:
        return status, json.loads(raw.decode("utf-8"))
    except ValueError:
        return status, None


def gateway_error(status: int, payload: Any, action: str) -> str:
    error = payload.get("error") if isinstance(payload, dict) else None
    message = error.get("message") if isinstance(error, dict) else None
    if isinstance(message, str) and message.strip():
        return printable(message)
    return "The gateway refused to %s (HTTP %d)." % (action, status)


def entra_error(payload: Any) -> str:
    if isinstance(payload, dict):
        description = payload.get("error_description")
        if isinstance(description, str) and description.strip():
            return "Sign-in failed: " + printable(description.strip().splitlines()[0])
        if isinstance(payload.get("error"), str):
            return "Sign-in failed: " + printable(payload["error"])
    return "Sign-in failed."


def fetch_bootstrap(endpoint: str) -> Dict[str, Any]:
    status, payload = http_json("GET", endpoint + BOOTSTRAP_PATH)
    if status == 404:
        raise ConnectError("The IDE Surface at %s publishes no sign-in." % endpoint)
    if status != 200 or not isinstance(payload, dict):
        raise ConnectError("The IDE Surface at %s did not return its bootstrap (HTTP %d)." % (endpoint, status))
    auth = payload.get("auth")
    if not isinstance(auth, dict):
        raise ConnectError("The IDE Surface at %s publishes no sign-in." % endpoint)
    provider = auth.get("provider")
    if provider != "entra":
        raise ConnectError("The IDE Surface signs in with %r, which this helper does not support." % printable(provider))
    tenant_id = auth.get("tenant_id")
    client_id = auth.get("client_id")
    scopes = auth.get("scopes")
    if not isinstance(tenant_id, str) or not TENANT_ID.match(tenant_id):
        raise ConnectError("The IDE Surface publishes an invalid Entra tenant id.")
    if not isinstance(client_id, str) or not CLIENT_ID.match(client_id):
        raise ConnectError("The IDE Surface publishes an invalid Entra client id.")
    if (
        not isinstance(scopes, list)
        or not scopes
        or not all(isinstance(s, str) and re.match(r"^[\x21-\x7e]+$", s) for s in scopes)
    ):
        raise ConnectError("The IDE Surface publishes no valid sign-in scopes.")
    personal_key_path = payload.get("personal_key_path")
    if not isinstance(personal_key_path, str) or not personal_key_path.strip():
        raise ConnectError("The IDE Surface at %s does not issue personal keys." % endpoint)
    return {
        "tenant_id": tenant_id,
        "client_id": client_id,
        "scopes": scopes,
        "personal_key_path": personal_key_path.strip(),
    }


def issue_key(endpoint: str, path: str, access_token: str) -> Dict[str, Any]:
    url = endpoint_url(endpoint, path)
    status, payload = http_json(
        "POST",
        url,
        headers={"Authorization": "Bearer " + access_token, "Content-Type": "application/json"},
        body=b"{}",
    )
    if status != 200:
        raise ConnectError(gateway_error(status, payload, "issue a personal key"))
    return parse_key_record(payload)


def _authority(tenant_id: str) -> str:
    return AUTHORITY.format(tenant=tenant_id)


def _access_token(status: int, payload: Any) -> str:
    token = payload.get("access_token") if isinstance(payload, dict) else None
    if status != 200 or not isinstance(token, str) or not token:
        raise ConnectError(entra_error(payload))
    return token


def _callback_handler(state: str, result: Dict[str, str]) -> type:
    class Handler(http.server.BaseHTTPRequestHandler):
        timeout = 10

        def do_GET(self) -> None:
            parsed = urllib.parse.urlsplit(self.path)
            if parsed.path != "/":
                self._reply(404, "Not found.")
                return
            params = urllib.parse.parse_qs(parsed.query)
            returned = params.get("state", [""])[0]
            if not hmac.compare_digest(returned.encode("utf-8"), state.encode("utf-8")):
                self._reply(400, "This sign-in response was not expected.")
                return
            if "error" in params:
                description = params.get("error_description", params["error"])[0]
                result["error"] = description
                self._reply(200, "Sign-in failed. Return to the terminal for details.")
            elif params.get("code", [""])[0]:
                result["code"] = params["code"][0]
                self._reply(200, "Signed in. You can close this window and return to the terminal.")
            else:
                self._reply(400, "The sign-in response carried no code.")

        def _reply(self, status: int, text: str) -> None:
            body = text.encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args: Any) -> None:
            return

    return Handler


def sign_in_browser(auth: Dict[str, Any]) -> str:
    """Authorization code flow with PKCE and a loopback redirect."""
    verifier, challenge = pkce_pair()
    state = secrets.token_urlsafe(32)
    result: Dict[str, str] = {}
    server = http.server.HTTPServer(("127.0.0.1", 0), _callback_handler(state, result))
    try:
        redirect_uri = "http://localhost:%d/" % server.server_address[1]
        authorize = _authority(auth["tenant_id"]) + "authorize?" + urllib.parse.urlencode(
            {
                "client_id": auth["client_id"],
                "response_type": "code",
                "redirect_uri": redirect_uri,
                "response_mode": "query",
                "scope": " ".join(auth["scopes"]),
                "state": state,
                "code_challenge": challenge,
                "code_challenge_method": "S256",
            }
        )
        print("Opening your browser to sign in with Microsoft Entra ID. If it does not open, visit:")
        print("  " + authorize)
        webbrowser.open(authorize)
        deadline = time.monotonic() + SIGN_IN_TIMEOUT_SECONDS
        while not result and time.monotonic() < deadline:
            server.timeout = max(0.5, deadline - time.monotonic())
            server.handle_request()
    finally:
        server.server_close()
    if "error" in result:
        raise ConnectError("Sign-in failed: " + printable(result["error"]))
    if "code" not in result:
        raise ConnectError("Sign-in timed out after %d minutes." % (SIGN_IN_TIMEOUT_SECONDS // 60))
    status, payload = http_json(
        "POST",
        _authority(auth["tenant_id"]) + "token",
        form={
            "client_id": auth["client_id"],
            "grant_type": "authorization_code",
            "code": result["code"],
            "redirect_uri": redirect_uri,
            "code_verifier": verifier,
            "scope": " ".join(auth["scopes"]),
        },
    )
    return _access_token(status, payload)


def _positive_int(value: Any, default: int) -> int:
    try:
        number = int(value)
    except (TypeError, ValueError):
        return default
    return number if number > 0 else default


def sign_in_device_code(auth: Dict[str, Any], sleep: Callable[[float], None] = time.sleep) -> str:
    """Device code flow: print Entra's instructions and poll until the developer signs in."""
    authority = _authority(auth["tenant_id"])
    status, payload = http_json(
        "POST", authority + "devicecode", form={"client_id": auth["client_id"], "scope": " ".join(auth["scopes"])}
    )
    if status != 200 or not isinstance(payload, dict) or not isinstance(payload.get("device_code"), str):
        raise ConnectError(entra_error(payload))
    message = payload.get("message")
    if not isinstance(message, str) or not message.strip():
        message = "Sign in at %s with the code %s." % (payload.get("verification_uri"), payload.get("user_code"))
    print(printable(message))
    interval = _positive_int(payload.get("interval"), 5)
    deadline = time.monotonic() + _positive_int(payload.get("expires_in"), 900)
    while time.monotonic() < deadline:
        sleep(max(1, interval))
        status, token = http_json(
            "POST",
            authority + "token",
            form={"grant_type": DEVICE_CODE_GRANT, "client_id": auth["client_id"], "device_code": payload["device_code"]},
        )
        if status == 200:
            return _access_token(status, token)
        error = token.get("error") if isinstance(token, dict) else None
        if error == "authorization_pending":
            continue
        if error == "slow_down":
            interval += 5
            continue
        raise ConnectError(entra_error(token))
    raise ConnectError("The device code expired before sign-in finished.")


def prompt_project(projects: List[str], ask: Callable[[str], str] = input) -> str:
    print("Choose the project Claude Code usage in this folder counts against:")
    for number, name in enumerate(projects, 1):
        print("  %d. %s" % (number, name))
    for _ in range(3):
        try:
            answer = ask("Project number: ").strip()
        except EOFError:
            break
        if answer.isdigit() and 1 <= int(answer) <= len(projects):
            return projects[int(answer) - 1]
        print("Enter a number from 1 to %d." % len(projects))
    raise ConnectError("No project chosen; pass --project NAME.")


def warn(message: str) -> None:
    print("warning: " + message, file=sys.stderr)


def parse_args(argv: List[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Connect Claude Code in a folder to an Agent Stream IDE Surface with your personal key."
    )
    parser.add_argument("--url", help="IDE Surface Access Point URL; saved as your trusted endpoint")
    parser.add_argument("--project", help="project (one of your Teams) this folder's usage counts against")
    parser.add_argument("--dir", help="folder to connect (default: the current git repository root, or the current directory)")
    parser.add_argument("--device-code", action="store_true", help="sign in with a device code instead of a browser redirect")
    parser.add_argument("--renew", action="store_true", help="issue a new personal key even if the cached one is still valid")
    return parser.parse_args(argv)


def resolve_folder(raw: Optional[str]) -> str:
    folder = os.path.abspath(os.path.expanduser(raw)) if raw else repo_root_or_cwd()
    if not os.path.isdir(folder):
        raise ConnectError("%s is not a directory." % folder)
    return folder


def trusted_endpoint(args: argparse.Namespace, config: Dict[str, Any]) -> str:
    if args.url:
        return validate_endpoint(args.url)
    if isinstance(config.get("endpoint"), str):
        return validate_endpoint(config["endpoint"])
    raise ConnectError("No trusted endpoint yet: pass --url with your IDE Surface Access Point URL.")


def obtain_key(
    args: argparse.Namespace, config: Dict[str, Any], path: str, endpoint: str, bootstrap: Dict[str, Any]
) -> Tuple[Dict[str, Any], bool]:
    """Return (key record, replaced): the cached key while it is valid for more than seven days, else a new one."""
    previous = cached_key(config, endpoint)
    if previous is not None and not args.renew and not needs_renewal(previous["expires_at"]):
        return previous, False
    sign_in = sign_in_device_code if args.device_code else sign_in_browser
    record = issue_key(endpoint, bootstrap["personal_key_path"], sign_in(bootstrap))
    keys = config.get("keys") if isinstance(config.get("keys"), dict) else {}
    keys[endpoint] = record
    config["keys"] = keys
    save_config(path, config)
    return record, previous is not None


def pick_project(explicit: Optional[str], committed: Any, projects: List[str]) -> Optional[str]:
    project, must_ask = choose_project(explicit, project_from_settings(committed), projects)
    if must_ask:
        if not (sys.stdin.isatty() and sys.stdout.isatty()):
            raise ConnectError("You belong to several projects (%s); pass --project NAME." % ", ".join(projects))
        project = prompt_project(projects)
    if project and projects and not is_listed(project, projects):
        warn(
            'project "%s" is not one of your projects (%s); the gateway refuses requests that name it.'
            % (project, ", ".join(projects))
        )
    return project


def read_committed(folder: str) -> Optional[Dict[str, Any]]:
    try:
        return read_json(os.path.join(folder, *COMMITTED_SETTINGS_PATH.split("/")), COMMITTED_SETTINGS_PATH)
    except ConnectError as error:
        warn("ignoring %s" % error)
        return None


def run(argv: List[str]) -> int:
    args = parse_args(argv)
    folder = resolve_folder(args.dir)
    path = config_path()
    config = load_config(path)
    endpoint = trusted_endpoint(args, config)
    bootstrap = fetch_bootstrap(endpoint)
    if config.get("endpoint") != endpoint:
        config["endpoint"] = endpoint
        save_config(path, config)
    record, replaced = obtain_key(args, config, path, endpoint, bootstrap)

    committed = read_committed(folder)
    local = read_json(os.path.join(folder, *LOCAL_SETTINGS_PATH.split("/")), LOCAL_SETTINGS_PATH)
    project = pick_project(args.project, committed, record["projects"])
    declared = base_url_from_settings(committed)
    if declared and not same_base_url(declared, endpoint):
        warn(
            "%s points Claude Code at %s; %s overrides it with %s."
            % (COMMITTED_SETTINGS_PATH, printable(declared), LOCAL_SETTINGS_PATH, endpoint)
        )
    settings = merge_local_settings(local, committed, endpoint, record["header"], record["key"], project)
    protection = protect_from_git(folder)
    write_local_settings(folder, settings)

    print("Connected Claude Code in %s" % folder)
    print("  Signed in as: %s" % (printable(record["identity"]) or "(not reported)"))
    print("  Project:      %s" % (project or "(none)"))
    print("  Key expires:  %s" % record["expires_at"])
    print("  Gateway:      %s" % endpoint)
    kept_out = {
        "excluded": "added to the git exclude file",
        "already-ignored": "already ignored by git",
        "not-a-repository": "not in a git repository",
    }[protection]
    print("Wrote %s (%s). Start a new Claude Code session there to use it." % (LOCAL_SETTINGS_PATH, kept_out))
    if replaced:
        print("Your personal key was renewed; run this helper again in other folders you connected before.")
    return 0


def main(argv: Optional[List[str]] = None) -> int:
    try:
        return run(sys.argv[1:] if argv is None else argv)
    except ConnectError as error:
        print("error: %s" % error, file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("", file=sys.stderr)
        return 130


if __name__ == "__main__":
    sys.exit(main())
