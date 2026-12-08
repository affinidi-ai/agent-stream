#!/usr/bin/env python3
"""Connect Claude Code in a folder to an Agent Stream IDE Surface.

Signs the developer in with Microsoft Entra ID, asks the IDE Surface for a
personal key, and writes the endpoint, the key and the project into the
folder's .claude/settings.local.json so Claude Code sends them on every request.

Standard library only; runs on Python 3.9 or later.
"""

import argparse
import base64
import csv
import datetime
import hashlib
import hmac
import http.client
import http.server
import ipaddress
import json
import ntpath
import os
import re
import secrets
import ssl
import stat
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
RESERVED_KEY_HEADERS = ("authorization", "x-api-key")
CUSTOM_HEADERS_VAR = "ANTHROPIC_CUSTOM_HEADERS"
BASE_URL_VAR = "ANTHROPIC_BASE_URL"
LOCAL_SETTINGS_PATH = ".claude/settings.local.json"
COMMITTED_SETTINGS_PATH = ".claude/settings.json"
BOOTSTRAP_PATH = "/.well-known/agent-stream"
AUTHORITY = "https://login.microsoftonline.com/{tenant}/oauth2/v2.0/"
DEVICE_CODE_GRANT = "urn:ietf:params:oauth:grant-type:device_code"

RENEW_WITHIN = datetime.timedelta(days=7)
HTTP_TIMEOUT_SECONDS = 30
KEY_CHECK_TIMEOUT_SECONDS = 10
GIT_TIMEOUT_SECONDS = 15
COMMAND_TIMEOUT_SECONDS = 15
SIGN_IN_TIMEOUT_SECONDS = 300
MAX_JSON_BYTES = 1024 * 1024
MAX_NAME_LENGTH = 256
MAX_KEY_LENGTH = 4096
MAX_MESSAGE_LENGTH = 500

IS_WINDOWS = os.name == "nt"
LOOPBACK_HOSTS = ("localhost", "127.0.0.1", "::1")
HEADER_NAME = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+")
VISIBLE_ASCII = re.compile(r"[\x21-\x7e]+")
PROJECT_ID = re.compile(r"[\x21-\x7e]{1,%d}" % MAX_NAME_LENGTH)
WINDOWS_SID = re.compile(r"S-1-[0-9]+(-[0-9]+)+")
TENANT_ID = re.compile(r"[A-Za-z0-9.-]+")
CLIENT_ID = re.compile(r"[A-Za-z0-9.-]+")
HOST_NAME = re.compile(r"[A-Za-z0-9.-]+")
RFC3339 = re.compile(
    r"(\d{4})-(\d{2})-(\d{2})[Tt ](\d{2}):(\d{2}):(\d{2})(\.\d+)?([Zz]|[+-]\d{2}:\d{2})"
)

NOT_YOURS = "is not one of your projects"
AMBIGUOUS = "names more than one of your projects; use its id"
NO_TEAM = (
    "You are in no Team on this IDE Surface, and it requires every request to name a project. "
    "Ask your Agent Stream administrator to add you to one."
)


class ConnectError(Exception):
    """A failure to report to the developer, without a traceback."""


class KeyRefused(ConnectError):
    """Agent Stream refused a personal key with 403, so signing in again would not help."""


def printable(text: Any, limit: int = MAX_MESSAGE_LENGTH) -> str:
    """Untrusted text made safe to show: no control characters or square brackets, and capped."""
    cleaned = re.sub(r"[\x00-\x1f\x7f-\x9f]+", " ", str(text))
    return re.sub(r"[\[\]]", "", cleaned).strip()[:limit]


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
        if not HOST_NAME.fullmatch(host):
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
    match = RFC3339.fullmatch(value)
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


def needs_renewal(expires_at: Any, issued_at: Any = None, now: Optional[datetime.datetime] = None) -> bool:
    """True when the key has expired, its expiry cannot be read, or at most min(7 days, half its lifetime) is left.

    Without a usable issue time the window is 7 days.
    """
    expiry = parse_rfc3339(expires_at)
    if expiry is None:
        return True
    issued = parse_rfc3339(issued_at)
    window = RENEW_WITHIN
    if issued is not None and expiry > issued:
        window = min(RENEW_WITHIN, (expiry - issued) / 2)
    return expiry - (now or utc_now()) <= window


def parse_projects(raw: Any) -> Optional[List[Dict[str, str]]]:
    """The projects a request may name, or None when the IDE Surface does not attribute usage to projects."""
    if not isinstance(raw, list):
        return None
    projects = []
    for entry in raw:
        if not isinstance(entry, dict):
            continue
        project_id, name = entry.get("id"), entry.get("name")
        if isinstance(project_id, str) and PROJECT_ID.fullmatch(project_id) and isinstance(name, str):
            projects.append({"id": project_id, "name": name.strip() or project_id})
    return projects


def parse_key_record(payload: Any) -> Dict[str, Any]:
    """Validate a personal key document, from Agent Stream or from the cache."""
    if not isinstance(payload, dict):
        raise ConnectError("The personal key response is not a JSON object.")
    key = payload.get("key")
    header = payload.get("header")
    expires_at = payload.get("expires_at")
    if not isinstance(key, str) or len(key) > MAX_KEY_LENGTH or not VISIBLE_ASCII.fullmatch(key):
        raise ConnectError("The personal key response carries no usable key.")
    if not isinstance(header, str) or not HEADER_NAME.fullmatch(header):
        raise ConnectError("The personal key response names no valid request header.")
    if header.lower() == PROJECT_HEADER.lower():
        raise ConnectError("The personal key response names %s as its header." % PROJECT_HEADER)
    if header.lower() in RESERVED_KEY_HEADERS:
        raise ConnectError(
            "This IDE Surface sends its key in %s, which Claude Code sets itself; ask your Agent Stream "
            "administrator to read keys from another header, such as X-Agent-Stream-Key."
            % printable(header, MAX_NAME_LENGTH)
        )
    if parse_rfc3339(expires_at) is None:
        raise ConnectError("The personal key response carries no valid expiry.")
    key_id = payload.get("key_id")
    identity = payload.get("identity")
    return {
        "key": key,
        "key_id": key_id if isinstance(key_id, str) else "",
        "header": header,
        "identity": identity if isinstance(identity, str) else "",
        "expires_at": expires_at,
        "projects": parse_projects(payload.get("projects")),
        "project_required": payload.get("project_required") is True,
    }


def header_lines(value: Any) -> List[str]:
    if not isinstance(value, str):
        return []
    lines = [line[:-1] if line.endswith("\r") else line for line in value.split("\n")]
    return [line for line in lines if line.strip()]


def _line_name(line: str) -> Optional[str]:
    colon = line.find(":")
    return line[:colon].strip().lower() if colon > 0 else None


def merge_custom_headers(
    committed: Any, local: Any, key_header: str, key: str, project_id: Optional[str]
) -> str:
    """The committed header lines, then the developer's own local lines, then the key line and the project line.

    Key and project lines are always replaced, and a committed header wins over
    a local line with the same name.
    """
    replaced = {key_header.lower(), PROJECT_HEADER.lower()}
    kept = [line for line in header_lines(committed) if _line_name(line) not in replaced]
    taken = replaced | {_line_name(line) for line in kept}
    for line in header_lines(local):
        name = _line_name(line)
        if name is not None and name not in taken:
            kept.append(line)
    kept.append("%s: %s" % (key_header, key))
    if project_id:
        kept.append("%s: %s" % (PROJECT_HEADER, project_id))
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


def describe_project(project: Dict[str, str]) -> str:
    return "%s (%s)" % (printable(project["name"], MAX_NAME_LENGTH), printable(project["id"], MAX_NAME_LENGTH))


def project_choices(projects: List[Dict[str, str]]) -> str:
    return ", ".join(describe_project(project) for project in projects)


def resolve_project(candidate: str, projects: List[Dict[str, str]]) -> Tuple[Optional[Dict[str, str]], str]:
    """The project whose id is the candidate, else the only one whose name matches it ignoring case; or (None, why not)."""
    for project in projects:
        if project["id"] == candidate:
            return project, ""
    wanted = candidate.strip().lower()
    matches = [project for project in projects if project["name"].strip().lower() == wanted]
    if len(matches) == 1:
        return matches[0], ""
    return None, AMBIGUOUS if matches else NOT_YOURS


def choose_project(
    explicit: Optional[str],
    declared: Optional[str],
    current: Optional[str],
    projects: Optional[List[Dict[str, str]]],
    required: bool,
) -> Tuple[Optional[Dict[str, str]], bool]:
    """Return (project, must_ask).

    The first of --project, the committed project and the folder's current
    project is used when it names one of the developer's projects. A committed
    or current one that does not is reported and set aside, so a repository can
    only pick among the developer's own projects. Without a usable one, the
    developer's only project is used; with several they must be asked.
    """
    if projects is None:
        if explicit is not None:
            raise ConnectError("This IDE Surface does not attribute usage to projects.")
        return None, False
    for candidate, source in ((explicit, None), (declared, COMMITTED_SETTINGS_PATH), (current, LOCAL_SETTINGS_PATH)):
        if candidate is None:
            continue
        project, reason = resolve_project(candidate, projects)
        if project is not None:
            return project, False
        shown = printable(candidate, MAX_NAME_LENGTH)
        if source is None:
            hint = (
                "Pass --project with one of: %s." % project_choices(projects)
                if projects
                else "You are in no Team on this IDE Surface."
            )
            raise ConnectError("Project %s %s. %s" % (shown, reason, hint))
        warn("%s names project %s, which %s." % (source, shown, reason))
    if len(projects) == 1:
        return projects[0], False
    if projects:
        return None, True
    if required:
        raise ConnectError(NO_TEAM)
    return None, False


def local_env(local: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    env = (local or {}).get("env", {})
    if not isinstance(env, dict):
        raise ConnectError('The "env" entry in %s is not a JSON object.' % LOCAL_SETTINGS_PATH)
    return env


def merge_local_settings(
    local: Any, committed: Any, base_url: str, key_header: str, key: str, project_id: Optional[str]
) -> Dict[str, Any]:
    """Merge the Agent Stream settings into settings.local.json, keeping every other key and variable."""
    merged = dict(local) if isinstance(local, dict) else {}
    env = dict(local_env(merged))
    env[BASE_URL_VAR] = base_url
    env[CUSTOM_HEADERS_VAR] = merge_custom_headers(
        _env(committed).get(CUSTOM_HEADERS_VAR), env.get(CUSTOM_HEADERS_VAR), key_header, key, project_id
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


def read_json(path: str, label: str, follow_links: bool = True) -> Optional[Dict[str, Any]]:
    """Read a JSON object from a regular file of at most 1 MiB; None when there is no file.

    A symbolic link is followed only to a regular file, and only with follow_links.
    """
    try:
        if stat.S_ISLNK(os.lstat(path).st_mode) and not follow_links:
            raise ConnectError("%s is a symbolic link; refusing to replace it." % label)
    except FileNotFoundError:
        return None
    except OSError as error:
        raise ConnectError("Could not read %s (%s)." % (label, error.strerror or error))
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    try:
        fd = os.open(path, flags)
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise ConnectError("%s is not a regular file." % label)
            with open(fd, "rb", closefd=False) as handle:
                raw = handle.read(MAX_JSON_BYTES + 1)
        finally:
            os.close(fd)
    except OSError as error:
        raise ConnectError("Could not read %s (%s)." % (label, error.strerror or error))
    if len(raw) > MAX_JSON_BYTES:
        raise ConnectError("%s is larger than 1 MiB." % label)
    try:
        data = json.loads(raw.decode("utf-8"))
    except ValueError as error:
        raise ConnectError("%s is not valid JSON (%s)." % (label, error))
    if not isinstance(data, dict):
        raise ConnectError("%s does not hold a JSON object." % label)
    return data


def run_command(argv: List[str]) -> Tuple[int, str]:
    """Run a program without a shell; return (exit status, stdout)."""
    proc = subprocess.run(
        argv,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=COMMAND_TIMEOUT_SECONDS,
        check=False,
    )
    return proc.returncode, proc.stdout.decode("utf-8", "replace")


def restrict_to_current_user(path: str, run: Callable[[List[str]], Tuple[int, str]]) -> None:
    """Give only the current Windows account access to the file, or raise ConnectError."""
    root = os.environ.get("SystemRoot", "")
    system32 = ntpath.join(root if ntpath.isabs(root) else "C:\\Windows", "System32")
    try:
        code, out = run([ntpath.join(system32, "whoami.exe"), "/user", "/fo", "csv", "/nh"])
        rows = [row for row in csv.reader(out.splitlines()) if row]
        sid = rows[0][1].strip() if code == 0 and rows and len(rows[0]) > 1 else ""
        if WINDOWS_SID.fullmatch(sid):
            code, _ = run([ntpath.join(system32, "icacls.exe"), path, "/inheritance:r", "/grant:r", "*%s:F" % sid])
            if code == 0:
                return
    except (OSError, subprocess.SubprocessError, csv.Error):
        pass
    raise ConnectError("Could not restrict the personal key file to your Windows account; refusing to write it.")


def write_private_json(path: str, data: Dict[str, Any]) -> None:
    """Write JSON atomically to an owner-only file, refusing to replace a symbolic link."""
    if os.path.islink(path):
        raise ConnectError("%s is a symbolic link; refusing to replace it." % path)
    directory = os.path.dirname(path)
    fd, temp = tempfile.mkstemp(dir=directory, prefix="." + os.path.basename(path) + ".", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            if IS_WINDOWS:
                restrict_to_current_user(temp, run_command)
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
    """The cached key for the endpoint; None when there is none or it cannot be read."""
    keys = config.get("keys")
    record = keys.get(endpoint) if isinstance(keys, dict) else None
    if not isinstance(record, dict) or parse_rfc3339(record.get("issued_at")) is None:
        return None
    try:
        parsed = parse_key_record(record)
    except ConnectError:
        return None
    parsed["issued_at"] = record["issued_at"]
    return parsed


def local_settings_target(folder: str) -> str:
    claude_dir = os.path.join(folder, ".claude")
    if os.path.islink(claude_dir):
        raise ConnectError(".claude is a symbolic link; refusing to write a personal key through it.")
    if os.path.lexists(claude_dir) and not os.path.isdir(claude_dir):
        raise ConnectError(".claude exists and is not a directory.")
    return os.path.join(claude_dir, "settings.local.json")


def read_local_settings(folder: str) -> Optional[Dict[str, Any]]:
    local = read_json(local_settings_target(folder), LOCAL_SETTINGS_PATH, follow_links=False)
    local_env(local)
    return local


def write_local_settings(folder: str, settings: Dict[str, Any]) -> str:
    target = local_settings_target(folder)
    os.makedirs(os.path.dirname(target), exist_ok=True)
    write_private_json(target, settings)
    return target


def is_within(path: str, folder: str) -> bool:
    path, folder = (os.path.normcase(os.path.realpath(p)) for p in (path, folder))
    try:
        return os.path.commonpath([path, folder]) == folder
    except ValueError:
        return False


def find_git(folder: str) -> Optional[str]:
    """git from an absolute PATH entry outside the folder; None when there is none."""
    name = "git.exe" if IS_WINDOWS else "git"
    for entry in os.environ.get("PATH", "").split(os.pathsep):
        if not entry or not os.path.isabs(entry) or is_within(entry, folder):
            continue
        candidate = os.path.join(entry, name)
        try:
            mode = os.stat(candidate).st_mode
        except OSError:
            continue
        if stat.S_ISREG(mode) and (IS_WINDOWS or os.access(candidate, os.X_OK)):
            return candidate
    return None


def has_git_entry(folder: str) -> bool:
    current = os.path.realpath(folder)
    while True:
        if os.path.lexists(os.path.join(current, ".git")):
            return True
        parent = os.path.dirname(current)
        if parent == current:
            return False
        current = parent


def neutral_cwd(folder: str) -> str:
    home = os.path.expanduser("~")
    return home if os.path.isdir(home) and not is_within(home, folder) else tempfile.gettempdir()


def git_unreadable(folder: str, detail: str) -> ConnectError:
    lines = detail.strip().splitlines()
    return ConnectError(
        "git could not read the repository at %s (%s); refusing to write a personal key there."
        % (folder, printable(lines[0] if lines else detail))
    )


def run_git(git: str, folder: str, *args: str) -> Tuple[int, str, str]:
    """Run git on the folder from a neutral directory, without a shell; return (exit status, stdout, stderr).

    LC_ALL=C keeps git's messages in English, so "not a git repository" can be recognised.
    """
    try:
        proc = subprocess.run(
            [git, "-c", "core.fsmonitor=false", "-C", folder] + list(args),
            cwd=neutral_cwd(folder),
            env=dict(os.environ, LC_ALL="C"),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=GIT_TIMEOUT_SECONDS,
            check=False,
        )
    except subprocess.TimeoutExpired:
        raise git_unreadable(folder, "git %s timed out" % args[0])
    except OSError as error:
        raise git_unreadable(folder, error.strerror or str(error))
    return proc.returncode, os.fsdecode(proc.stdout).rstrip("\r\n"), proc.stderr.decode("utf-8", "replace")


def git_output(git: str, folder: str, *args: str) -> str:
    code, out, err = run_git(git, folder, *args)
    if code != 0:
        raise git_unreadable(folder, err or "exit status %d" % code)
    return out


def repo_root_or_cwd() -> str:
    cwd = os.getcwd()
    git = find_git(cwd)
    if git is None:
        return cwd
    code, out, _ = run_git(git, cwd, "rev-parse", "--show-toplevel")
    return out if code == 0 and out else cwd


def gitignore_literal(relative: str) -> str:
    escaped = re.sub(r"([\\*?\[\]])", r"\\\1", relative)
    return "\\" + escaped if escaped[:1] in ("#", "!") else escaped


def _is_ignored(git: str, folder: str) -> bool:
    code, _, err = run_git(git, folder, "check-ignore", "-q", "--", LOCAL_SETTINGS_PATH)
    if code not in (0, 1):
        raise git_unreadable(folder, err or "exit status %d" % code)
    return code == 0


def git_exclude_file(git: str, folder: str) -> str:
    """The repository's info/exclude, refusing one reached through a symbolic link or outside the git directory.

    A linked worktree shares info/exclude with its main repository, so the file
    is checked against the common git directory.
    """
    exclude_file = os.path.normpath(os.path.join(folder, git_output(git, folder, "rev-parse", "--git-path", "info/exclude")))
    common_dir = os.path.join(folder, git_output(git, folder, "rev-parse", "--git-common-dir"))
    if os.path.islink(os.path.dirname(exclude_file)) or os.path.islink(exclude_file):
        raise ConnectError("The git exclude file %s is a symbolic link; refusing to change it." % exclude_file)
    if os.path.lexists(exclude_file) and not os.path.isfile(exclude_file):
        raise ConnectError("The git exclude file %s is not a regular file; refusing to change it." % exclude_file)
    if not is_within(exclude_file, common_dir):
        raise ConnectError("The git exclude file %s lies outside the git directory; refusing to change it." % exclude_file)
    return exclude_file


def add_exclude_line(exclude_file: str, pattern: str) -> None:
    line = os.fsencode(pattern)
    try:
        with open(exclude_file, "rb") as handle:
            existing = handle.read()
    except FileNotFoundError:
        existing = b""
    if line in (entry.strip() for entry in existing.splitlines()):
        return
    os.makedirs(os.path.dirname(exclude_file), exist_ok=True)
    flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    with os.fdopen(os.open(exclude_file, flags, 0o644), "wb") as handle:
        handle.write((b"\n" if existing and not existing.endswith(b"\n") else b"") + line + b"\n")


def protect_from_git(folder: str) -> str:
    """Keep the settings file out of git: refuse a tracked file and list it in info/exclude."""
    git = find_git(folder)
    if git is None:
        if has_git_entry(folder):
            raise ConnectError(
                "git was not found on PATH, so %s cannot be kept out of the repository. "
                "Install git or add it to PATH, then connect again." % LOCAL_SETTINGS_PATH
            )
        return "not-a-repository"
    code, out, err = run_git(git, folder, "rev-parse", "--is-inside-work-tree")
    if (code == 0 and out != "true") or (code != 0 and "not a git repository" in err):
        return "not-a-repository"
    if code != 0:
        raise git_unreadable(folder, err or "exit status %d" % code)
    code, _, err = run_git(git, folder, "ls-files", "--error-unmatch", "--", LOCAL_SETTINGS_PATH)
    if code == 0:
        raise ConnectError(
            "%s is tracked by git, so a personal key written there could be committed. "
            "Stop tracking it first: git rm --cached %s" % (LOCAL_SETTINGS_PATH, LOCAL_SETTINGS_PATH)
        )
    if code != 1:
        raise git_unreadable(folder, err or "exit status %d" % code)
    exclude_file = git_exclude_file(git, folder)
    prefix = git_output(git, folder, "rev-parse", "--show-prefix")
    add_exclude_line(exclude_file, gitignore_literal(prefix + LOCAL_SETTINGS_PATH))
    if not _is_ignored(git, folder):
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
    timeout: float = HTTP_TIMEOUT_SECONDS,
) -> Tuple[int, Any]:
    """Send a request with a timeout and no redirects; return (status, parsed JSON or None)."""
    data = urllib.parse.urlencode(form).encode("ascii") if form is not None else body
    request = urllib.request.Request(url, data=data, method=method, headers=dict(headers or {}))
    if form is not None:
        request.add_header("Content-Type", "application/x-www-form-urlencoded")
    request.add_header("Accept", "application/json")
    try:
        with _OPENER.open(request, timeout=timeout) as response:
            status = response.status
            raw = response.read(MAX_JSON_BYTES + 1)
    except urllib.error.HTTPError as error:
        status = error.code
        try:
            raw = error.read(MAX_JSON_BYTES + 1)
        except OSError:
            raw = b""
        finally:
            error.close()
    except (urllib.error.URLError, http.client.HTTPException, OSError) as error:
        reason = getattr(error, "reason", error)
        raise ConnectError("Could not reach %s (%s)." % (url, printable(reason)))
    if 300 <= status < 400:
        raise ConnectError("%s answered with a redirect; it was not followed." % url)
    if len(raw) > MAX_JSON_BYTES:
        raise ConnectError("%s sent a response that is too large." % url)
    try:
        return status, json.loads(raw.decode("utf-8"))
    except ValueError:
        return status, None


def agent_stream_error(status: int, payload: Any, action: str) -> str:
    error = payload.get("error") if isinstance(payload, dict) else None
    message = error.get("message") if isinstance(error, dict) else None
    text = printable(message) if isinstance(message, str) else ""
    if not text:
        text = "Agent Stream refused to %s (HTTP %d)." % (action, status)
    if status == 401:
        text += " Run this helper again to sign in again."
    return text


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
    if not isinstance(tenant_id, str) or not TENANT_ID.fullmatch(tenant_id):
        raise ConnectError("The IDE Surface publishes an invalid Entra tenant id.")
    if not isinstance(client_id, str) or not CLIENT_ID.fullmatch(client_id):
        raise ConnectError("The IDE Surface publishes an invalid Entra client id.")
    if (
        not isinstance(scopes, list)
        or not scopes
        or not all(isinstance(s, str) and VISIBLE_ASCII.fullmatch(s) for s in scopes)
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
        raise ConnectError(agent_stream_error(status, payload, "issue a personal key"))
    record = parse_key_record(payload)
    record["issued_at"] = utc_now().strftime("%Y-%m-%dT%H:%M:%SZ")
    return record


def check_key(endpoint: str, path: str, record: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """Ask Agent Stream whether it still accepts a cached key.

    Returns the projects its developer may name now, or None when it answers
    401, as it does for a key that was revoked, replaced or has expired. Raises
    KeyRefused when it answers 403, and ConnectError for any other answer or
    when it cannot be reached.
    """
    status, payload = http_json(
        "GET", endpoint_url(endpoint, path), headers={record["header"]: record["key"]}, timeout=KEY_CHECK_TIMEOUT_SECONDS
    )
    if status == 401:
        return None
    if status == 403:
        raise KeyRefused(agent_stream_error(status, payload, "accept the personal key"))
    if status != 200 or not isinstance(payload, dict):
        raise ConnectError("Agent Stream could not check the personal key (HTTP %d)." % status)
    return {"projects": parse_projects(payload.get("projects")), "project_required": payload.get("project_required") is True}


def _authority(tenant_id: str) -> str:
    return AUTHORITY.format(tenant=tenant_id)


def _access_token(status: int, payload: Any) -> str:
    token = payload.get("access_token") if isinstance(payload, dict) else None
    if status != 200 or not isinstance(token, str) or not token:
        raise ConnectError(entra_error(payload))
    return token


class _CallbackServer(http.server.HTTPServer):
    allow_reuse_address = False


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
    server = _CallbackServer(("127.0.0.1", 0), _callback_handler(state, result))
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


def prompt_project(projects: List[Dict[str, str]], ask: Callable[[str], str] = input) -> Dict[str, str]:
    print("Choose the project Claude Code usage in this folder counts against:")
    for number, project in enumerate(projects, 1):
        print("  %d. %s" % (number, describe_project(project)))
    for _ in range(3):
        try:
            answer = ask("Project number: ").strip()
        except EOFError:
            break
        if answer.isdigit() and 1 <= int(answer) <= len(projects):
            return projects[int(answer) - 1]
        print("Enter a number from 1 to %d." % len(projects))
    raise ConnectError("No project chosen; pass --project with its name or id.")


def warn(message: str) -> None:
    print("warning: " + message, file=sys.stderr)


def parse_args(argv: List[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Connect Claude Code in a folder to an Agent Stream IDE Surface with your personal key."
    )
    parser.add_argument("--url", help="IDE Surface Access Point URL; saved as your trusted endpoint")
    parser.add_argument("--project", help="name or id of the project (one of your Teams) this folder's usage counts against")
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
    """Return (key record, replaced).

    The cached key is reused, with the projects its developer may name now,
    while it is outside its renewal window and Agent Stream still accepts it;
    otherwise a new key is issued. When the key cannot be checked, it is kept
    as cached.
    """
    previous = cached_key(config, endpoint)
    if previous is not None and not args.renew and not needs_renewal(previous["expires_at"], previous["issued_at"]):
        try:
            status = check_key(endpoint, bootstrap["personal_key_path"], previous)
        except KeyRefused:
            raise
        except ConnectError as error:
            warn("Could not check the cached personal key; keeping it. %s" % error)
            return previous, False
        if status is not None:
            current = dict(previous, **status)
            if current != previous:
                config["keys"][endpoint] = current
                save_config(path, config)
            return current, False
        print("The cached personal key is no longer accepted; issuing a new one.")
        del config["keys"][endpoint]
        save_config(path, config)
    sign_in = sign_in_device_code if args.device_code else sign_in_browser
    record = issue_key(endpoint, bootstrap["personal_key_path"], sign_in(bootstrap))
    keys = config.get("keys") if isinstance(config.get("keys"), dict) else {}
    keys[endpoint] = record
    config["keys"] = keys
    save_config(path, config)
    return record, previous is not None


def pick_project(explicit: Optional[str], committed: Any, local: Any, record: Dict[str, Any]) -> Optional[Dict[str, str]]:
    projects = record["projects"]
    project, must_ask = choose_project(
        explicit, project_from_settings(committed), project_from_settings(local), projects, record["project_required"]
    )
    if must_ask:
        if not (sys.stdin.isatty() and sys.stdout.isatty()):
            raise ConnectError("You belong to several projects; pass --project with one of: %s." % project_choices(projects))
        project = prompt_project(projects)
    return project


def read_committed(folder: str) -> Optional[Dict[str, Any]]:
    try:
        return read_json(os.path.join(folder, *COMMITTED_SETTINGS_PATH.split("/")), COMMITTED_SETTINGS_PATH)
    except ConnectError as error:
        warn("%s Ignoring it." % error)
        return None


def run(argv: List[str]) -> int:
    args = parse_args(argv)
    folder = resolve_folder(args.dir)
    path = config_path()
    config = load_config(path)
    endpoint = trusted_endpoint(args, config)
    local = read_local_settings(folder)
    committed = read_committed(folder)
    declared = base_url_from_settings(committed)
    if declared and not same_base_url(declared, endpoint):
        warn(
            "%s points Claude Code at %s; %s overrides it with %s."
            % (COMMITTED_SETTINGS_PATH, printable(declared), LOCAL_SETTINGS_PATH, endpoint)
        )
    protection = protect_from_git(folder)
    bootstrap = fetch_bootstrap(endpoint)
    if config.get("endpoint") != endpoint:
        config["endpoint"] = endpoint
        save_config(path, config)
    record, replaced = obtain_key(args, config, path, endpoint, bootstrap)
    project = pick_project(args.project, committed, local, record)
    settings = merge_local_settings(
        local, committed, endpoint, record["header"], record["key"], project["id"] if project else None
    )
    write_local_settings(folder, settings)

    print("Connected Claude Code in %s" % folder)
    print("  Signed in as: %s" % (printable(record["identity"], MAX_NAME_LENGTH) or "(not reported)"))
    print("  Project:      %s" % (printable(project["name"], MAX_NAME_LENGTH) if project else "(none)"))
    print("  Key expires:  %s" % record["expires_at"])
    print("  Agent Stream: %s" % endpoint)
    kept_out = {
        "excluded": "listed in the git exclude file",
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
    except (OSError, ValueError) as error:
        print("error: %s" % printable(error), file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("", file=sys.stderr)
        return 130


if __name__ == "__main__":
    sys.exit(main())
