# Claude Code connect

`agent_stream_connect.py` connects Claude Code in a repository to an Agent Stream
**IDE Surface** when you use Claude Code in a terminal, signed in with your own
claude.ai seat. The IDE Surface passes Claude Code's requests through to Anthropic
and needs two extra headers to know who you are and which project the work is for:
your **personal key** and, when the IDE Surface attributes usage to projects, the
**project**.

The helper signs you in with Microsoft Entra ID, asks the IDE Surface for a personal
key, and writes the endpoint, the key and the project into the folder's
`.claude/settings.local.json`.

If you use VS Code, the Agent Stream Connector's **"Agent Stream: Connect Claude
Code to this workspace"** command does the same; see
[`clients/vscode-agent-stream`](../vscode-agent-stream/README.md#claude-code).

## Prerequisites

- Python 3.9 or later. Only the standard library is used; there is nothing to
  install.
- `git` on `PATH` when the folder is in a git repository. Without it the helper cannot
  keep the settings file out of version control, so it refuses to write the key there.
- The IDE Surface must issue personal keys: its bootstrap document
  (`GET {endpoint}/.well-known/agent-stream`) carries `personal_key_path`.
- The Entra app registration the IDE Surface publishes for client sign-in must:
  - allow `http://localhost` as a redirect URI on the **Mobile and desktop
    applications** platform (public client), for the default browser sign-in;
  - set **Allow public client flows** to **Yes**, for `--device-code` sign-in.

## Usage

From a clone of this repository on macOS or Linux, run the script directly:

```bash
clients/claude-code-connect/agent_stream_connect.py --url https://agent-stream.example.com/ide
```

or through your Python interpreter, which is also how to run it on Windows:

```bash
python3 clients/claude-code-connect/agent_stream_connect.py --url https://agent-stream.example.com/ide
```

```powershell
py clients\claude-code-connect\agent_stream_connect.py --url https://agent-stream.example.com/ide
```

```text
agent_stream_connect.py [--url URL] [--project PROJECT] [--dir PATH] [--device-code] [--renew]
```

| Option | Effect |
| --- | --- |
| `--url URL` | The IDE Surface Access Point URL. It is validated and saved as your trusted endpoint, so later runs need no `--url`. |
| `--project PROJECT` | The project (one of your Teams) this folder's usage counts against, by name or by id. |
| `--dir PATH` | The folder to connect. Defaults to the root of the current git repository, or the current directory outside one. |
| `--device-code` | Sign in with a device code instead of a browser redirect, for example over SSH. |
| `--renew` | Issue a new personal key even if the cached one is still valid. |

The endpoint must be `https`; plain `http` is accepted only for `localhost`,
`127.0.0.1` and `::1`, for local testing. URLs with embedded credentials, a query or
a fragment are refused. The endpoint is only ever taken from `--url` or from the one
you saved earlier, never from the repository, so a repository cannot send your
Entra sign-in to another server.

**Checks before sign-in.** Before it signs you in, the helper checks the folder: its
`.claude/settings.local.json` must be a JSON object whose `env` is an object, and
neither `.claude` nor that file may be a symbolic link. It also keeps the file out of
git (see [Keeping the key out of git](#keeping-the-key-out-of-git)). A problem with
any of these stops the run before you are asked to sign in.

**Sign-in.** By default the helper opens your browser for an authorization code
sign-in with PKCE and receives the answer on `http://localhost:<port>/`, served on
`127.0.0.1` only, for up to 5 minutes. The sign-in URL is also printed in case the
browser does not open. With `--device-code` it prints Entra's instructions and a
code to enter at the Microsoft device login page instead. Either way it asks only
for the scopes the IDE Surface publishes.

**Project.** An IDE Surface that attributes usage to projects lists your projects
(your Teams, each with a name and an id) when it issues your key, and again each
time the helper checks a cached key, so a Team you joined since shows. The helper looks
for a project in this order: `--project`; the `X-Agent-Stream-Project` named in the
committed `.claude/settings.json`; the project already in the folder's
`.claude/settings.local.json`, so running the helper again keeps it without asking.
A value names a project when it equals the project's id, or else the name of exactly
one of your projects, ignoring case. If two of your projects share that name, use the
id.

- A `--project` that names none of your projects stops the run and lists your
  projects as `name (id)`.
- A committed or existing value that names none of your projects is not used: the
  helper warns and tries the next one. A repository can therefore only choose among
  your own projects.
- With nothing usable named, your only project is used. With several, an interactive
  terminal lists them to choose from; outside one, the helper stops and asks you to
  pass `--project`.
- With no projects, no project is written, unless the IDE Surface requires every
  request to name one: then the helper stops and asks you to have your Agent Stream
  administrator add you to a Team.
- An IDE Surface that does not attribute usage to projects gets no project line, and
  `--project` is refused.

The project is written as its Team id, which survives a rename; the helper's output
shows its name.

## What it writes

In the folder's `.claude/settings.local.json` (created if missing, written
atomically with mode `0600`):

```json
{
  "env": {
    "ANTHROPIC_BASE_URL": "https://agent-stream.example.com/ide",
    "ANTHROPIC_CUSTOM_HEADERS": "X-Agent-Stream-Key: <your personal key>\nX-Agent-Stream-Project: 7d0c5a52-8f1e-4c3b-9a2d-1e5f6b7c8d90"
  }
}
```

- Every other key and environment variable already in the file is kept.
- Claude Code reads a single `ANTHROPIC_CUSTOM_HEADERS` value, and the local file
  overrides the committed `.claude/settings.json`. The helper therefore writes the
  header lines of the committed file, then your own header lines already in the local
  file (a committed header of the same name wins), then the personal-key line and the
  project line. Earlier personal-key and project lines are replaced. If the committed
  file names a different `ANTHROPIC_BASE_URL`, the helper warns, and the local file
  overrides it.
- The key header name comes from the IDE Surface. The helper refuses `Authorization`
  and `X-Api-Key`, which Claude Code sets itself.

In `${XDG_CONFIG_HOME:-~/.config}/agent-stream/claude-code-connect.json` (mode
`0600`, in a `0700` directory): your trusted endpoint and, per endpoint, the cached
personal key with its identity, issue time, expiry and projects.

On Windows, before writing either file, the helper gives only your account access to
it, with `whoami` and `icacls` from `%SystemRoot%\System32`. If that fails, it writes
nothing.

The committed `.claude/settings.json` is read only when it is a regular file, or a
symbolic link to one, of at most 1 MiB; otherwise the helper ignores it with a
warning. The same limits apply to `.claude/settings.local.json`, except that a
problem with it stops the run.

The helper prints who you signed in as, the project, the key's expiry and the
folder. It never prints the key.

## Keeping the key out of git

The personal key is yours alone: do not share it or commit it. When the folder is in
a git repository, the helper adds `.claude/settings.local.json` to the repository's
`info/exclude` file (not to `.gitignore`), even when another rule already ignores it,
and checks that git now ignores it. It refuses to write the key when:

- the file is already tracked by git;
- a `.gitignore` rule re-includes it;
- the exclude file, or its `info` folder, is a symbolic link or lies outside the
  repository's git directory;
- git cannot read the repository, for example because git reports dubious ownership;
- git is not on `PATH` and the folder or one of its parents has a `.git` entry.

The helper runs git from an absolute `PATH` entry outside the folder, never from the
folder itself.

## Renewal

Each run checks the cached key with `GET {personal_key_path}`, which also returns your
current projects. If Agent Stream no longer accepts it (for example because it was
revoked), the helper signs you in and issues a new one; if your access is disabled, it
stops with Agent Stream's message; if the check cannot be made, it warns and keeps the
cached key. Otherwise the cached key is reused until it
expires within 7 days, or within half its lifetime for keys that live less than two
weeks: a one-day key is reused for 12 hours. `--renew` always issues a new key.

Issuing a new key retires older ones: Agent Stream keeps only the newest previous key
alive. After a renewal, run the helper again in the other folders you connected; it
reuses the new cached key without signing in, and keeps each folder's project.

To disconnect a folder, remove `ANTHROPIC_BASE_URL` and `ANTHROPIC_CUSTOM_HEADERS` from its
`.claude/settings.local.json`.

## Troubleshooting

- **Certificate verification failed.** The helper always verifies TLS. Install the
  certificates your Python needs (for a python.org build on macOS, run its
  `Install Certificates.command`), or point `SSL_CERT_FILE` at your organisation's
  CA bundle.
- **The browser cannot reach `localhost`.** Use `--device-code`.
- **Errors from Agent Stream** (for example a refused sign-in) are shown with Agent
  Stream's own message. Only a rejected sign-in (HTTP 401) suggests signing in again.
- **git could not read the repository.** Run `git status` in the folder to see why;
  for dubious ownership, git's message names the `safe.directory` setting to add.

## Tests

From the root of this repository:

```bash
python3 -I -m unittest discover -s clients/claude-code-connect -p 'test_*.py'
```
