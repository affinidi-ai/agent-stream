# Claude Code connect

`agent_stream_connect.py` connects Claude Code in a repository to an Agent Stream
**IDE Surface** when you use Claude Code in a terminal, signed in with your own
claude.ai seat. The IDE Surface passes Claude Code's requests through to Anthropic
and needs two extra headers to know who you are and which project the work is for:
your **personal key** and the **project** name.

The helper signs you in with Microsoft Entra ID, asks the IDE Surface for a personal
key, and writes the endpoint, the key and the project into the repository's
`.claude/settings.local.json`.

If you use VS Code, the Agent Stream Connector's **"Agent Stream: Connect Claude
Code to this workspace"** command does the same; see
[`clients/vscode-agent-stream`](../vscode-agent-stream/README.md#claude-code).

## Prerequisites

- Python 3.9 or later. Only the standard library is used; there is nothing to
  install.
- `git`, to keep the settings file out of version control.
- The IDE Surface must issue personal keys: its bootstrap document
  (`GET {endpoint}/.well-known/agent-stream`) carries `personal_key_path`.
- The Entra app registration the IDE Surface publishes for client sign-in must:
  - allow `http://localhost` as a redirect URI on the **Mobile and desktop
    applications** platform (public client), for the default browser sign-in;
  - set **Allow public client flows** to **Yes**, for `--device-code` sign-in.

## Usage

```bash
clients/claude-code-connect/agent_stream_connect.py --url https://gateway.example.com/ide
```

```text
agent_stream_connect.py [--url URL] [--project NAME] [--dir PATH] [--device-code] [--renew]
```

| Option | Effect |
| --- | --- |
| `--url URL` | The IDE Surface Access Point URL. It is validated and saved as your trusted endpoint, so later runs need no `--url`. |
| `--project NAME` | The project (one of your Teams) this folder's usage counts against. |
| `--dir PATH` | The folder to connect. Defaults to the root of the current git repository, or the current directory outside one. |
| `--device-code` | Sign in with a device code instead of a browser redirect, for example over SSH. |
| `--renew` | Issue a new personal key even if the cached one is still valid. |

The endpoint must be `https`; plain `http` is accepted only for `localhost`,
`127.0.0.1` and `::1`, for local testing. URLs with embedded credentials, a query or
a fragment are refused. The endpoint is only ever taken from `--url` or from the one
you saved earlier, never from the repository, so a repository cannot send your
Entra sign-in to another server.

**Sign-in.** By default the helper opens your browser for an authorization code
sign-in with PKCE and receives the answer on `http://localhost:<port>/`, served on
`127.0.0.1` only, for up to 5 minutes. The sign-in URL is also printed in case the
browser does not open. With `--device-code` it prints Entra's instructions and a
code to enter at the Microsoft device login page instead. Either way it asks only
for the scopes the IDE Surface publishes.

**Project.** The project is, in order: `--project`; the `X-Agent-Stream-Project`
named in the committed `.claude/settings.json`; your only project, if you have
exactly one. Otherwise, in an interactive terminal it lists your projects to choose
from, and outside one it stops and asks you to pass `--project`. With no projects
and none named, no project header is written. A project that is not one of yours
is written with a warning, because the gateway refuses it.

## What it writes

In the folder's `.claude/settings.local.json` (created if missing, written
atomically with mode `0600`):

```json
{
  "env": {
    "ANTHROPIC_BASE_URL": "https://gateway.example.com/ide",
    "ANTHROPIC_CUSTOM_HEADERS": "X-Agent-Stream-Key: <your personal key>\nX-Agent-Stream-Project: payments"
  }
}
```

- Every other key and environment variable already in the file is kept.
- Claude Code reads a single `ANTHROPIC_CUSTOM_HEADERS` value, and the local file
  overrides the committed `.claude/settings.json`. The helper therefore starts from
  the header lines in the committed file, drops any personal-key or project line,
  and adds yours. If the committed file names a different `ANTHROPIC_BASE_URL`, the
  helper warns, and the local file overrides it.
- The key header name comes from the IDE Surface.

In `${XDG_CONFIG_HOME:-~/.config}/agent-stream/claude-code-connect.json` (mode
`0600`, in a `0700` directory): your trusted endpoint and, per endpoint, the cached
personal key with its identity, expiry and projects.

The helper prints who you signed in as, the project, the key's expiry and the
folder. It never prints the key.

## Keeping the key out of git

The personal key is yours alone: do not share it or commit it. If the folder is in
a git repository and nothing ignores `.claude/settings.local.json` yet, the helper
adds it to the repository's `info/exclude` file (not to `.gitignore`), and checks
that git now ignores it. It refuses to write the key when the file is already
tracked by git, or when a `.gitignore` rule re-includes it.

## Renewal

The cached key is reused while it expires more than 7 days from now, so running the
helper again signs you in only when the key is close to expiry (or with `--renew`).
Issuing a new key retires older ones: the gateway keeps only the newest previous key
alive. After a renewal, run the helper again in the other folders you connected; it
reuses the new cached key without signing in.

To disconnect a folder, remove `ANTHROPIC_BASE_URL` and `ANTHROPIC_CUSTOM_HEADERS` from its
`.claude/settings.local.json`.

## Troubleshooting

- **Certificate verification failed.** The helper always verifies TLS. Install the
  certificates your Python needs (for a python.org build on macOS, run its
  `Install Certificates.command`), or point `SSL_CERT_FILE` at your organisation's
  CA bundle.
- **The browser cannot reach `localhost`.** Use `--device-code`.
- **Errors from the gateway** (for example a refused sign-in) are shown with the
  gateway's own message.

## Tests

```bash
cd clients/claude-code-connect
python3 -I -m unittest
```
