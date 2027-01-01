# claude-manager

A small, self-hosted idea board for working with [Claude Code](https://claude.com/claude-code)
across many projects. You write ideas down; agents pick them up, store a plan on them,
implement them and report back, all on the same record.

> [!WARNING]
> **There is no authentication.** Anyone who can reach the port can read, create, edit and
> re-status every record, through the web UI, the JSON API and the MCP endpoint alike.
> Run it on localhost or a private network (a VPN or tailnet) only, never on the public
> internet. Put an authenticating proxy in front of it first if you must expose it.

![The Ideas board with demo data: two ideas in verify with reports and screenshots, and a planned idea with its plan](docs/screenshot.png)

## What it does

- **Projects and ideas.** A project is a folder under one workspace root. An idea belongs to a
  project and has a kind (fix, feature, design, question, other), a goal, context and notes,
  and moves through `new → planned → in progress → verify → implemented` (or `abandoned`).
  An open idea can carry a one-line "waiting for" note, and one left in progress for a week is
  marked idle.
- **Links between ideas.** An idea can be **part of** another (one level; the parent shows how
  many parts are done) and **depend on** any number of others, across projects. Finished
  dependencies stop blocking by themselves. An idea's page also lists who mentions it as `#12`.
- **Plan, report, review.** An agent stores its plan on the idea before implementing it, writes
  a short report afterwards and moves the idea to `verify`. Review findings go back onto the
  idea and reopen it. Commit hashes are recorded too, so `git blame` leads back to the idea.
- **Generated prompts.** Every idea renders into a Markdown prompt (cd into the project, read its
  `CLAUDE.md`, then title, goal, context, notes, plan, review) that you can copy into a session.
- **MCP endpoint** at `/mcp/` (streamable HTTP) with tools to list, read, create, update and
  transition projects and ideas, and to attach screenshots and other files.
- **JSON API** at `/api/` with an OpenAPI 3.1 document and Swagger UI at `/api/docs/`.
- **Lookup hook** (`hooks/cm-lookup.py`): a Claude Code hook that injects the matching ideas into
  the session whenever a prompt names `#123`, a bare project name, or (on the first prompt) words
  from an idea's title.
- **Git status per project** (`sync_git_status`), an **activity feed**, a PWA manifest, and a
  JS-off fallback for every form.
- **Log redaction** at `/redact/` (optional): drop a log file, it is scrubbed in the request path
  and the redacted copy is written into a case folder on the server. The raw upload never
  touches disk. Covered: public IPs, emails, labelled usernames and display names (service
  accounts stay), MACs, URLs, Wi-Fi SSIDs, vendor API keys and
  tokens, JWTs, `Authorization` headers and passwords; VPN identities (WireGuard, Tailscale and
  Headscale, ZeroTier, OpenVPN); chat servers (Matrix, Zulip); JSON-lines exports (Loki,
  VictoriaLogs, Docker, journald); and Android logcat dumps, cut down to the VPN client's own
  process. `redact/log_redact.py` is also a stdlib-only CLI for scrubbing inside a pipe. The result
  shows the replaced words with their placeholders and the strings the leak check flagged; a saved
  log can be fixed (replace a string) or deleted from the screen.

## Docker

```bash
cd docker
docker compose up --build    # serves on :8080
```

Open <http://localhost:8080/>. Migrations run on start. The image runs as uid/gid 1000, so
bind-mount sources must be owned by uid 1000. See the comments in `docker/docker-compose.yml`
for mounting the workspace (for `sync_git_status`) and enabling `/redact/`.

## Configuration

Settings come from environment variables. A `.env` file next to `manage.py` (git-ignored,
plain `KEY=VALUE` lines) is read too; a variable set in the real environment wins.

| Variable | Default | Meaning |
|---|---|---|
| `DOMAIN` | *(empty)* | Comma-separated host names the server answers to, besides `localhost`/`127.0.0.1`. Each also becomes an `https://` CSRF trusted origin. |
| `CM_WORKSPACE_ROOT` | `/workspace` | The directory holding one folder per project. Prompts tell agents to `cd` to `<root>/<folder>` and read `<root>/CLAUDE.md`. |
| `CM_BASE_URL` | `http://localhost:8000` | How agents reach this server; named in MCP tool texts (e.g. the upload endpoint for large files). |
| `CM_GIT_WEB_HOST` | *(unset)* | Web address of your own git server, e.g. `https://git.example.org`. A commit on an idea links to `<host>/<owner>/<repo>/commit/<hash>`, read from the origin of whichever repo under `CM_WORKSPACE_ROOT` holds it. GitHub, GitLab and Codeberg origins need no setting. Unset: other repos show the bare hash. |
| `CM_GIT_WEB_BASE` | *(unset)* | Older form, `<host>/<owner>`: its host stands in for an unset `CM_GIT_WEB_HOST`. With no workspace mounted, commits link to `<base>/<folder>/commit/<hash>`. |
| `DISPLAY_TIME_ZONE` | `UTC` | Time zone of the activity feed. |
| `DB_PATH` | `db.sqlite3` | SQLite database file. |
| `LOG_ANALYSIS_ROOT` | *(unset)* | Enables `/redact/`: the directory that holds one folder per case. |
| `REDACT_STATE_DIR` | `.redact-state/` | Per-case salt and names list for `/redact/`. Must be writable and persistent (not a tmpfs). |
| `DEBUG` | `True` | The Docker image sets `False`; set it for any other production run. |
| `SECRET_KEY` | *(unset)* | Django's signing key. Unset with `DEBUG` off: a new random key at each start, which ends admin logins. |

For production, copy `claude_manager/production.py.example` to `claude_manager/production.py`
(git-ignored); it is imported at the end of `settings.py`.

## Connecting Claude Code

The examples below use `localhost:8000`, the manual installation's port; with Docker it is
`localhost:8080`. Register the MCP endpoint once, at user scope, so every project sees the tools:

```bash
claude mcp add --scope user --transport http claude-manager http://localhost:8000/mcp/
```

To install the lookup hook, link it into place and register it for `SessionStart` and
`UserPromptSubmit` in `~/.claude/settings.json`, pointing `CM_API` at your instance:

```bash
mkdir -p ~/.claude/hooks
ln -s "$PWD/hooks/cm-lookup.py" ~/.claude/hooks/cm-lookup.py
python3 hooks/cm-lookup.py --selftest
```

```json
{
  "env": { "CM_API": "http://localhost:8000/api/ideas/" },
  "hooks": {
    "SessionStart": [{ "hooks": [{ "type": "command", "command": "python3 ~/.claude/hooks/cm-lookup.py" }] }],
    "UserPromptSubmit": [{ "hooks": [{ "type": "command", "command": "python3 ~/.claude/hooks/cm-lookup.py" }] }]
  }
}
```

The hook also names the project a prompt's words point at (folder, path, tags; each
project once per session), so an agent does not search the disk for it. It reads the
projects from `/api/projects/`, which sits next to the ideas endpoint `CM_API` names.

The hook always exits 0; if the server is unreachable it injects a one-line note instead.
Its per-session state lives in `~/.cache/cm-lookup/` (`CM_LOOKUP_STATE` overrides it).

A workspace-level `CLAUDE.md` that tells agents to look up the matching idea first, store
plans on it and record reports and commits makes the loop work; the MCP tool descriptions
carry the same instructions.

## Finding a project

Projects carry `tags`: lowercase words (letters, digits and `: . _ + # -`) that make them
findable. Convention, not enforced: one `type:<x>` tag (`type:android-app`,
`type:web-service`, `type:cli`, `type:static-site`, ...) plus topic and alias words.
`list_projects` (MCP) and `GET /api/projects/` take `tag` (exact, repeat to require several)
and `q` (every word must occur in the folder, name, description or a tag, plural-insensitive;
best matches first, tag and folder hits ahead of description hits). `update_project` takes
`tags` (replace) or `tags_add` / `tags_remove`; the edit form takes a comma-separated list,
and a tag chip filters the Projects view.

## Manual installation

Requires Python 3.12+ and [uv](https://docs.astral.sh/uv/).

```bash
uv sync
uv run python manage.py migrate
uv run python manage.py seed_demo          # optional: demo projects and ideas
uv run python manage.py runserver 0.0.0.0:8000
```

Open <http://localhost:8000/>. Run the tests with `uv run python manage.py test`.

## License

MIT, see [LICENSE](LICENSE).
