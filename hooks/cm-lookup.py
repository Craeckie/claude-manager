#!/usr/bin/env python3
"""Claude Code hook: put matching claude-manager records in front of the model.

Registered for two events in ~/.claude/settings.json:

  SessionStart      -> one line: how many open ideas there are and how to name
                       one. It used to inject the whole open-idea index (~100
                       lines, re-sent after every /clear and compaction); the
                       per-prompt pass below already covers what that was for.
  UserPromptSubmit  -> injects the line of every `#id` the prompt names (open or
                       not), a bare project name's open ideas, and -- on the
                       first prompt of a session only -- the best fuzzy title
                       matches. An id already injected in this session is not
                       injected again. The model is told to get_idea the record
                       it needs, so full text is only fetched for that idea.
                       On every prompt it also names the project (folder, path,
                       tags) the prompt's words point at (#738), so nobody
                       searches the disk for it; each project once per session.
                       And the recurring tasks (#836) the prompt names by title
                       or as R<id>, each once per session; a prompt *about*
                       recurring tasks ("which recurring tasks are due?") gets
                       the whole list, due ones first. Nothing at SessionStart.

Per-session state (prompt count, injected ids) lives in STATE_DIR, keyed by the
harness's session_id; SessionStart clears the injected ids, since after a
compaction the earlier injections are no longer in context.

The harness runs this, not the model, so the lookup cannot be skipped. Any
failure (claude-manager down, bad JSON) degrades to a one-line note and exit 0
so a prompt is never blocked.
"""

import difflib
import json
import os
import re
import sys
import time
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

# CM_API is the instance's ideas endpoint; set it in ~/.claude/settings.json "env".
API_BASE = os.environ.get("CM_API", "http://localhost:8000/api/ideas/")
# full=0: compact rows, not full records (~800 KB of plans and reports per prompt).
# An older server ignores the parameter and sends full records, which short()
# still reads, so the hook works on either side of a redeploy.
API = API_BASE + "?open=1&full=0"
# The projects endpoint sits next to the ideas one (.../api/ideas/ -> .../api/projects/).
PROJECTS_API = API_BASE.rstrip("/").rsplit("/", 1)[0] + "/projects/"
# Recurring tasks (#836), as compact rows. An older server has no such endpoint: the
# fetch fails and the recurring part of the hook stays silent.
RECURRING_API = API_BASE.rstrip("/").rsplit("/", 1)[0] + "/recurring/?full=0"
MAX_RECURRING_LIST = 15
# Words that make a prompt a question about the recurring tasks themselves.
RECURRING_TOPIC_WORDS = {"recurring", "reoccurring", "recurrent", "wiederkehrend", "wiederkehrende",
                         "wiederkehrenden", "fällig", "fällige", "fälligen"}
RECURRING_REF_RE = re.compile(r"\bR(\d+)\b")
STATE_DIR = Path(os.environ.get("CM_LOOKUP_STATE", Path.home() / ".cache" / "cm-lookup"))
STATE_MAX_AGE_SECONDS = 7 * 24 * 3600
TIMEOUT = 3
MAX_MATCHES = 5
MAX_PROJECT_MATCHES = 3
FUZZY_THRESHOLD = 0.8

STOPWORDS = {
    "the", "and", "for", "with", "this", "that", "from", "into", "you", "your",
    "please", "can", "could", "should", "would", "let", "lets", "want", "need",
    "make", "add", "now", "then", "also", "just", "some", "all", "any", "one",
    "der", "die", "das", "und", "ein", "eine", "mit", "für", "von", "bitte",
    "ich", "wir", "mal", "noch", "auch", "bei", "auf", "zum", "zur",
}
# Words too generic to point at a project (only used for the project match).
PROJECT_STOPWORDS = {"thing", "things", "stuff", "project", "projects", "folder", "work", "type", "code"}


def fetch_open_ideas():
    with urllib.request.urlopen(API, timeout=TIMEOUT) as resp:
        return json.load(resp)


def fetch_projects():
    with urllib.request.urlopen(PROJECTS_API, timeout=TIMEOUT) as resp:
        return [
            {
                "folder": p["folder"],
                "name": p.get("name", ""),
                "tags": p.get("tags") or [],
                "root_path": p.get("root_path", ""),
                "code_dir": p.get("code_dir", ""),
            }
            for p in json.load(resp)
        ]


def fetch_recurring():
    with urllib.request.urlopen(RECURRING_API, timeout=TIMEOUT) as resp:
        return json.load(resp)


def fetch_idea(idea_id):
    with urllib.request.urlopen(f"{API_BASE}{idea_id}/", timeout=TIMEOUT) as resp:
        return json.load(resp)


def words(text):
    return [w for w in re.split(r"[^\w]+", text.lower()) if w]


def stem(w):
    """Narrow English-plural stemmer -- just enough for the words seen in idea
    titles, applied identically to prompt tokens and haystack words. See the
    plan on claude-manager idea #104 for why each rule is shaped this way."""
    if w.endswith("ies") and len(w) > 4:
        return w[:-3] + "y"
    if (w.endswith("xes") or w.endswith("ches") or w.endswith("shes")) and len(w) > 4:
        return w[:-2]
    if w.endswith("s") and not w.endswith("ss") and len(w) > 3:
        return w[:-1]
    return w


def haystack(idea):
    parts = [idea.get("project_folder", ""), idea.get("project_name", ""), idea.get("title", "")]
    hay = set(words(" ".join(parts)))
    return hay, {stem(h) for h in hay}


def token_hit(tok, hay, hay_stems):
    """Graded per-token match against a haystack, tiered by token length so
    short tokens can't win on fuzzy grounds alone. A fuzzy hit is always < 1.0
    -- callers must keep that invariant, since score()'s threshold is always
    >= 1 and relies on fuzzy credit only topping up exact/stem hits, never
    satisfying a threshold by itself."""
    if len(tok) <= 2:
        return 1.0 if tok in hay else 0.0
    if len(tok) == 3:
        return 1.0 if stem(tok) in hay_stems else 0.0
    if stem(tok) in hay_stems:
        return 1.0
    best = max((difflib.SequenceMatcher(None, tok, h).ratio() for h in hay), default=0.0)
    return best if best >= FUZZY_THRESHOLD else 0.0


def score(tokens, idea):
    hay, hay_stems = haystack(idea)
    return sum(token_hit(tok, hay, hay_stems) for tok in tokens)


def has_plan(idea):
    if "has_plan" in idea:
        return idea["has_plan"]
    return bool((idea.get("plan") or "").strip())


def age_text(stamp, now=None):
    """How long ago an ISO timestamp was ("5 min", "3 h", "4 days"), or None."""
    try:
        then = datetime.fromisoformat(stamp)
        if then.tzinfo is None:
            then = then.replace(tzinfo=timezone.utc)
        minutes = max(0, int(((now or datetime.now(timezone.utc)) - then).total_seconds() // 60))
    except (TypeError, ValueError):
        return None
    if minutes < 60:
        return f"{minutes} min"
    return f"{minutes // 60} h" if minutes < 48 * 60 else f"{minutes // (24 * 60)} days"


def short(idea, with_goal=False):
    plan = ", has plan" if has_plan(idea) else ""
    status = idea["status"].replace("_", " ")
    line = f"- #{idea['id']} [{idea['project_folder']}] {idea['title']} ({status}{plan})"
    # An older server sends neither field.
    if idea["status"] == "in_progress":
        age = age_text(idea.get("updated_at"))
        changed = f"last change {age} ago, " if age else ""
        line += f" — {changed}another session may be on it"
    if idea.get("waiting_for"):
        line += f" — waiting for {idea['waiting_for']}"
    goal = " ".join((idea.get("goal") or "").split())
    if with_goal and goal:
        line += " — " + (goal if len(goal) <= 120 else goal[:117] + "...")
    return line


def emit(event, text):
    print(json.dumps({"hookSpecificOutput": {"hookEventName": event, "additionalContext": text}}))


def load_state(session_id):
    if not session_id:
        return {"prompts": 0, "injected": []}
    try:
        return json.loads((STATE_DIR / f"{session_id}.json").read_text())
    except Exception:
        return {"prompts": 0, "injected": []}


def save_state(session_id, state):
    if not session_id:
        return
    try:
        STATE_DIR.mkdir(parents=True, exist_ok=True)
        (STATE_DIR / f"{session_id}.json").write_text(json.dumps(state))
    except Exception:
        pass


def prune_state():
    cutoff = time.time() - STATE_MAX_AGE_SECONDS
    try:
        for f in STATE_DIR.glob("*.json"):
            if f.stat().st_mtime < cutoff:
                f.unlink()
    except Exception:
        pass


def project_haystack(project):
    """(strong, weak, whole) for one project. strong: stems of the words in its folder,
    name and topic tags; weak: stems of its `type:` tags' words (generic -- "android",
    "app" -- so they count half); whole: its folder and tags as written, so a short alias
    tag like "th" can be hit by a two-letter word."""
    strong, weak = set(), set()
    tags = [t.lower() for t in project.get("tags", [])]
    for text in (project["folder"], project.get("name", ""), *[t for t in tags if not t.startswith("type:")]):
        strong |= {stem(w) for w in words(text)}
    for tag in tags:
        if tag.startswith("type:"):
            weak |= {stem(w) for w in words(tag[len("type:"):])}
    whole = {project["folder"].lower(), *tags}
    return strong, weak - strong, whole


def project_matches(projects, text):
    """The projects a prompt's words point at, best first, or [] when nothing is clear.

    Every token that is a word of a project's folder, name or topic tag counts 1 (a
    `type:` tag word 0.5). A prompt of more than two words needs two tokens' worth, and when more than MAX_PROJECT_MATCHES projects tie it is too vague
    to name any (a word that tags five projects)."""
    tokens = [w for w in words(text) if w not in STOPWORDS and w not in PROJECT_STOPWORDS and not w.isdigit()]
    if not tokens:
        return []
    scored = []
    for project in projects:
        strong, weak, whole = project_haystack(project)
        total, strong_hits = 0.0, 0
        for tok in set(tokens):
            if len(tok) <= 2:
                hit = 1.0 if tok in whole else 0.0
            elif stem(tok) in strong or tok in whole:
                hit = 1.0
            elif stem(tok) in weak:
                hit = 0.5
            else:
                hit = 0.0
            total += hit
            strong_hits += hit == 1.0
        # Generic type words ("android", "app") only top up a topic/folder/name hit.
        if strong_hits:
            scored.append((total, project))
    if not scored:
        return []
    scored.sort(key=lambda t: (-t[0], t[1]["folder"]))
    best = scored[0][0]
    # Flat, not _prompt_threshold(): that grows with every filler word of a long prompt, but
    # a hit on a project's folder, name or tag is rare and specific on its own.
    if best < (1 if len(set(tokens)) <= 2 else 2):
        return []
    near = [p for s, p in scored if s >= best - 0.5]
    return near if len(near) <= MAX_PROJECT_MATCHES else []


def project_line(project):
    where = project.get("root_path") or project["folder"]
    code = f", code in {project['code_dir']}/" if project.get("code_dir") else ""
    tags = f" — tags {', '.join(project['tags'])}" if project.get("tags") else ""
    return f"- {project['folder']} ({where}{code}){tags}"


def session_start(ideas, session_id=None):
    # A compaction keeps the session id but drops what was injected earlier, so
    # the dedupe set starts over; the prompt count does not (the conversation
    # has not restarted, so fuzzy matching stays off).
    state = load_state(session_id)
    state["injected"] = []
    state["injected_projects"] = []
    save_state(session_id, state)
    prune_state()
    projects = {i["project_folder"] for i in ideas}
    emit(
        "SessionStart",
        f"claude-manager: {len(ideas)} open ideas in {len(projects)} projects. A `#id` in a message "
        "injects that idea's line (then get_idea it); a bare project name lists its open ideas.",
    )


def prompt_submit(ideas, prompt, session_id=None):
    state = load_state(session_id)
    text = prompt_context(
        ideas, prompt, state, fetch_idea, lambda: cached_projects(state),
        lambda fresh=False: recurring_source(state, fresh),
    )
    save_state(session_id, state)
    if text:
        emit("UserPromptSubmit", text)


def cached_projects(state):
    """The project list, fetched once per session and kept in the session state."""
    if "projects" not in state:
        try:
            state["projects"] = fetch_projects()
        except Exception:
            return []  # not cached: the next prompt tries again
    return state["projects"]


def recurring_source(state, fresh=False):
    """The recurring task rows: cached for the session for matching titles, fetched
    fresh when the prompt asks about the tasks themselves (due-ness changes)."""
    if fresh or "recurring" not in state:
        try:
            state["recurring"] = fetch_recurring()
        except Exception:
            return state.get("recurring", [])  # not cached: the next prompt tries again
    return state["recurring"]


def recurring_line(task):
    cadence = f"every {task['cadence_days']} days" if task.get("cadence_days") else "on request"
    bits = [cadence]
    if task.get("due"):
        bits.append("DUE")
    if task.get("open_run_id"):
        bits.append(f"open run #{task['open_run_id']}")
    elif task.get("last_run_id"):
        when = (task.get("last_run_at") or "")[:10]
        bits.append(f"last run #{task['last_run_id']} {when} ({task.get('last_run_status')})")
    else:
        bits.append("never run")
    return f"- R{task['id']} [{task['project_folder']}] {task['title']} — {', '.join(bits)}"


def recurring_matches(tasks, text):
    """The tasks a prompt names by title, best first. A hit must include a word of the
    title (a project word alone only tops it up) and, in a prompt of two or more words,
    be worth two words; near-ties of the best are kept."""
    tokens = {w for w in words(text) if w not in STOPWORDS and w not in PROJECT_STOPWORDS and not w.isdigit()}
    if not tokens:
        return []
    scored = []
    for task in tasks:
        title = set(words(task.get("title", "")))
        proj = set(words(f"{task.get('project_folder', '')} {task.get('project_name', '')}"))
        title_stems, proj_stems = {stem(w) for w in title}, {stem(w) for w in proj}
        total, title_hits = 0.0, 0.0
        for tok in tokens:
            t_hit = token_hit(tok, title, title_stems)
            total += max(t_hit, token_hit(tok, proj, proj_stems))
            title_hits += t_hit
        if title_hits >= 1 and total >= min(2, len(tokens)):
            scored.append((total, task))
    if not scored:
        return []
    scored.sort(key=lambda t: (-t[0], t[1]["id"]))
    best = scored[0][0]
    return [t for s, t in scored if s >= best - 0.5][:MAX_MATCHES]


def recurring_context(text, state, get_recurring, explicit_idea=False):
    """Lines about recurring tasks for one prompt, or []. Never raises."""
    try:
        if set(words(text)) & RECURRING_TOPIC_WORDS:
            tasks = get_recurring(fresh=True)
            if not tasks:
                return []
            listed = tasks[:MAX_RECURRING_LIST]
            out = [
                f"claude-manager: {len(tasks)} recurring task(s), due first (get_recurring / list_recurring "
                "for details). To do one: run_recurring(task_id), then work on the idea it returns. "
                "Don't write a new idea for recurring work."
            ]
            out.extend(recurring_line(t) for t in listed)
            if len(tasks) > len(listed):
                out.append(f"- … {len(tasks) - len(listed)} more: list_recurring")
            return out
        tasks = get_recurring()
        if not tasks:
            return []
        seen = set(state.get("injected_recurring", []))
        by_id = {t["id"]: t for t in tasks}
        named = [by_id[int(m)] for m in RECURRING_REF_RE.findall(text) if int(m) in by_id]
        hits = named or ([] if explicit_idea else recurring_matches(tasks, text))
        hits = [t for t in {t["id"]: t for t in hits}.values() if t["id"] not in seen]
        if not hits:
            return []
        state["injected_recurring"] = sorted(seen | {t["id"] for t in hits})
        out = [
            "claude-manager: recurring task match. If the message asks to do one of these, start a run "
            "with run_recurring(task_id) and work on the idea it returns (if a run is already open, "
            "run_recurring refuses and names it: work on that idea); if none fits, ignore this."
        ]
        out.extend(recurring_line(t) for t in hits)
        return out
    except Exception:  # the hook must never block a prompt
        return []


def prompt_context(ideas, prompt, state, fetch, get_projects=lambda: [], get_recurring=lambda fresh=False: []):
    """The text to inject for one prompt, or None. Updates `state` in place:
    counts the prompt and records every id (and project) it injects."""
    stripped = prompt.strip()
    if not stripped or stripped.startswith("/"):
        return None
    first = state.get("prompts", 0) == 0
    state["prompts"] = state.get("prompts", 0) + 1
    injected = set(state.get("injected", []))
    norm = re.sub(r"[\s_]+", "-", stripped.lower())
    folders = {i["project_folder"].lower(): i["project_folder"] for i in ideas}
    names = {i["project_name"].lower(): i["project_folder"] for i in ideas}
    # Initials of a hyphenated folder ("cm" -> claude-manager), only when unambiguous.
    acronyms = {}
    for folder in set(folders.values()):
        parts = folder.split("-")
        if len(parts) >= 2 and all(parts):
            acronyms.setdefault("".join(p[0] for p in parts).lower(), set()).add(folder)
    acronym = acronyms.get(norm)
    bare = folders.get(norm) or names.get(stripped.lower()) or (
        next(iter(acronym)) if acronym and len(acronym) == 1 else None
    )
    if bare:
        mine = [i for i in ideas if i["project_folder"] == bare]
        out = [
            f"claude-manager: `{bare}` has {len(mine)} open idea(s). Bare project name = pick one: "
            "present these with AskUserQuestion now (multi-select, `#id title` as label, goal as "
            "description, split across questions if more than 4); no get_idea until one is chosen; "
            "do not start implementing.",
        ]
        out.extend(short(i, with_goal=True) for i in mine)
        return "\n".join(out)

    ids = sorted({int(m) for m in re.findall(r"#(\d+)", stripped)})
    if ids:
        # An explicit #id is the reference; fuzzy title matches next to it are noise.
        by_id = {i["id"]: i for i in ideas}
        matches = []
        for iid in ids:
            if iid in injected:
                continue
            try:
                matches.append(by_id.get(iid) or fetch(iid))
            except Exception:
                pass
    else:
        matches = fuzzy_matches(ideas, stripped) if first else []
    matches = [i for i in matches if i["id"] not in injected]
    out = []
    if matches:
        state["injected"] = sorted(injected | {i["id"] for i in matches})
        out.append(
            f"claude-manager: {len(matches)} idea(s) match this message. If one is what it means, "
            "call get_idea on it and work on that record; if none fits, say so."
        )
        out.extend(short(i) for i in matches)
    if not ids:
        # An explicit #id names its project already; otherwise name the one the words point at.
        seen = set(state.get("injected_projects", []))
        try:
            candidates = project_matches(get_projects(), stripped)
        except Exception:  # the hook must never block a prompt
            candidates = []
        hits = [p for p in candidates if p["folder"] not in seen]
        if hits:
            state["injected_projects"] = sorted(seen | {p["folder"] for p in hits})
            out.append(
                "claude-manager: project match -- work in the listed folder; never search the disk "
                "for a project (list_projects(q=...) finds others):"
            )
            out.extend(project_line(p) for p in hits)
    out.extend(recurring_context(stripped, state, get_recurring, explicit_idea=bool(ids)))
    return "\n".join(out) or None


def fuzzy_matches(ideas, text):
    tokens = [w for w in words(text) if w not in STOPWORDS and not w.isdigit()]
    scored = [(s, i) for i in ideas if (s := score(tokens, i))]
    if not scored:
        return []
    n = len(tokens)
    threshold = _prompt_threshold(tokens)
    scored.sort(key=lambda t: (-t[0], t[1]["id"]))
    best = scored[0][0]
    # A full match (every token hit) makes weaker partial matches noise; otherwise keep near-ties.
    floor = best if best >= n else best - 1
    return [i for s, i in scored if s >= threshold and s >= floor][:MAX_MATCHES]


def _prompt_threshold(tokens):
    n = len(tokens)
    return 1 if n <= 2 else min(n, 2 + n // 5)


def selftest():
    """Regression net for score()/stem()/token_hit(), run offline against
    fixed haystacks. See the verification section of claude-manager idea #104
    for what each case is checking."""
    failures = []

    def check(cond, msg):
        if not cond:
            failures.append(msg)

    check(stem("cases") == stem("case"), "stem(cases) != stem(case)")
    check(stem("releases") == stem("release"), "stem(releases) != stem(release)")
    check(stem("boxes") == stem("box"), "stem(boxes) != stem(box)")
    check(stem("proxies") == stem("proxy"), "stem(proxies) != stem(proxy)")
    check(stem("not") != stem("notes"), "stem(not) == stem(notes)")

    idea17 = {"project_folder": "claude-manager", "project_name": "Claude Idea Manager", "title": "Per-project notes"}
    tokens1 = [w for w in words("Oh why did the Claude Manager hook not work?") if w not in STOPWORDS and not w.isdigit()]
    s1 = score(tokens1, idea17)
    check(s1 < _prompt_threshold(tokens1), f"repro1 (false positive): score {s1} still clears threshold")

    idea97 = {"project_folder": "MusicBox", "project_name": "MusicBox", "title": "List of proxies"}
    tokens2 = words("Proxy")
    s2 = score(tokens2, idea97)
    check(s2 >= _prompt_threshold(tokens2), f"repro2 (false negative): score {s2} below threshold")

    idea_logging = {"project_folder": "router", "project_name": "Router", "title": "Logging"}
    s3 = score(words("login"), idea_logging)
    check(s3 < 1, f"fuzzy invariant: login/logging scored {s3} (must stay < 1)")

    idea_hooks = {"project_folder": "x", "project_name": "x", "title": "hooks feature"}
    s4 = score(words("hook"), idea_hooks)
    check(s4 >= 1, f"stem match: hook/hooks scored {s4} (should be >= 1)")

    hay, hay_stems = haystack(idea17)
    hit_not = token_hit("not", hay, hay_stems)
    hit_claude = token_hit("claude", hay, hay_stems)
    check(hit_not == 0.0, f"not/notes should contribute 0, got {hit_not}")
    check(hit_claude == 1.0, f"claude/claude should contribute 1.0, got {hit_claude}")
    check(hit_not < hit_claude, "not/notes must score lower than an exact hit")

    # #244: when the per-prompt pass injects anything.
    def row(iid, title, folder="shopping"):
        return {"id": iid, "project_folder": folder, "project_name": folder, "title": title,
                "status": "new", "has_plan": False, "goal": ""}

    open_ideas = [row(241, "Case for the ESP32 Zigbee board"), row(244, "Reduce context", "claude-manager")]
    fetched = []

    def fake_fetch(iid):
        fetched.append(iid)
        return row(iid, "Closed idea")

    state = {"prompts": 0, "injected": []}
    out = prompt_context(open_ideas, "the esp32 zigbee case", state, fake_fetch)
    check(out and "#241" in out, f"first prompt: fuzzy match expected, got {out!r}")
    out = prompt_context(open_ideas, "now the zigbee case again", state, fake_fetch)
    check(out is None, f"later prompt: no fuzzy matching expected, got {out!r}")
    out = prompt_context(open_ideas, "#244 please", state, fake_fetch)
    check(out and "#244" in out and "#241" not in out, f"#id on a later prompt: expected #244 only, got {out!r}")
    out = prompt_context(open_ideas, "back to #244", state, fake_fetch)
    check(out is None, f"repeated #id: expected dedupe, got {out!r}")
    out = prompt_context(open_ideas, "what about #12", state, fake_fetch)
    check(out and "#12" in out and fetched == [12], f"closed #id: expected fetch by id, got {out!r} {fetched}")
    out = prompt_context(open_ideas, "#241 esp32 zigbee", {"prompts": 0, "injected": []}, fake_fetch)
    check(out and out.count("\n- #") == 1, f"#id suppresses fuzzy extras, got {out!r}")
    out = prompt_context(open_ideas, "shopping", {"prompts": 5, "injected": [241]}, fake_fetch)
    check(out and "#241" in out and "AskUserQuestion" in out, f"bare project name always lists, got {out!r}")
    check(has_plan({"plan": "x"}) and not has_plan({"has_plan": False, "plan": "x"}),
          "has_plan must prefer the row flag and fall back to a full record's plan")

    # #738: the project match, on every prompt and not just the first.
    def proj(folder, name, tags, code_dir=""):
        return {"folder": folder, "name": name, "tags": tags, "root_path": f"/ws/{folder}", "code_dir": code_dir}

    projects = [
        proj("recipe-pdf", "Recipe PDF generator", ["recipes", "pdf", "type:web-service"]),
        proj("cook-notes", "Cooking notes", ["recipes", "django", "type:web-service"]),
        proj("thermo", "Thermostat control", ["th", "thermostat", "heating", "type:infra"]),
        proj("parcel-watch", "Parcel tracker", ["shipping", "type:android-app"], "app"),
        proj("skywatch", "Weather", ["weather", "type:android-app"], "app"),
        proj("beatbox", "BeatBox", ["music", "type:android-app"], "app"),
    ]

    def pm(text):
        return [p["folder"] for p in project_matches(projects, text)]

    check(pm("the recipe PDF thing") == ["recipe-pdf"], f"two topic words: {pm('the recipe PDF thing')}")
    check(pm("my TH heating automation") == ["thermo"], f"alias + topic: {pm('my TH heating automation')}")
    check(pm("heating") == ["thermo"], f"one-word topic: {pm('heating')}")
    long_prompt = "the recipe PDF thing is broken for the new passage"
    check(pm(long_prompt) == ["recipe-pdf"], f"filler words must not raise the bar, got {pm(long_prompt)}")
    check(pm("the parcel app") == ["parcel-watch"], f"plural stem + weak type word: {pm('the parcel app')}")
    check(pm("recipes") == ["cook-notes", "recipe-pdf"], f"a tag shared by two projects names both, got {pm('recipes')}")
    check(pm("android app") == [], f"generic type words alone must not name a project, got {pm('android app')}")
    check(pm("please fix the typo in the readme and push it") == [], "common words must not match")
    check(pm("I thought about the weather yesterday while we were rewriting the whole importer and its tests")
          == [], "one incidental topic word in a long prompt must not match")
    check(pm("th") == ["thermo"], "a two-letter alias matches only as a whole tag")
    check(pm("the th thing") == ["thermo"], f"alias in a short prompt, got {pm('the th thing')}")
    check(pm("shall we") == [], "stopword-ish short prompt")

    # #951: an In progress idea and a waiting note are called out; an older server's
    # rows carry neither updated_at nor waiting_for.
    row = {"id": 9, "project_folder": "p", "title": "T", "status": "in_progress", "has_plan": True}
    stamp = (datetime.now(timezone.utc) - timedelta(hours=2, minutes=5)).isoformat()
    check(short({**row, "updated_at": stamp}) ==
          "- #9 [p] T (in progress, has plan) — last change 2 h ago, another session may be on it",
          f"in progress line: {short({**row, 'updated_at': stamp})!r}")
    check(short(row).endswith("has plan) — another session may be on it"), f"no updated_at: {short(row)!r}")
    check(short({**row, "status": "planned", "waiting_for": "you: merge"}).endswith(
        "(planned, has plan) — waiting for you: merge"), "waiting note")
    check(age_text("nonsense") is None and age_text(None) is None, "a bad timestamp is skipped")
    fixed = datetime(2025, 1, 15, 12, 0, tzinfo=timezone.utc)
    for stamp, expected in (("2025-01-15T11:30:00+00:00", "30 min"), ("2025-01-14T12:00:00+00:00", "24 h"),
                            ("2025-01-10T12:00:00+00:00", "5 days")):
        check(age_text(stamp, fixed) == expected, f"age of {stamp}: {age_text(stamp, fixed)!r}")

    state = {"prompts": 3, "injected": []}
    out = prompt_context(open_ideas, "the recipe PDF thing", state, fake_fetch, lambda: projects)
    check(out and "recipe-pdf (/ws/recipe-pdf)" in out, f"project line on a later prompt, got {out!r}")
    out = prompt_context(open_ideas, "the recipe PDF thing again", state, fake_fetch, lambda: projects)
    check(out is None, f"a project is injected once per session, got {out!r}")
    out = prompt_context(open_ideas, "the parcel app", state, fake_fetch, lambda: projects)
    check(out and "code in app/" in out, f"two-repo hint, got {out!r}")
    out = prompt_context(open_ideas, "#244 the recipe PDF thing", {"prompts": 3, "injected": []}, fake_fetch,
                         lambda: projects)
    check(out and "project match" not in out, f"an explicit #id skips the project match, got {out!r}")
    out = prompt_context(open_ideas, "the heating thing", {"prompts": 3, "injected": []}, fake_fetch,
                         lambda: (_ for _ in ()).throw(RuntimeError("down")))
    check(out is None, f"a failing project source must degrade to nothing, got {out!r}")

    # #836: recurring tasks, matched by title or R<id>; listed when the prompt is about them.
    def task(tid, title, folder, **extra):
        return {"id": tid, "title": title, "project_folder": folder, "project_name": folder,
                "cadence_days": None, "due": False, "last_run_id": None, "last_run_at": None,
                "last_run_status": None, "open_run_id": None, **extra}

    tasks = [
        task(1, "Sync with upstream", "notes-fork"),
        task(2, "Release", "parcel-watch"),
        task(3, "Release", "beatbox"),
        task(4, "Price check for the heat pump", "shopping", cadence_days=7, due=True),
    ]

    def rm(text):
        return [t["id"] for t in recurring_matches(tasks, text)]

    check(rm("sync notes-fork with upstream") == [1], f"title + project: {rm('sync notes-fork with upstream')}")
    check(rm("release beatbox") == [3], f"release + project picks one: {rm('release beatbox')}")
    check(rm("do the heat pump price check again") == [4], f"title words: {rm('do the heat pump price check again')}")
    check(rm("beatbox crashes on start") == [], "a project word alone is not a task match")
    check(rm("please check the logs") == [], "one generic title word in a longer prompt must not match")

    def rc(text, state=None, source=lambda fresh=False: tasks):
        return recurring_context(text, state if state is not None else {}, source)

    out = rc("run R2 please")
    check(len(out) == 2 and out[1].startswith("- R2 [parcel-watch]"), f"R<id> reference, got {out!r}")
    check(rc("the R290 model") == [], "an R<number> that is no task id is ignored")
    st = {}
    check(rc("release beatbox", st) and rc("release beatbox again", st) == [], "a task is injected once per session")
    out = rc("which recurring tasks are due?")
    check(len(out) == 5 and "run_recurring" in out[0] and "- R4 [shopping]" in out[4] and "DUE" in out[4],
          f"a prompt about recurring tasks lists them all, got {out!r}")
    check(rc("which recurring tasks are due?", source=lambda fresh=False: (_ for _ in ()).throw(OSError())) == [],
          "a failing source degrades to nothing")
    out = prompt_context(open_ideas, "#244 release beatbox", {"prompts": 3, "injected": []}, fake_fetch,
                         lambda: [], lambda fresh=False: tasks)
    check(out and "R3" not in out, f"an explicit #id skips the recurring title match, got {out!r}")
    out = prompt_context(open_ideas, "release beatbox", {"prompts": 3, "injected": []}, fake_fetch,
                         lambda: [], lambda fresh=False: tasks)
    check(out and "- R3 [beatbox] Release" in out and "run_recurring" in out, f"prompt_context wiring, got {out!r}")

    if failures:
        for f in failures:
            print(f"SELFTEST FAIL: {f}", file=sys.stderr)
        sys.exit(1)
    print("selftest OK")
    sys.exit(0)


def main():
    if "--selftest" in sys.argv[1:]:
        selftest()
        return
    try:
        payload = json.load(sys.stdin)
    except Exception:
        payload = {}
    event = payload.get("hook_event_name") or ("UserPromptSubmit" if "prompt" in payload else "SessionStart")
    try:
        ideas = fetch_open_ideas()
    except Exception as exc:  # never block the prompt
        emit(event, f"claude-manager lookup hook: could not reach {API} ({exc.__class__.__name__}); "
                    "query the claude-manager MCP tools yourself before starting.")
        return
    session_id = payload.get("session_id")
    if event == "UserPromptSubmit":
        prompt_submit(ideas, payload.get("prompt", ""), session_id)
    else:
        session_start(ideas, session_id)


if __name__ == "__main__":
    main()
