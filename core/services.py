"""Operations on Project and Idea. No HTTP, no JSON-RPC, no ORM access outside this module.

`core/api.py` and `core/mcp.py` are adapters over these functions: they parse a request,
call one function here, and shape the result. A new operation is added once, here, and
surfaces in both places.
"""

import mimetypes
import os
import re
import subprocess
from datetime import datetime, timezone as dt_timezone
from pathlib import Path

from django.core.files.base import ContentFile
from django.db.models import Q
from django.utils import timezone

from . import links
from .forms import IdeaEditForm, IdeaForm, ProjectForm, RecurringTaskForm
from .models import (
    APPENDABLE_FIELDS,
    Artifact,
    ARTIFACT_EXTENSIONS,
    FieldRevision,
    Idea,
    OPEN_IDEA_STATUSES,
    Project,
    RecurringTask,
    REVISION_FIELDS,
    Screenshot,
    SCREENSHOT_EXTENSIONS,
    normalize_tags,
)

STATUS_TIMEOUT_SECONDS = 5

# 10 MB: generous enough for a full-page screenshot, small enough that a runaway
# upload cannot fill the disk out from under an unauthenticated endpoint.
SCREENSHOT_MAX_BYTES = 10 * 1024 * 1024

# 2 MB: the MCP add_artifact tool takes the file as base64 in the tool call itself, so
# the model has to emit every byte -- fine for a log excerpt or a spec, not for an APK.
# Larger files go through the multipart API endpoint instead (ARTIFACT_MAX_BYTES).
MCP_ARTIFACT_MAX_BYTES = 2 * 1024 * 1024

# 200 MB: the multipart API endpoint streams straight to disk (FILE_UPLOAD_MAX_MEMORY_SIZE),
# so it can take a real APK/AAB without the DATA_UPLOAD_MAX_MEMORY_SIZE cap on non-multipart
# bodies coming anywhere near it.
ARTIFACT_MAX_BYTES = 200 * 1024 * 1024

# A text artifact read back through read_artifact is capped independently of the
# upload size limits above -- this bounds what gets stuffed into a tool result, not
# what can be stored.
ARTIFACT_READ_TEXT_MAX_BYTES = 256 * 1024


class ServiceError(Exception):
    pass


class NotFound(ServiceError):
    pass


class Invalid(ServiceError):
    pass


class ValidationFailed(ServiceError):
    def __init__(self, errors):
        self.errors = errors
        super().__init__("validation failed")


def _resolve_project(ref):
    # An int, or a string of only digits, is a pk; anything else is a folder value.
    # This lets a session working in <workspace>/MusicBox call list_ideas(project="MusicBox")
    # without first looking up an id.
    is_pk = isinstance(ref, int) or (isinstance(ref, str) and ref.isdigit())
    try:
        if is_pk:
            return Project.objects.get(pk=int(ref))
        return Project.objects.get(folder=ref)
    except Project.DoesNotExist:
        raise NotFound(f"no project with {'id' if is_pk else 'folder'} {ref!r}")


def _get_idea(idea_id):
    try:
        return (
            Idea.objects.select_related("project")
            .prefetch_related("screenshots", "artifacts")
            .get(pk=idea_id)
        )
    except Idea.DoesNotExist:
        raise NotFound(f"no idea with id {idea_id!r}")


def _get_screenshot(screenshot_id):
    try:
        return Screenshot.objects.select_related("idea", "idea__project").get(pk=screenshot_id)
    except Screenshot.DoesNotExist:
        raise NotFound(f"no screenshot with id {screenshot_id!r}")


def _get_artifact(artifact_id):
    try:
        return Artifact.objects.select_related("idea", "idea__project").get(pk=artifact_id)
    except Artifact.DoesNotExist:
        raise NotFound(f"no artifact with id {artifact_id!r}")


def _reject_unknown_keys(data, allowed_fields):
    unknown = set(data) - set(allowed_fields)
    if unknown:
        bad = ", ".join(sorted(unknown))
        raise Invalid(f"unknown field(s): {bad}")


# Must run before _reject_unknown_keys: "status" is not a form field, so the generic
# unknown-key error would otherwise shadow the message naming the transition function.
def _reject_status_write(data, transition_fn_name):
    if "status" in data:
        raise Invalid(f"status is not writable here; use {transition_fn_name} instead")


def _form_errors(form):
    # Plain {field: [str, ...]}, JSON-serializable -- get_json_data() nests message/code
    # dicts, which json.dumps handles fine, but a plain list of strings is simpler for
    # every caller (HTTP body, MCP isError text) to render without extra unpacking.
    return {field: [str(e) for e in errors] for field, errors in form.errors.items()}


def _save_via_form(form_class, data, instance=None):
    form = form_class(data, instance=instance)
    if not form.is_valid():
        raise ValidationFailed(_form_errors(form))
    return form.save()


# The idea's links. The form keeps one that a write does not mention, so a partial
# update does not re-send them.
LINK_FIELDS = ("parent", "depends_on")


def _apply_partial(instance, form_class, fields, data):
    # A ModelForm bound to a partial dict blanks every omitted field, so build a
    # complete dict from the instance's current values first and overlay the caller's
    # keys on top of it.
    merged = {field: getattr(instance, field) for field in fields if field not in LINK_FIELDS}
    merged.update(data)
    return _save_via_form(form_class, merged, instance=instance)


def _transition(instance, target, transition_fn_name):
    if not instance.can_transition_to(target):
        allowed = ", ".join(t.target for t in instance.allowed_transitions()) or "none"
        raise Invalid(
            f"cannot move {instance.status!r} to {target!r} via {transition_fn_name}; "
            f"allowed targets: {allowed}"
        )
    instance.status = target
    instance.save()
    return instance


def project_to_dict(project):
    return {
        "id": project.pk,
        "name": project.name,
        "folder": project.folder,
        "description": project.description,
        "tags": list(project.tags),
        "status": project.status,
        "status_display": project.get_status_display(),
        "git_status": project.git_status,
        "git_status_display": project.get_git_status_display(),
        "git_detail": project.git_detail,
        "git_checked_at": project.git_checked_at.isoformat() if project.git_checked_at else None,
        "root_path": project.root_path,
        "code_dir": project.code_dir,
        "created_at": project.created_at.isoformat(),
        "updated_at": project.updated_at.isoformat(),
        "allowed_transitions": [
            {"target": t.target, "label": t.label} for t in project.allowed_transitions()
        ],
    }


# A compact row's goal is a hint for picking an idea, not the goal itself -- get_idea
# returns it in full.
ROW_GOAL_MAX_CHARS = 160


def idea_to_row(idea):
    """The compact shape of an idea: enough to pick one, nothing to work from.

    list_ideas returns these to MCP callers by default (and to the API with
    ?full=0), because a full record per idea made one project's list hundreds of KB.
    """
    goal = " ".join(idea.goal.split())
    if len(goal) > ROW_GOAL_MAX_CHARS:
        goal = goal[: ROW_GOAL_MAX_CHARS - 1] + "…"
    return {
        "id": idea.pk,
        "project_folder": idea.project.folder,
        "project_name": idea.project.name,
        "title": idea.title,
        "kind": idea.kind,
        "priority": idea.priority,
        "status": idea.status,
        "has_plan": bool(idea.plan.strip()),
        "has_report": bool(idea.report.strip()),
        "waiting_for": idea.waiting_for,
        "updated_at": idea.updated_at.isoformat(),
        "goal": goal,
    }


def _link(idea):
    """A linked idea in a record: enough to name it and to see whether it still blocks."""
    return {"id": idea.pk, "title": idea.title, "status": idea.status}


def idea_to_dict(idea, include_prompt=True):
    data = {
        "id": idea.pk,
        "project_id": idea.project_id,
        "project_folder": idea.project.folder,
        "project_name": idea.project.name,
        "title": idea.title,
        "kind": idea.kind,
        "kind_display": idea.kind_prompt_value,
        "priority": idea.priority,
        "goal": idea.goal,
        "context": idea.context,
        "notes": idea.notes,
        "plan": idea.plan,
        "report": idea.report,
        "review": idea.review,
        "commits": idea.commits,
        "needs_verification": idea.needs_verification,
        "waiting_for": idea.waiting_for,
        "parent": _link(idea.parent) if idea.parent else None,
        "parts": [_link(i) for i in idea.part_list],
        "depends_on": [_link(i) for i in idea.dependency_list],
        "blocks": [_link(i) for i in sorted(idea.blocks.all(), key=lambda i: i.pk)],
        "recurring_id": idea.recurring_id,
        "status": idea.status,
        "status_display": idea.get_status_display(),
        "created_at": idea.created_at.isoformat(),
        "updated_at": idea.updated_at.isoformat(),
        "allowed_transitions": [
            {"target": t.target, "label": t.label} for t in idea.allowed_transitions()
        ],
        "project_root_path": idea.project.root_path,
        "screenshots": [
            {
                "id": s.pk,
                "url": s.image.url,
                "caption": s.caption,
                "created_at": s.created_at.isoformat(),
            }
            for s in idea.screenshots.all()
        ],
        "artifacts": [
            {
                "id": a.pk,
                "filename": a.filename,
                "url": a.file.url,
                "caption": a.caption,
                "content_type": a.content_type,
                "size": a.size,
                "created_at": a.created_at.isoformat(),
            }
            for a in idea.artifacts.all()
        ],
    }
    if include_prompt:
        data["prompt"] = idea.build_prompt()
    return data


def _word_stem(word):
    # The narrow English-plural stemmer of hooks/cm-lookup.py (stem()); that script is
    # standalone, so the rule is repeated here and the two must stay alike.
    if word.endswith("ies") and len(word) > 4:
        return word[:-3] + "y"
    if (word.endswith("xes") or word.endswith("ches") or word.endswith("shes")) and len(word) > 4:
        return word[:-2]
    if word.endswith("s") and not word.endswith("ss") and len(word) > 3:
        return word[:-1]
    return word


def _search_words(text):
    return [w for w in re.split(r"[^\w]+", text.lower()) if w]


# What a query word is worth, by where it hits: a tag or the folder says what the project
# is, its name nearly as much, a description word only that it is mentioned.
PROJECT_HIT_WEIGHTS = {"tags": 3, "folder": 3, "name": 2, "description": 1}


def _project_fields_words(project):
    fields = {
        "tags": " ".join(project.tags),
        "folder": project.folder,
        "name": project.name,
        "description": project.description,
    }
    return {field: {_word_stem(w) for w in _search_words(text)} for field, text in fields.items()}


def _project_search_score(project, tokens):
    """The summed weight of the best field each of `tokens` hits, or 0 if one hits none."""
    fields = _project_fields_words(project)
    total = 0
    for token in tokens:
        stem = _word_stem(token)
        best = max((w for f, words in fields.items() if stem in words for w in [PROJECT_HIT_WEIGHTS[f]]), default=0)
        if not best:
            return 0
        total += best
    return total


def list_projects(status=None, folder=None, tag=None, q=None):
    """Projects, optionally filtered by status, exact folder, `tag` (one name or a list,
    all must be present) and `q` (every word must hit the folder, name, description or a
    tag; best matches first)."""
    qs = Project.objects.all()
    if status is not None:
        if status not in Project.Status.values:
            raise Invalid(f"unknown project status {status!r}")
        qs = qs.filter(status=status)
    if folder is not None:
        qs = qs.filter(folder=folder)
    projects = list(qs)
    if tag:
        try:
            wanted = normalize_tags([tag] if isinstance(tag, str) else tag)
        except ValueError as exc:
            raise Invalid(str(exc))
        projects = [p for p in projects if set(wanted) <= set(p.tags)]
    tokens = _search_words(q) if q else []
    if tokens:
        scored = [(_project_search_score(p, tokens), p) for p in projects]
        # sorted() is stable, so equal scores keep the default recency order.
        projects = [p for s, p in sorted(((s, p) for s, p in scored if s), key=lambda sp: -sp[0])]
    return [project_to_dict(p) for p in projects]


def get_project(ref):
    return project_to_dict(_resolve_project(ref))


def create_project(data):
    _reject_status_write(data, "transition_project")
    _reject_unknown_keys(data, ProjectForm.Meta.fields)
    project = _save_via_form(ProjectForm, data)
    return project_to_dict(project)


# update_project options that change `tags` without re-sending the whole list.
PROJECT_UPDATE_OPTIONS = ("tags_add", "tags_remove")


def _changed_tags(project, data, options):
    """The tag list after tags_add / tags_remove, or None when neither was given."""
    if not options:
        return None
    if "tags" in data:
        raise Invalid("tags cannot be combined with tags_add or tags_remove; pick one")
    for name, value in options.items():
        if not isinstance(value, list) or not all(isinstance(t, str) for t in value):
            raise Invalid(f"{name} must be a list of tag names")
    try:
        add = normalize_tags(options.get("tags_add", []))
        remove = set(normalize_tags(options.get("tags_remove", [])))
    except ValueError as exc:
        raise ValidationFailed({"tags": [str(exc)]})
    return sorted((set(project.tags) | set(add)) - remove)


def update_project(ref, data):
    _reject_status_write(data, "transition_project")
    options = {k: data[k] for k in PROJECT_UPDATE_OPTIONS if k in data}
    data = {k: v for k, v in data.items() if k not in PROJECT_UPDATE_OPTIONS}
    _reject_unknown_keys(data, ProjectForm.Meta.fields)
    project = _resolve_project(ref)
    tags = _changed_tags(project, data, options)
    if tags is not None:
        data = {**data, "tags": tags}
    project = _apply_partial(project, ProjectForm, ProjectForm.Meta.fields, data)
    return project_to_dict(project)


def transition_project(ref, target):
    project = _resolve_project(ref)
    _transition(project, target, "transition_project")
    return project_to_dict(project)


# Git's own minimum unambiguous prefix length -- rejecting anything shorter keeps
# commit="" or commit="a" from matching every idea that has any commit at all.
COMMIT_QUERY_MIN_LENGTH = 4


def _commit_matches(stored, query):
    # Bidirectional prefix comparison: either side may be the abbreviated one -- a
    # short query hash against a full stored hash (git log/git blame output vs. a full
    # hash recorded by update_idea), or a short stored hash against a full query (an
    # idea recorded with an abbreviated hash, looked up later with git rev-parse).
    return stored == query or stored.startswith(query) or query.startswith(stored)


IDEA_SEARCH_FIELDS = ("title", "goal", "context", "notes", "plan", "report", "review", "waiting_for")


def _search_ideas(qs, q):
    """Keep the ideas that contain every whitespace-separated word of ``q``.

    Each word may sit in a different text field; matching is case-insensitive.
    """
    for word in q.split():
        match = Q()
        for field in IDEA_SEARCH_FIELDS:
            match |= Q(**{f"{field}__icontains": word})
        qs = qs.filter(match)
    return qs


def list_ideas(
    project=None, status=None, kind=None, open_only=False, commit=None, q=None, full=True,
    recurring=None, ready=False,
):
    qs = Idea.objects.select_related("project")
    if recurring is not None:
        qs = qs.filter(recurring=_get_recurring(recurring))
    if full:
        qs = qs.for_cards()
    if project is not None:
        qs = qs.filter(project=_resolve_project(project))
    if status is not None:
        if status not in Idea.Status.values:
            raise Invalid(f"unknown idea status {status!r}")
        qs = qs.filter(status=status)
    if kind is not None:
        if kind not in Idea.Kind.values:
            raise Invalid(f"unknown idea kind {kind!r}")
        qs = qs.filter(kind=kind)
    if open_only:
        qs = qs.filter(status__in=OPEN_IDEA_STATUSES)
    if ready:
        # What can be picked up now: not started, and neither blocked nor waiting.
        qs = qs.filter(status__in=[Idea.Status.NEW, Idea.Status.PLANNED], waiting_for="")
        qs = qs.exclude(depends_on__status__in=OPEN_IDEA_STATUSES)
    if q:
        qs = _search_ideas(qs, q)
    if commit is not None:
        if len(commit) < COMMIT_QUERY_MIN_LENGTH:
            raise Invalid(
                f"commit query {commit!r} is shorter than {COMMIT_QUERY_MIN_LENGTH} characters"
            )
        qs = [i for i in qs if any(_commit_matches(c, commit) for c in i.commits)]
    to_dict = idea_to_dict if full else idea_to_row
    return [to_dict(i) for i in qs]


# What get_idea(fields=[...]) always keeps, whatever was asked for.
IDEA_IDENTITY_KEYS = ("id", "status", "updated_at", "allowed_transitions")


def _check_revision_field(field):
    if field not in REVISION_FIELDS:
        raise Invalid(f"no history for {field!r}; fields with history: {', '.join(REVISION_FIELDS)}")


def revision_to_dict(revision):
    return {
        "id": revision.pk,
        "old_value": revision.value,
        "created_at": revision.created_at.isoformat(),
        "source": revision.source,
    }


def field_history(idea_id, field):
    """The kept old values of one field, newest first (#704)."""
    _check_revision_field(field)
    _get_idea(idea_id)
    revisions = FieldRevision.objects.filter(idea_id=idea_id, field=field)
    return [revision_to_dict(r) for r in revisions]


def get_idea(idea_id, include_prompt=True, fields=None, history=None):
    """One idea as a dict. `fields` keeps only those keys (plus IDEA_IDENTITY_KEYS);
    `history` adds that field's old values under "history"."""
    idea = _get_idea(idea_id)
    data = idea_to_dict(idea, include_prompt=include_prompt)
    # Only here, not in lists: it searches every idea's text.
    data["mentioned_by"] = [_link(i) for i in idea.mentioned_by]
    if fields is not None:
        if not isinstance(fields, list) or not all(isinstance(f, str) for f in fields):
            raise Invalid("fields must be a list of field names")
        unknown = sorted(set(fields) - set(data))
        if unknown:
            raise Invalid(f"unknown field(s): {', '.join(unknown)}")
        keep = (*IDEA_IDENTITY_KEYS, *fields)
        data = {k: v for k, v in data.items() if k in keep}
    if history is not None:
        data["history"] = field_history(idea_id, history)
    return data


def create_idea(project_ref, data):
    _reject_status_write(data, "transition_idea")
    _reject_unknown_keys(data, IdeaForm.Meta.fields)
    project = _resolve_project(project_ref)
    idea = Idea(project=project)
    idea = _save_via_form(IdeaForm, data, instance=idea)
    return idea_to_dict(idea)


# update_idea keys that are not fields but say how to write them.
UPDATE_OPTIONS = (
    "append", "prepend", "commits_add", "if_unmodified_since",
    "depends_on_add", "depends_on_remove",
)


def _join(first, second):
    """`first` and `second` separated by one blank line, `first` kept byte for byte."""
    if first.endswith("\n\n"):
        sep = ""
    elif first.endswith("\n"):
        sep = "\n"
    else:
        sep = "\n\n"
    return first + sep + second


def _text_additions(option, value, data):
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise Invalid(f"{option} must be an object of {{field: text}}")
    unknown = sorted(set(value) - set(APPENDABLE_FIELDS))
    if unknown:
        raise Invalid(
            f"{option} cannot take {', '.join(unknown)}; it takes {', '.join(APPENDABLE_FIELDS)}"
        )
    for field, text in value.items():
        if not isinstance(text, str):
            raise Invalid(f"{option}.{field} must be a string")
        if field in data:
            raise Invalid(f"{field} is both replaced and given in {option}; pick one")
    return value


def _added_commits(idea, value, data):
    if value is None:
        return None
    if not isinstance(value, list) or not all(isinstance(c, str) for c in value):
        raise Invalid("commits_add must be a list of commit hashes")
    if "commits" in data:
        raise Invalid("commits and commits_add cannot be combined; pick one")
    commits = list(idea.commits)
    for commit in value:
        if not any(_commit_matches(known, commit) for known in commits):
            commits.append(commit)
    return commits


def _changed_dependencies(idea, options):
    """The ids after depends_on_add / depends_on_remove, or None when neither was given."""
    names = [n for n in ("depends_on_add", "depends_on_remove") if n in options]
    if not names:
        return None
    changes = {}
    for name in names:
        if not isinstance(options[name], list):
            raise Invalid(f"{name} must be a list of idea numbers")
        try:
            changes[name] = links.parse_refs(options[name])
        except ValueError as exc:
            raise Invalid(f"{name}: {exc}")
    current = [i.pk for i in idea.dependency_list]
    added = [pk for pk in changes.get("depends_on_add", []) if pk not in current]
    removed = set(changes.get("depends_on_remove", []))
    return [pk for pk in current + added if pk not in removed]


def _parse_since(value):
    try:
        since = datetime.fromisoformat(value)
    except (TypeError, ValueError):
        raise Invalid(
            f"if_unmodified_since {value!r} is not an ISO timestamp; pass updated_at from get_idea"
        )
    return since if since.tzinfo else since.replace(tzinfo=dt_timezone.utc)


def _check_not_stale(idea, replaced, since):
    """Refuse when a replaced field was changed by anyone after `since` (a read's updated_at)."""
    newer = (
        FieldRevision.objects.filter(idea_id=idea.pk, field__in=replaced, created_at__gt=since)
        .order_by("field", "-created_at")
    )
    latest = {}
    for revision in newer:
        latest.setdefault(revision.field, revision)
    if latest:
        changes = "; ".join(
            f"{field} by {rev.source or 'an unattributed write'} at {rev.created_at.isoformat()}"
            for field, rev in sorted(latest.items())
        )
        raise Invalid(
            f"changed since {since.isoformat()}: {changes}. Nothing was written; "
            "re-read the idea with get_idea and redo the change on the current text."
        )


def update_idea(idea_id, data):
    """A partial update. Besides plain fields (each *replaces* the stored value), `data`
    may carry UPDATE_OPTIONS: `append`/`prepend` ({field: text}, joined with a blank
    line), `commits_add` (hashes not yet listed), `depends_on_add`/`depends_on_remove`
    (idea numbers) and `if_unmodified_since` (refuse a replacement of a field someone
    changed after that updated_at).

    The result is the full record plus `updated` (field names written) and
    `previous_lengths` ({field: length before} for text fields and commits).
    """
    _reject_status_write(data, "transition_idea")
    if "depends_on" in data:
        raise Invalid("depends_on is not writable here; use depends_on_add / depends_on_remove")
    options = {k: data[k] for k in UPDATE_OPTIONS if k in data}
    data = {k: v for k, v in data.items() if k not in UPDATE_OPTIONS}
    _reject_unknown_keys(data, IdeaEditForm.Meta.fields)
    append = _text_additions("append", options.get("append"), data)
    prepend = _text_additions("prepend", options.get("prepend"), data)
    idea = _get_idea(idea_id)
    if "if_unmodified_since" in options:
        since = _parse_since(options["if_unmodified_since"])
        _check_not_stale(idea, [f for f in data if f in REVISION_FIELDS], since)
    commits = _added_commits(idea, options.get("commits_add"), data)

    written = dict(data)
    for field in {*append, *prepend}:
        text = getattr(idea, field)
        if field in prepend:
            text = _join(prepend[field], text) if text.strip() else prepend[field]
        if field in append:
            text = _join(text, append[field]) if text.strip() else append[field]
        written[field] = text
    if commits is not None:
        written["commits"] = commits
    dependencies = _changed_dependencies(idea, options)
    if dependencies is not None:
        written["depends_on"] = dependencies
    previous_lengths = {
        f: len(getattr(idea, f)) for f in sorted(written) if isinstance(getattr(idea, f), (str, list))
    }

    if "project" in written:
        # A move. The reference is resolved like every other project argument (id or
        # folder), so the form only ever sees a pk and an unknown target is a NotFound
        # rather than a form error naming a choice list.
        written["project"] = _resolve_project(written["project"]).pk
    idea = _apply_partial(idea, IdeaEditForm, IdeaEditForm.Meta.fields, written)
    return {**idea_to_dict(idea), "updated": sorted(written), "previous_lengths": previous_lengths}


def restore_field(idea_id, revision_id):
    """Write a kept old value back. An ordinary write, so it is revisioned itself."""
    try:
        revision = FieldRevision.objects.get(pk=revision_id, idea_id=idea_id)
    except FieldRevision.DoesNotExist:
        raise NotFound(f"no revision {revision_id!r} on idea {idea_id!r}")
    idea = _get_idea(idea_id)
    idea = _apply_partial(idea, IdeaEditForm, IdeaEditForm.Meta.fields, {revision.field: revision.value})
    return idea_to_dict(idea)


def transition_idea(idea_id, target):
    idea = _get_idea(idea_id)
    target = idea.resolve_target(target)
    warning = idea.transition_warning(target)
    _transition(idea, target, "transition_idea")
    data = idea_to_dict(idea)
    if warning:
        data["warning"] = warning
    return data


def check_screenshot_upload(filename, size):
    """Validate a screenshot's name and size.

    Split out of add_screenshot so the multipart endpoint can reject an oversized
    upload from the file's declared size, rather than reading the whole thing into
    memory first only to throw it away.
    """
    ext = os.path.splitext(filename)[1].lower()
    if ext not in SCREENSHOT_EXTENSIONS:
        allowed = ", ".join(sorted(SCREENSHOT_EXTENSIONS))
        raise Invalid(f"unsupported file extension {ext!r}; allowed: {allowed}")
    if size > SCREENSHOT_MAX_BYTES:
        raise Invalid(f"file is {size} bytes, over the {SCREENSHOT_MAX_BYTES}-byte limit")


def add_screenshot(idea_id, filename, content, caption=""):
    idea = _get_idea(idea_id)
    check_screenshot_upload(filename, len(content))
    screenshot = Screenshot(idea=idea, caption=caption)
    screenshot.image.save(filename, ContentFile(content), save=True)
    return idea_to_dict(_get_idea(idea_id))


def delete_screenshot(screenshot_id):
    screenshot = _get_screenshot(screenshot_id)
    idea_id = screenshot.idea_id
    screenshot.image.delete(save=False)
    screenshot.delete()
    return idea_to_dict(_get_idea(idea_id))


def check_artifact_upload(filename, size, limit):
    """Validate an artifact's name and size against `limit`.

    Split out of add_artifact, same reasoning as check_screenshot_upload: the
    multipart endpoint rejects an oversized upload from its declared size, before
    reading it into memory.
    """
    ext = os.path.splitext(filename)[1].lower()
    if ext not in ARTIFACT_EXTENSIONS:
        allowed = ", ".join(sorted(ARTIFACT_EXTENSIONS))
        raise Invalid(f"unsupported file extension {ext!r}; allowed: {allowed}")
    if size > limit:
        raise Invalid(f"file is {size} bytes, over the {limit}-byte limit")


def add_artifact(idea_id, filename, content, caption=""):
    idea = _get_idea(idea_id)
    content_type = mimetypes.guess_type(filename)[0] or "application/octet-stream"
    artifact = Artifact(idea=idea, caption=caption, content_type=content_type, size=len(content))
    artifact.file.save(filename, ContentFile(content), save=True)
    return idea_to_dict(_get_idea(idea_id))


def delete_artifact(artifact_id):
    artifact = _get_artifact(artifact_id)
    idea_id = artifact.idea_id
    artifact.file.delete(save=False)
    artifact.delete()
    return idea_to_dict(_get_idea(idea_id))


def read_artifact(artifact_id):
    """Metadata for one artifact, plus its text content when it is a text type
    (capped at ARTIFACT_READ_TEXT_MAX_BYTES) -- a binary artifact only ever gets its
    metadata and URL back, never its bytes.
    """
    artifact = _get_artifact(artifact_id)
    data = {
        "id": artifact.pk,
        "idea_id": artifact.idea_id,
        "filename": artifact.filename,
        "url": artifact.file.url,
        "caption": artifact.caption,
        "content_type": artifact.content_type,
        "size": artifact.size,
        "created_at": artifact.created_at.isoformat(),
        "is_text": artifact.is_text,
    }
    if artifact.is_text:
        with artifact.file.open("rb") as fh:
            raw = fh.read(ARTIFACT_READ_TEXT_MAX_BYTES + 1)
        truncated = len(raw) > ARTIFACT_READ_TEXT_MAX_BYTES
        data["content"] = raw[:ARTIFACT_READ_TEXT_MAX_BYTES].decode("utf-8", errors="replace")
        data["content_truncated"] = truncated
    return data


def _check_project_git_status(root_path):
    """Return (GitStatus value, detail string) for the repo at root_path.

    Read-only: runs `git status --porcelain=v2 --branch`, nothing that writes to the
    repo. Safe to run against every project's checkout, submodules included.
    """
    if not (Path(root_path) / ".git").exists():
        return Project.GitStatus.NOT_A_REPO, "no .git directory"

    try:
        result = subprocess.run(
            ["git", "status", "--porcelain=v2", "--branch"],
            cwd=root_path,
            capture_output=True,
            text=True,
            timeout=STATUS_TIMEOUT_SECONDS,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return Project.GitStatus.ERROR, str(exc)[:200]

    if result.returncode != 0:
        return Project.GitStatus.ERROR, result.stderr.strip()[:200]

    ahead, behind, has_upstream = 0, 0, False
    changed = 0
    for line in result.stdout.splitlines():
        if line.startswith("# branch.ab "):
            has_upstream = True
            # "# branch.ab +<ahead> -<behind>"
            parts = line.split()
            ahead = int(parts[2].lstrip("+"))
            behind = int(parts[3].lstrip("-"))
        elif line.startswith("#"):
            continue
        else:
            changed += 1

    if changed:
        detail_bits = [f"{changed} uncommitted"]
        if ahead:
            detail_bits.append(f"{ahead} unpushed")
        if behind:
            detail_bits.append(f"{behind} behind")
        return Project.GitStatus.DIRTY, " · ".join(detail_bits)

    if not has_upstream:
        return Project.GitStatus.NO_REMOTE, "no upstream branch configured"

    if ahead and behind:
        return Project.GitStatus.DIVERGED, f"{ahead} unpushed, {behind} behind"
    if ahead:
        return Project.GitStatus.AHEAD, f"{ahead} unpushed"
    if behind:
        return Project.GitStatus.BEHIND, f"{behind} behind"
    return Project.GitStatus.CLEAN, ""


def sync_git_status():
    """Check every project's Git status and store it on the Project record.

    Read-only against every project's checkout -- never writes to a repo, only to
    this app's database -- so it is safe to run against the real instance. Returns
    a list of per-project result dicts, one per Project, each noting whether the
    stored status/detail actually changed.
    """
    results = []
    for project in Project.objects.all():
        status, detail = _check_project_git_status(project.root_path)
        changed = status != project.git_status or detail != project.git_detail
        project.git_status = status
        project.git_detail = detail
        project.git_checked_at = timezone.now()
        project.save(update_fields=["git_status", "git_detail", "git_checked_at"])
        results.append(
            {
                "folder": project.folder,
                "git_status": status,
                "git_status_display": dict(Project.GitStatus.choices)[status],
                "git_detail": detail,
                "changed": changed,
            }
        )
    return results


# ---------------------------------------------------------------------------
# Recurring tasks (#836)
# ---------------------------------------------------------------------------

# How much of the previous run's report a new run's context quotes: enough for a
# baseline (last price, last merged tag), not a second copy of a long report.
LAST_RUN_REPORT_MAX_CHARS = 3000

# update_recurring's text fields that append/prepend can add to.
RECURRING_APPENDABLE_FIELDS = ("goal", "context", "procedure")

RECURRING_UPDATE_OPTIONS = ("append", "prepend", "if_unmodified_since")

# Appended to every run's notes, so the procedure keeps improving on the task instead
# of only on the run that found the problem.
RUN_INSTRUCTION = (
    "This idea is a run of recurring task {label} ({title}). If its procedure turned out "
    "wrong or incomplete, fix it on the task with update_recurring(task_id={pk}), not only "
    "here, and say so in the report."
)


def _get_recurring(task_id):
    if isinstance(task_id, str):
        task_id = task_id.strip().upper().removeprefix("R")
        if not task_id.isdigit():
            raise Invalid(f"a recurring task id is a number (or R<number>), not {task_id!r}")
    try:
        return RecurringTask.objects.with_runs().get(pk=int(task_id))
    except RecurringTask.DoesNotExist:
        raise NotFound(f"no recurring task with id {task_id!r}")


def _iso(value):
    return value.isoformat() if value else None


def recurring_to_row(task):
    """The compact shape: enough to pick a task and see whether it is due."""
    return {
        "id": task.pk,
        "label": task.label,
        "project_folder": task.project.folder,
        "project_name": task.project.name,
        "title": task.title,
        "cadence_days": task.cadence_days,
        "active": task.active,
        "due": task.is_due,
        "next_due_at": _iso(task.next_due_at),
        "last_run_id": task.last_run,
        "last_run_at": _iso(task._run_info("last_run_at")),
        "last_run_status": task._run_info("last_run_status"),
        "open_run_id": task.open_run,
    }


def recurring_to_dict(task):
    return {
        **recurring_to_row(task),
        "project_id": task.project_id,
        "kind": task.kind,
        "priority": task.priority,
        "needs_verification": task.needs_verification,
        "review_plan_each_run": task.review_plan_each_run,
        "goal": task.goal,
        "context": task.context,
        "procedure": task.procedure,
        "run_count": task._run_info("run_count"),
        "created_at": task.created_at.isoformat(),
        "updated_at": task.updated_at.isoformat(),
    }


def _search_recurring(qs, q):
    for word in q.split():
        qs = qs.filter(
            Q(title__icontains=word)
            | Q(goal__icontains=word)
            | Q(procedure__icontains=word)
            | Q(project__folder__icontains=word)
            | Q(project__name__icontains=word)
        )
    return qs


def list_recurring(project=None, q=None, due_only=False, include_paused=False, full=False):
    """Recurring tasks, due ones first, then by project and title."""
    qs = RecurringTask.objects.with_runs()
    if project is not None:
        qs = qs.filter(project=_resolve_project(project))
    if not include_paused:
        qs = qs.filter(active=True)
    if q:
        qs = _search_recurring(qs, q)
    tasks = sorted(qs, key=lambda t: (not t.is_due, t.project.name.lower(), t.title.lower(), t.pk))
    if due_only:
        tasks = [t for t in tasks if t.is_due]
    to_dict = recurring_to_dict if full else recurring_to_row
    return [to_dict(t) for t in tasks]


def get_recurring(task_id):
    return recurring_to_dict(_get_recurring(task_id))


def _recurring_data(data):
    """Resolve a project given as a folder to the pk the form binds."""
    if "project" in data:
        data = {**data, "project": _resolve_project(data["project"]).pk}
    return data


def create_recurring(project_ref, data):
    _reject_unknown_keys(data, [f for f in RecurringTaskForm.Meta.fields if f != "project"])
    # A form binds an omitted checkbox as False; an omitted `active` means the default.
    data = _recurring_data({"active": True, **data, "project": project_ref})
    task = _save_via_form(RecurringTaskForm, data, instance=RecurringTask())
    return recurring_to_dict(_get_recurring(task.pk))


def update_recurring(task_id, data):
    """A partial update, like update_idea: given fields replace, `append`/`prepend` add to
    goal, context or procedure. `if_unmodified_since` refuses the write when the task was
    changed after that updated_at (tasks keep no per-field history, so any change counts)."""
    options = {k: data[k] for k in RECURRING_UPDATE_OPTIONS if k in data}
    data = {k: v for k, v in data.items() if k not in RECURRING_UPDATE_OPTIONS}
    _reject_unknown_keys(data, RecurringTaskForm.Meta.fields)
    task = _get_recurring(task_id)
    if "if_unmodified_since" in options:
        since = _parse_since(options["if_unmodified_since"])
        if task.updated_at > since:
            raise Invalid(
                f"recurring task {task.label} changed at {task.updated_at.isoformat()}, after "
                f"{since.isoformat()}. Nothing was written; re-read it with get_recurring and redo "
                "the change on the current text."
            )
    written = dict(data)
    for option in ("prepend", "append"):
        value = options.get(option)
        if value is None:
            continue
        if not isinstance(value, dict) or not all(isinstance(v, str) for v in value.values()):
            raise Invalid(f"{option} must be an object of {{field: text}}")
        unknown = sorted(set(value) - set(RECURRING_APPENDABLE_FIELDS))
        if unknown:
            raise Invalid(
                f"{option} cannot take {', '.join(unknown)}; it takes {', '.join(RECURRING_APPENDABLE_FIELDS)}"
            )
        for field, text in value.items():
            if field in data:
                raise Invalid(f"{field} is both replaced and given in {option}; pick one")
            current = written.get(field, getattr(task, field))
            if option == "prepend":
                written[field] = _join(text, current) if current.strip() else text
            else:
                written[field] = _join(current, text) if current.strip() else text
    written = _recurring_data(written)
    merged = {field: getattr(task, field) for field in RecurringTaskForm.Meta.fields}
    merged["project"] = task.project_id
    merged.update(written)
    _save_via_form(RecurringTaskForm, merged, instance=task)
    return {**recurring_to_dict(_get_recurring(task.pk)), "updated": sorted(written)}


def _quote(text):
    return "\n".join(f"> {line}" if line.strip() else ">" for line in text.splitlines())


def _last_run_section(task):
    last_id = task.last_run
    if last_id is None:
        return f"**Last run:** none, this is the first run of recurring task {task.label}."
    last = Idea.objects.get(pk=last_id)
    head = (
        f"**Last run:** [#{last.pk}](/ideas/{last.pk}/) \"{last.title}\", started "
        f"{timezone.localdate(last.created_at).isoformat()}, now {last.get_status_display().lower()}."
    )
    report = last.report.strip()
    if not report:
        return head + " It has no report."
    if len(report) > LAST_RUN_REPORT_MAX_CHARS:
        report = report[:LAST_RUN_REPORT_MAX_CHARS].rstrip() + f"\n\n… (cut; the whole report is on #{last.pk})"
    return f"{head} Its report:\n\n{_quote(report)}"


def run_recurring(task_id, notes="", title=""):
    """Start a run: a new idea from the task, linked to it (#836).

    The procedure becomes the plan, so the run starts as planned and can be worked right
    away -- unless the task asks for a plan review each run, or has no procedure. The
    context ends with the last run's report as the baseline. Refused while another run
    is still open: that run is the one to work on.
    """
    if not isinstance(notes, str) or not isinstance(title, str):
        raise Invalid("notes and title must be strings")
    task = _get_recurring(task_id)
    if task.open_run is not None:
        raise Invalid(
            f"recurring task {task.label} already has an open run: #{task.open_run} "
            f"({task._run_info('open_run_status')}). Work on that idea (get_idea), or finish or "
            "abandon it before starting another run."
        )
    title = title.strip() or f"{task.title} — {timezone.localdate().isoformat()}"
    context = _join(task.context.strip(), _last_run_section(task)) if task.context.strip() else _last_run_section(task)
    instruction = RUN_INSTRUCTION.format(label=task.label, title=task.title, pk=task.pk)
    run_notes = _join(f"**For this run:** {notes.strip()}", instruction) if notes.strip() else instruction
    planned = bool(task.procedure.strip()) and not task.review_plan_each_run
    idea = Idea(
        project=task.project,
        recurring=task,
        title=title[:200],
        kind=task.kind,
        priority=task.priority,
        needs_verification=task.needs_verification,
        goal=task.goal,
        context=context,
        notes=run_notes,
        plan=task.procedure,
        status=Idea.Status.PLANNED if planned else Idea.Status.NEW,
    )
    idea.full_clean(exclude=["commits"])
    idea.save()
    return idea_to_dict(_get_idea(idea.pk))
