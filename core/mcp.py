"""MCP endpoint: a stateless, hand-rolled JSON-RPC 2.0 server over Streamable HTTP.

`POST /mcp/` carries one JSON-RPC message and gets a plain JSON response back -- the MCP
spec permits that instead of an SSE stream, and nothing here streams or pushes, so there
is no SSE, no Mcp-Session-Id, no server-initiated message. Each tool is a thin adapter
over one function in `core/services.py`; see that module for the actual behaviour.

Deliberately not using the `mcp` SDK: the protocol surface needed here is small enough
that hand-rolling it keeps the dependency list at zero and every branch inspectable.
"""

import base64
import binascii
import json

from django.conf import settings
from django.http import HttpResponse, HttpResponseNotAllowed, JsonResponse
from django.views.decorators.csrf import csrf_exempt

from . import schemas, services
from .models import ARTIFACT_EXTENSIONS, PLAN_INSTRUCTION, REVIEW_INSTRUCTION

PROTOCOL_VERSIONS = ("2025-06-18", "2025-03-26", "2024-11-05")
DEFAULT_PROTOCOL_VERSION = "2025-06-18"
SERVER_INFO = {"name": "claude-manager", "version": "1.0.0"}


# ---------------------------------------------------------------------------
# Tool input schemas, built from core/schemas.py so they cannot fall behind
# core/models.py or core/transitions.py.
# ---------------------------------------------------------------------------

def _object_schema(properties, required):
    return {
        "type": "object",
        "properties": properties,
        "required": required,
        "additionalProperties": False,
    }


def _status_enum(values, description):
    return {"type": "string", "enum": values, "description": description}


PROJECT_STATUS_ARG = _status_enum(
    schemas.PROJECT_STATUS_VALUES, "Filter to projects in this status."
)
PROJECT_TARGET_ARG = _status_enum(
    schemas.PROJECT_TRANSITION_TARGETS,
    "The status to move the project to. Must be one of the record's own "
    "allowed_transitions targets, not just any project status.",
)
IDEA_STATUS_ARG = _status_enum(schemas.IDEA_STATUS_VALUES, "Filter to ideas in this status.")
IDEA_KIND_ARG = _status_enum(schemas.IDEA_KIND_VALUES, "Filter to ideas of this type.")
IDEA_TARGET_ARG = _status_enum(
    schemas.IDEA_TRANSITION_TARGETS,
    "The status to move the idea to. Must be one of the record's own "
    "allowed_transitions targets, not just any idea status. Once implementation work on "
    "an idea is done, write the report with update_idea, attach any screenshots with "
    "add_screenshot, and call this with target \"verify\" -- never \"implemented\" "
    "directly, since moving to implemented is the user's own move after checking the "
    "work. On an idea whose needs_verification is false, \"verify\" closes it as "
    "\"implemented\" straight away. \"in_progress\" is what you set when you start "
    "implementing; \"planned\" pauses or reopens.",
)

# Said by get_idea and transition_idea alike: without it the status stays unused.
START_INSTRUCTION = (
    "When you start implementing an idea (after the user's OK, where one is needed), "
    "first call transition_idea with target \"in_progress\" (legal from planned; move "
    "a new idea to planned first), so the board and other sessions see it is being "
    "worked on. If you leave it unfinished, move it back to \"planned\"."
)

PROJECT_REF_ARG = {
    # A union type, because the description promises both spellings: a client that
    # read "id or folder name" and sent the integer id would otherwise be violating
    # the very schema this tool advertises. services._resolve_project takes either.
    "type": ["string", "integer"],
    "description": "The project's id or its folder name -- either resolves it.",
}

_project_fields = schemas.PROJECT_FIELD_SCHEMAS
_idea_fields = schemas.IDEA_FIELD_SCHEMAS


def _decode_base64(data):
    # A malformed data_base64 is a caller mistake, not a server fault -- raising a
    # ServiceError routes it through _call_tool's existing mapping to an isError
    # result with a readable message, the same as any other bad input.
    try:
        return base64.b64decode(data, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise services.Invalid(f"data_base64 is not valid base64: {exc}")


def _add_artifact_from_base64(arguments):
    # Checked against MCP_ARTIFACT_MAX_BYTES (not the larger API cap) before the
    # decoded bytes are stored -- this is the path where the model itself emitted
    # every byte, so it is the one place that cap has to be enforced.
    content = _decode_base64(arguments["data_base64"])
    services.check_artifact_upload(arguments["filename"], len(content), services.MCP_ARTIFACT_MAX_BYTES)
    return services.add_artifact(
        arguments["idea_id"], arguments["filename"], content, caption=arguments.get("caption", "")
    )

# Writes answer with an ack, not the record: echoing a full idea (plan, report and
# prompt included) after every update or transition put the same text into the
# session two or three times over. Each ack only drops keys from the service's
# full dict -- the API still returns that dict whole.
IDEA_ACK_KEYS = ("id", "status", "allowed_transitions")
IDEA_CREATE_ACK_KEYS = ("id", "project_folder", "title", "status", "allowed_transitions")


def _ack(record, keys, **extra):
    return {**{k: record[k] for k in keys}, **extra}


def _update_idea(arguments):
    data = {k: v for k, v in arguments.items() if k != "idea_id"}
    record = services.update_idea(arguments["idea_id"], data)
    return _ack(record, (*IDEA_ACK_KEYS, "updated", "previous_lengths"))


def _transition_idea(arguments):
    record = services.transition_idea(arguments["idea_id"], arguments["target"])
    extra = {"warning": record["warning"]} if "warning" in record else {}
    return _ack(record, IDEA_ACK_KEYS, **extra)


RECURRING_ACK_KEYS = ("id", "label", "project_folder", "title", "due", "open_run_id")
_recurring_fields = schemas.RECURRING_FIELD_SCHEMAS
RECURRING_ID_ARG = {"type": "integer", "description": "The recurring task's id (the number of R<id>)."}


def _update_recurring(arguments):
    data = {k: v for k, v in arguments.items() if k != "task_id"}
    record = services.update_recurring(arguments["task_id"], data)
    return _ack(record, (*RECURRING_ACK_KEYS, "updated", "updated_at"))


def _run_recurring(arguments):
    record = services.run_recurring(
        arguments["task_id"], notes=arguments.get("notes", ""), title=arguments.get("title", "")
    )
    return _ack(record, (*IDEA_CREATE_ACK_KEYS, "recurring_id", "project_root_path"))


TOOLS = [
    {
        "name": "list_projects",
        "description": (
            "List projects, optionally filtered by status, exact folder, tag or words. "
            "To find the project a vague message is about (\"the recipe PDF thing\"), "
            "pass q: every word must occur in a project's folder, name, description or "
            "tags, best matches first -- one call instead of searching the disk; projects "
            "live only at root_path (workspace root + folder), never elsewhere. tag keeps "
            "projects with that exact tag (a list means all of them), e.g. \"type:cli\". "
            "Each record carries tags, root_path, code_dir (\"app\" for a two-repo "
            "project: its code is in the submodule app/) and allowed_transitions, the "
            "legal moves out of its current status."
        ),
        "inputSchema": _object_schema(
            {
                "status": PROJECT_STATUS_ARG,
                "folder": _project_fields["folder"],
                **schemas.PROJECT_SEARCH_SCHEMAS,
            },
            [],
        ),
        "handler": lambda a: services.list_projects(
            status=a.get("status"), folder=a.get("folder"), tag=a.get("tag"), q=a.get("q")
        ),
    },
    {
        "name": "get_project",
        "description": (
            "Fetch a single project by id or folder name. The record carries "
            "allowed_transitions, the legal moves out of its current status."
        ),
        "inputSchema": _object_schema({"project": PROJECT_REF_ARG}, ["project"]),
        "handler": lambda a: services.get_project(a["project"]),
    },
    {
        "name": "create_project",
        "description": (
            "Create a new project. Give it a type:<x> tag plus topic/alias tags so it can "
            "be found with list_projects(q=...)."
        ),
        "inputSchema": _object_schema(
            {
                "name": _project_fields["name"],
                "folder": _project_fields["folder"],
                "description": _project_fields["description"],
                "tags": _project_fields["tags"],
            },
            ["name", "folder"],
        ),
        "handler": lambda a: services.create_project(dict(a)),
    },
    {
        "name": "update_project",
        "description": (
            "Edit a project's name, folder, description or tags. Omitted fields are left "
            "unchanged. tags replaces the whole list; tags_add / tags_remove change it in "
            "place (not combinable with tags). Status is not writable here -- use "
            "transition_project."
        ),
        "inputSchema": _object_schema(
            {
                "project": PROJECT_REF_ARG,
                "name": _project_fields["name"],
                "folder": _project_fields["folder"],
                "description": _project_fields["description"],
                "tags": _project_fields["tags"],
                **schemas.PROJECT_UPDATE_OPTION_SCHEMAS,
            },
            ["project"],
        ),
        "handler": lambda a: services.update_project(
            a["project"], {k: v for k, v in a.items() if k != "project"}
        ),
    },
    {
        "name": "transition_project",
        "description": (
            "Move a project to a new lifecycle status. The target must be one of the "
            "targets listed in the project's own allowed_transitions -- fetch the "
            "project first if unsure what is legal."
        ),
        "inputSchema": _object_schema(
            {"project": PROJECT_REF_ARG, "target": PROJECT_TARGET_ARG},
            ["project", "target"],
        ),
        "handler": lambda a: services.transition_project(a["project"], a["target"]),
    },
    {
        "name": "list_ideas",
        "description": (
            "List ideas, optionally filtered by project (id or folder), status, type "
            "(kind), open_only (excludes implemented/abandoned ideas), or by a commit "
            "hash, full or abbreviated, that implemented it. Use commit to go from a "
            "bare hash found in git blame/git bisect/git log back to the idea that "
            "produced it -- its goal, plan and report -- before starting a regression "
            "fix. Use q to search past ideas by topic before re-deriving a lesson: "
            "every word must appear, each in any of title, goal, context, notes, "
            "plan, report, review or waiting_for (case-insensitive). Pass ready=true "
            "for the ideas that can be picked up now: new or planned, with no open "
            "dependency and no waiting note. Returns compact rows (id, "
            "project_folder, project_name, title, "
            "kind, status, has_plan, has_report, waiting_for, updated_at, and goal cut to "
            "160 characters) -- "
            "call get_idea for an idea's full text, or pass full=true for full "
            "records, which can run to hundreds of KB for a whole project."
        ),
        "inputSchema": _object_schema(
            {
                "project": PROJECT_REF_ARG,
                "status": IDEA_STATUS_ARG,
                "kind": IDEA_KIND_ARG,
                "open_only": {
                    "type": "boolean",
                    "description": "Exclude implemented and abandoned ideas.",
                },
                "commit": {
                    "type": "string",
                    "description": (
                        "A commit hash, full or abbreviated (at least 4 characters), "
                        "to find the idea that recorded it in its commits list. "
                        "Matches whichever side is shorter -- an abbreviated query "
                        "against a full stored hash or vice versa."
                    ),
                },
                "q": {
                    "type": "string",
                    "description": (
                        "Search text. Whitespace-separated words that must all "
                        "appear, each in any text field (title, goal, context, "
                        "notes, plan, report, review); case-insensitive."
                    ),
                },
                "full": {
                    "type": "boolean",
                    "description": "Return full records instead of compact rows.",
                },
                "ready": {
                    "type": "boolean",
                    "description": (
                        "Only new or planned ideas with no open dependency and no "
                        "waiting note."
                    ),
                },
                "recurring": {
                    "type": "integer",
                    "description": "Only the runs of this recurring task (its id), newest first.",
                },
            },
            [],
        ),
        "handler": lambda a: services.list_ideas(
            project=a.get("project"),
            status=a.get("status"),
            kind=a.get("kind"),
            open_only=a.get("open_only", False),
            commit=a.get("commit"),
            q=a.get("q"),
            full=a.get("full", False),
            recurring=a.get("recurring"),
            ready=a.get("ready", False),
        ),
    },
    {
        "name": "get_idea",
        "description": (
            "Fetch a single idea by id. The record is the instruction for the work: "
            "`cd` into `project_root_path` first and carry out everything from there, "
            f"after reading {settings.WORKSPACE_ROOT}/CLAUDE.md and <project_root_path>/CLAUDE.md if "
            "not already read this session; then work from title, kind, goal, context "
            "and notes. The record also carries allowed_transitions, the legal moves "
            "out of its current status. "
            + START_INSTRUCTION
            + " `parent`, `parts`, `depends_on` and `blocks` are the linked ideas with "
            "their status, and `mentioned_by` lists others naming this one in their "
            "text. A dependency that is not implemented or abandoned is still open: "
            "check that before starting."
            + " A non-empty `waiting_for` says what the idea waits on (\"you: …\" means "
            "the user has to act): check that before starting. An idea's `plan` field holds a step-by-step "
            "implementation plan written ahead of the work; write one there with "
            "update_idea when planning, and when one is stored: "
            + PLAN_INSTRUCTION
            + " A non-empty `review` holds code-review findings on earlier work: "
            + REVIEW_INSTRUCTION
            + " Pass include_prompt=true to also get `prompt`, the same content "
            "rendered as one Markdown prompt (it repeats every section, so it roughly "
            "doubles the response). fields=[...] returns only those keys (plus id, "
            "status, updated_at, allowed_transitions); history=<field> adds that field's "
            "last old values, newest first, to undo an overwrite by writing one back "
            "with update_idea. Once the work is done, first move any lesson that "
            "will matter again (a root cause, a trap, a how-to) into the project's "
            "docs/ -- the report is never fed back into a later prompt -- and add a "
            "line to the project's CLAUDE.md only for a new rule or a pointer to that "
            "doc. Then write a short report to the `report` field with update_idea, "
            "linking any doc it changed -- only possible problems and relevant "
            "decisions made, as a list of short sentences, or, if there is nothing "
            "relevant, just \"Implemented as planned. Nothing to report.\" -- attach "
            "any screenshots with add_screenshot, and call transition_idea with "
            "target \"verify\"; the user moves it to \"implemented\" themselves after "
            "checking the report -- unless needs_verification is false, in which case "
            "that same call closes it as \"implemented\". The `screenshots` field lists what is already "
            "attached, and `artifacts` lists any other attached files (logs, specs, "
            "binaries -- see add_artifact)."
        ),
        "inputSchema": _object_schema(
            {
                "idea_id": {"type": "integer", "description": "The idea's id."},
                "include_prompt": {
                    "type": "boolean",
                    "description": "Also return the rendered prompt (repeats every section).",
                },
                "fields": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Return only these keys of the record (e.g. [\"report\"]).",
                },
                "history": {
                    "type": "string",
                    "enum": schemas.REVISION_FIELD_VALUES,
                    "description": "Also return this field's kept old values as `history`.",
                },
            },
            ["idea_id"],
        ),
        "handler": lambda a: services.get_idea(
            a["idea_id"],
            include_prompt=a.get("include_prompt", False),
            fields=a.get("fields"),
            history=a.get("history"),
        ),
    },
    {
        "name": "create_idea",
        "description": (
            "Add a new idea to a project. Besides the title, the idea is built from "
            "four free-form sections that together become its executable prompt: goal "
            "(the outcome sought), context (background needed to understand it), notes "
            "(anything else -- the idea itself, caveats, how to verify it, or whatever "
            "else applies), and plan (a step-by-step implementation plan, normally "
            "written later than the rest). All four are optional but filling them in "
            "produces a better prompt. kind classifies the idea as one of fix, feature, "
            "design, question or other; a non-other kind becomes a leading \"### Type\" "
            "section of the generated prompt. other is the neutral default and shows "
            "nothing in the prompt, so it never needs setting explicitly. "
            "priority is low, medium (the default) or high and orders the idea lists, "
            "high first. Always set it: use the one the user named, otherwise choose "
            "yourself -- high for blocking, broken or time-sensitive work, medium for "
            "normal work, low for nice-to-haves. "
            "needs_verification defaults to false: finishing the idea closes it "
            "without the user checking it; pass true when they should. Answers "
            "with the new idea's id, project_folder, title, status and "
            "allowed_transitions, not the record."
        ),
        "inputSchema": _object_schema(
            {
                "project": PROJECT_REF_ARG,
                "title": _idea_fields["title"],
                "kind": _idea_fields["kind"],
                "priority": _idea_fields["priority"],
                "goal": _idea_fields["goal"],
                "context": _idea_fields["context"],
                "notes": _idea_fields["notes"],
                "plan": _idea_fields["plan"],
                "needs_verification": _idea_fields["needs_verification"],
                "waiting_for": _idea_fields["waiting_for"],
            },
            ["project", "title"],
        ),
        "handler": lambda a: _ack(
            services.create_idea(a["project"], {k: v for k, v in a.items() if k != "project"}),
            IDEA_CREATE_ACK_KEYS,
        ),
    },
    {
        "name": "update_idea",
        "description": (
            "Edit an idea's title, type (kind), priority (low, medium or high), any of its five prompt sections "
            "(goal, context, notes, plan, review), its report, or its commits. "
            "Omitted fields are left unchanged; a given field REPLACES the stored value "
            "whole. To add to a text field without re-sending it -- a progress line, an "
            "open question, a decision -- use append={field: text} or prepend={field: "
            "text} (newest-first logs), and commits_add for hashes. When you do replace "
            "a non-empty field, pass if_unmodified_since=<updated_at from your get_idea "
            "read> so a change someone made since is not lost. Every overwritten value "
            "is kept: get_idea(history=<field>) shows the old ones. Use plan to store a step-by-step "
            "implementation plan for the idea without implementing it yet. kind is "
            "one of fix, feature, design, question or other; a non-other kind "
            "becomes a leading \"### Type\" section of the generated prompt, while "
            "other -- the neutral default -- shows nothing. report is not part of "
            "the prompt -- it is written after the work is done, as a list of short "
            "sentences covering only possible problems and relevant decisions made, "
            "or, if there is nothing relevant, just \"Implemented as planned. "
            "Nothing to report.\"; write it here and then call transition_idea with "
            "target \"verify\". review IS part of the prompt -- it is input for the "
            "idea's next agent, not output: when a code review turns up a finding on "
            "code that already corresponds to an existing idea (most often the idea "
            "being verified, or one found via list_ideas' commit filter), write the "
            "finding here with update_idea and then call transition_idea with target "
            "\"planned\" (the \"Reopen\" transition, legal from verify/implemented/"
            "abandoned) so it reappears as open work; only create a new idea with "
            "create_idea when the finding has no corresponding idea at all. Status "
            "is not writable here -- use transition_idea. Link ideas that belong "
            "together: parent (a number, or null to remove) makes this one a part of "
            "that one, and depends_on_add / depends_on_remove name ideas that have to "
            "be finished first. waiting_for is one short line "
            "on what an open idea waits on (\"you: merge PR 381\", \"upstream release "
            "2.1\"): set it when work stops for something outside the session, start "
            "it with \"you:\" if the user has to act, and set it to \"\" once it no "
            "longer waits. commits is the list of "
            "hashes that implemented this idea, normally set once, after the work "
            "is committed -- it replaces the full list; commits_add adds to it. "
            "project moves the idea to another project (given as its id or folder "
            "name), keeping its id, status, sections, plan, report, review, commits "
            "and screenshots -- use it instead of re-creating the idea under the "
            "other project and abandoning the original. Answers with id, status, "
            "allowed_transitions, `updated` (the names of the fields written) and "
            "`previous_lengths` (each written field's length before), not the record "
            "-- call get_idea to read it back."
        ),
        "inputSchema": _object_schema(
            {
                "idea_id": {"type": "integer", "description": "The idea's id."},
                "project": _idea_fields["project"],
                "parent": _idea_fields["parent"],
                "title": _idea_fields["title"],
                "kind": _idea_fields["kind"],
                "priority": _idea_fields["priority"],
                "goal": _idea_fields["goal"],
                "context": _idea_fields["context"],
                "notes": _idea_fields["notes"],
                "plan": _idea_fields["plan"],
                "report": _idea_fields["report"],
                "review": _idea_fields["review"],
                "commits": _idea_fields["commits"],
                "needs_verification": _idea_fields["needs_verification"],
                "waiting_for": _idea_fields["waiting_for"],
                **schemas.IDEA_UPDATE_OPTION_SCHEMAS,
            },
            ["idea_id"],
        ),
        "handler": _update_idea,
    },
    {
        "name": "transition_idea",
        "description": (
            "Move an idea to a new lifecycle status. "
            + START_INSTRUCTION
            + " Once implementation work for the "
            "idea is done, write its report with update_idea, attach any screenshots "
            "with add_screenshot, and call this with target \"verify\" -- never "
            "\"implemented\" directly; moving to implemented is the user's own move, "
            "after checking the report. On an idea whose needs_verification is false, "
            "\"verify\" closes it as \"implemented\" instead, and the answer says so. "
            "The target must be one of the targets listed "
            "in the idea's own allowed_transitions -- fetch the idea first if unsure "
            "what is legal. Answers with id, status and allowed_transitions, plus a "
            "`warning` when the move went through but looks early (starting an idea "
            "with open dependencies, closing one with open parts)."
        ),
        "inputSchema": _object_schema(
            {"idea_id": {"type": "integer", "description": "The idea's id."}, "target": IDEA_TARGET_ARG},
            ["idea_id", "target"],
        ),
        "handler": _transition_idea,
    },
    {
        "name": "add_screenshot",
        "description": (
            "Attach a screenshot to an idea, normally just before moving it to "
            "\"verify\" with transition_idea. data_base64 is the image file's bytes, "
            "base64-encoded, because this server may run on another machine or in a "
            "container and so cannot read a path the calling session names -- "
            "encode the file yourself and pass its content, not a path. filename must "
            "end in .png, .jpg, .jpeg, .gif or .webp; the upload is capped at 10 MB. "
            "Answers with the idea's id and its screenshot list."
        ),
        "inputSchema": _object_schema(
            {
                "idea_id": {"type": "integer", "description": "The idea's id."},
                "filename": {
                    "type": "string",
                    "description": "Filename, used only for its extension and for display.",
                },
                "data_base64": {
                    "type": "string",
                    "description": "The image file's bytes, base64-encoded.",
                },
                "caption": {
                    "type": "string",
                    "description": "Optional short caption shown under the thumbnail.",
                },
            },
            ["idea_id", "filename", "data_base64"],
        ),
        "handler": lambda a: _ack(
            services.add_screenshot(
                a["idea_id"],
                a["filename"],
                _decode_base64(a["data_base64"]),
                caption=a.get("caption", ""),
            ),
            ("id", "screenshots"),
        ),
    },
    {
        "name": "add_artifact",
        "description": (
            "Attach an artifact (any file -- a log, a .md spec, a binary like an .apk) "
            "to an idea, in any status, unlike add_screenshot which is image-only. "
            "data_base64 is the file's bytes, base64-encoded, because this server "
            "cannot read a path the calling session names -- encode the file yourself "
            "and pass its content, not a path. This is capped at 2 MB since the model "
            "has to emit every byte of data_base64 itself; for a larger file (e.g. an "
            "APK), use the API instead: curl --noproxy '*' -F file=@<path> -F "
            f"caption=<caption> {settings.BASE_URL}/api/ideas/<idea_id>/artifacts/ "
            "-- that endpoint takes up to 200 MB. filename must end in one of: "
            + ", ".join(sorted(ARTIFACT_EXTENSIONS))
            + ". An .html/.htm artifact is served sandboxed (opaque origin, no "
            "external loads): inline scripts, styles and data: images work, nothing "
            "else. Answers with the idea's id and its artifact list."
        ),
        "inputSchema": _object_schema(
            {
                "idea_id": {"type": "integer", "description": "The idea's id."},
                "filename": {
                    "type": "string",
                    "description": "Filename, used for its extension and for display.",
                },
                "data_base64": {
                    "type": "string",
                    "description": "The file's bytes, base64-encoded.",
                },
                "caption": {
                    "type": "string",
                    "description": "Optional short caption shown next to the file.",
                },
            },
            ["idea_id", "filename", "data_base64"],
        ),
        "handler": lambda a: _ack(_add_artifact_from_base64(a), ("id", "artifacts")),
    },
    {
        "name": "read_artifact",
        "description": (
            "Fetch one artifact's metadata (filename, url, caption, content_type, "
            "size). For a text-type artifact (log, .md, .json, .yaml, .csv, .diff, "
            "...) this also returns its content, capped at 256 KB with "
            "content_truncated set if it was cut off; a binary artifact never returns "
            "its bytes here -- fetch its url instead."
        ),
        "inputSchema": _object_schema(
            {"artifact_id": {"type": "integer", "description": "The artifact's id."}},
            ["artifact_id"],
        ),
        "handler": lambda a: services.read_artifact(a["artifact_id"]),
    },
    {
        "name": "delete_artifact",
        "description": (
            "Remove an artifact and its stored file. Answers with the idea's id and "
            "its remaining artifact list."
        ),
        "inputSchema": _object_schema(
            {"artifact_id": {"type": "integer", "description": "The artifact's id."}},
            ["artifact_id"],
        ),
        "handler": lambda a: _ack(services.delete_artifact(a["artifact_id"]), ("id", "artifacts")),
    },
    {
        "name": "list_recurring",
        "description": (
            "List recurring tasks: work that comes back again and again (syncing a fork "
            "with upstream, a release, a price check, bumping deployments, an audit), "
            "stored once with its procedure. Call this when the user asks to do such work "
            "again (\"sync X with upstream\", \"do the price check\", \"release Y\") "
            "before writing a new idea for it, and when they ask which recurring tasks are "
            "due. A task is named R<id>, never #<id> (that is an idea). Rows carry the "
            "project, cadence, whether it is due, the last run and any open run; due tasks "
            "come first. To do one, call run_recurring."
        ),
        "inputSchema": _object_schema(
            {
                "project": PROJECT_REF_ARG,
                "q": {
                    "type": "string",
                    "description": (
                        "Words that must all appear in the title, goal, procedure or "
                        "project folder/name; case-insensitive."
                    ),
                },
                "due_only": {"type": "boolean", "description": "Only the tasks that are due."},
                "include_paused": {"type": "boolean", "description": "Also list paused (inactive) tasks."},
                "full": {"type": "boolean", "description": "Full records (goal, context, procedure) instead of rows."},
            },
            [],
        ),
        "handler": lambda a: services.list_recurring(
            project=a.get("project"),
            q=a.get("q"),
            due_only=a.get("due_only", False),
            include_paused=a.get("include_paused", False),
            full=a.get("full", False),
        ),
    },
    {
        "name": "get_recurring",
        "description": (
            "Fetch one recurring task by id: its goal, context, procedure, cadence, last "
            "run and open run. Read it before changing the procedure with update_recurring."
        ),
        "inputSchema": _object_schema({"task_id": RECURRING_ID_ARG}, ["task_id"]),
        "handler": lambda a: services.get_recurring(a["task_id"]),
    },
    {
        "name": "run_recurring",
        "description": (
            "Start a run of a recurring task: creates a normal idea in the task's project "
            "with the task's goal and context, the last run's report as the baseline (last "
            "price, last merged tag, ...), the user's notes for this run, and the procedure "
            "as its plan. The run starts as planned, ready to work, unless the task asks for "
            "a plan review each run (then it is new: store or adjust the plan and wait for "
            "the user's OK as for any idea). Then work the returned idea like any other: "
            "get_idea on it, follow the plan, report, transition_idea to verify. Refused "
            "while another run of the task is still open; the error names that idea, which "
            "is the one to work on. Answers with the new idea's id, project_folder, title, "
            "status, allowed_transitions, recurring_id and project_root_path."
        ),
        "inputSchema": _object_schema(
            {"task_id": RECURRING_ID_ARG, **schemas.RECURRING_RUN_SCHEMAS}, ["task_id"]
        ),
        "handler": _run_recurring,
    },
    {
        "name": "create_recurring",
        "description": (
            "Store a piece of recurring work once, as a recurring task of a project, so "
            "later requests only need run_recurring. Use it when the user asks for it, or "
            "after offering it for work that clearly comes back (a second upstream sync, "
            "another release, a repeated price check). Write the title without a date or "
            "version, put the steps (or a pointer to the project's docs for them) in "
            "procedure, and set cadence_days only if the user wants it done on a schedule. "
            "Cross-project work goes on the workspace's project-management project. "
            "Answers with id, label, project_folder, title, due and open_run_id."
        ),
        "inputSchema": _object_schema(
            {
                "project": PROJECT_REF_ARG,
                **{f: _recurring_fields[f] for f in schemas.RECURRING_WRITE_FIELDS},
            },
            ["project", "title"],
        ),
        "handler": lambda a: _ack(
            services.create_recurring(a["project"], {k: v for k, v in a.items() if k != "project"}),
            RECURRING_ACK_KEYS,
        ),
    },
    {
        "name": "update_recurring",
        "description": (
            "Edit a recurring task. A given field replaces the stored value; append/prepend "
            "add to goal, context or procedure. Fix the procedure here whenever a run finds "
            "it wrong or incomplete, so the next run starts from the corrected steps. "
            "active=false pauses the task (never due, left out of lists). Pass "
            "if_unmodified_since=<updated_at from get_recurring> when replacing a non-empty "
            "field. Answers with id, label, project_folder, title, due, open_run_id, "
            "`updated` and updated_at."
        ),
        "inputSchema": _object_schema(
            {
                "task_id": RECURRING_ID_ARG,
                **{f: _recurring_fields[f] for f in schemas.RECURRING_UPDATE_FIELDS},
                **schemas.RECURRING_UPDATE_OPTION_SCHEMAS,
            },
            ["task_id"],
        ),
        "handler": _update_recurring,
    },
    {
        "name": "sync_git_status",
        "description": (
            "Check every project's Git status (clean, uncommitted, unpushed, ...) and "
            "store it on the Project record. Read-only against every project's "
            "checkout -- runs `git status`, never writes to a repo, only to this app's "
            "database -- so it is safe to call directly against the real instance, "
            "including from a session with no shell access to it. Takes no arguments. "
            "Only call this when asked to update/sync/refresh Git status; nothing "
            "triggers it automatically. Returns one result per project."
        ),
        "inputSchema": _object_schema({}, []),
        "handler": lambda a: services.sync_git_status(),
    },
]

TOOLS_BY_NAME = {t["name"]: t for t in TOOLS}


# ---------------------------------------------------------------------------
# Tool dispatch
# ---------------------------------------------------------------------------

def _validate_arguments(tool, arguments):
    allowed = set(tool["inputSchema"]["properties"])
    unknown = set(arguments) - allowed
    if unknown:
        return f"unknown argument(s): {', '.join(sorted(unknown))}"
    missing = [f for f in tool["inputSchema"]["required"] if f not in arguments]
    if missing:
        return f"missing required argument(s): {', '.join(missing)}"
    return None


def _text_result(payload, is_error=False):
    # No indent and no \uXXXX escapes: this text goes straight into the model's
    # context, where whitespace and escapes are tokens that carry nothing.
    text = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
    result = {"content": [{"type": "text", "text": text}]}
    if is_error:
        result["isError"] = True
    return result


def _error_result(message):
    return _text_result({"error": message}, is_error=True)


def _call_tool(params):
    name = params.get("name")
    arguments = params.get("arguments") or {}
    tool = TOOLS_BY_NAME.get(name)
    if tool is None:
        return _error_result(f"unknown tool {name!r}")

    problem = _validate_arguments(tool, arguments)
    if problem is not None:
        return _error_result(problem)

    try:
        payload = tool["handler"](arguments)
    except services.ServiceError as exc:
        # A ServiceError carries a message meant for a human (or an agent that can
        # read and correct itself), so it becomes isError content, not a transport
        # fault -- a JSON-RPC error is invisible to the model driving the tool call.
        if isinstance(exc, services.ValidationFailed):
            return _text_result({"error": "validation failed", "errors": exc.errors}, is_error=True)
        return _error_result(str(exc))
    except Exception as exc:  # noqa: BLE001 -- never let a handler bug become a 500
        return _error_result(f"internal error: {exc}")

    return _text_result(payload)


# ---------------------------------------------------------------------------
# JSON-RPC plumbing
# ---------------------------------------------------------------------------

def _rpc_error(request_id, code, message):
    return {"jsonrpc": "2.0", "id": request_id, "error": {"code": code, "message": message}}


def _rpc_result(request_id, result):
    return {"jsonrpc": "2.0", "id": request_id, "result": result}


def _handle_initialize(params):
    requested = (params or {}).get("protocolVersion")
    version = requested if requested in PROTOCOL_VERSIONS else DEFAULT_PROTOCOL_VERSION
    return {
        "protocolVersion": version,
        "capabilities": {"tools": {}},
        "serverInfo": SERVER_INFO,
    }


METHODS = {
    "initialize": lambda params: _handle_initialize(params),
    "ping": lambda params: {},
    "tools/list": lambda params: {"tools": [_public_tool(t) for t in TOOLS]},
    "tools/call": lambda params: _call_tool(params or {}),
}


def _public_tool(tool):
    return {k: tool[k] for k in ("name", "description", "inputSchema")}


def _is_notification(message):
    # A JSON-RPC request has an "id"; a notification omits it entirely and gets no
    # response body at all -- sending one back would itself violate the protocol.
    return "id" not in message


def _dispatch(message):
    method = message.get("method")
    params = message.get("params")
    handler = METHODS.get(method)
    if handler is None:
        return _rpc_error(message.get("id"), -32601, f"unknown method {method!r}")
    return _rpc_result(message.get("id"), handler(params))


def _is_valid_request_object(message):
    return (
        isinstance(message, dict)
        and message.get("jsonrpc") == "2.0"
        and isinstance(message.get("method"), str)
    )


@csrf_exempt
def mcp_endpoint(request):
    if request.method != "POST":
        return HttpResponseNotAllowed(["POST"])

    try:
        message = json.loads(request.body)
    except (json.JSONDecodeError, UnicodeDecodeError):
        return JsonResponse(_rpc_error(None, -32700, "malformed JSON"))

    if isinstance(message, list):
        # Batching was removed in protocol 2025-06-18; reject rather than silently
        # process only the first element.
        return JsonResponse(_rpc_error(None, -32600, "batched requests are not supported"))

    if not _is_valid_request_object(message):
        return JsonResponse(_rpc_error(None, -32600, "not a valid JSON-RPC 2.0 request object"))

    if _is_notification(message):
        # notifications/initialized and any other notification: acknowledge with an
        # empty body. A JSON-RPC response body here would itself be a protocol
        # violation, so there is nothing to dispatch to and nothing to return.
        return HttpResponse(status=202)

    return JsonResponse(_dispatch(message))
