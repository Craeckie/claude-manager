"""Reusable JSON Schema fragments and field metadata.

Consumed by both `core/openapi.py` and `core/mcp.py` so the two descriptions of a field
cannot disagree. Everything here is derived from `core.models` / `core.transitions` /
`core.forms` rather than retyped, so it can never fall behind them.
"""

from .forms import IdeaEditForm, IdeaForm, ProjectForm, RecurringTaskForm
from .models import APPENDABLE_FIELDS, REVISION_FIELDS, Idea, Project, RecurringTask
from .transitions import IDEA_TRANSITIONS, PROJECT_TRANSITIONS

PROJECT_STATUS_VALUES = list(Project.Status.values)
PROJECT_GIT_STATUS_VALUES = list(Project.GitStatus.values)
IDEA_STATUS_VALUES = list(Idea.Status.values)
IDEA_KIND_VALUES = list(Idea.Kind.values)
IDEA_PRIORITY_VALUES = list(Idea.Priority.values)


def _transition_targets(transitions_table):
    targets = {t.target for targets in transitions_table.values() for t in targets}
    return sorted(targets)


PROJECT_TRANSITION_TARGETS = _transition_targets(PROJECT_TRANSITIONS)
IDEA_TRANSITION_TARGETS = _transition_targets(IDEA_TRANSITIONS)

PROJECT_WRITE_FIELDS = tuple(ProjectForm.Meta.fields)
IDEA_WRITE_FIELDS = tuple(IdeaForm.Meta.fields)
# An update additionally accepts `project` -- a move; a create gets its project from
# the URL or the tool argument instead, which is why the two tuples differ. It also
# takes `parent`; dependencies are changed with the add/remove options, never replaced.
IDEA_UPDATE_FIELDS = tuple(f for f in IdeaEditForm.Meta.fields if f != "depends_on")


def _help_text(model, field_name):
    return model._meta.get_field(field_name).help_text or None


PROJECT_FIELD_SCHEMAS = {
    "name": {"type": "string", "description": "The project's display name. Must be unique."},
    "folder": {
        "type": "string",
        "description": (
            "The project's directory name under the workspace root. Must be unique; used "
            "to resolve a project by folder instead of id."
        ),
    },
    "description": {
        "type": "string",
        "description": "Free-form summary of what the project is.",
    },
    "tags": {
        "type": "array",
        "items": {"type": "string"},
        "description": (
            "Lowercase search words (letters, digits and : . _ + # -; at most 40 characters "
            "each). Convention: one type:<x> tag (type:android-app, type:web-service, "
            "type:cli, ...) plus topic and alias words. Replaces the whole list; "
            "tags_add / tags_remove change it in place. A comma-separated string also works."
        ),
    },
}

PROJECT_UPDATE_OPTION_SCHEMAS = {
    "tags_add": {
        "type": "array",
        "items": {"type": "string"},
        "description": "Tags to add to the existing ones. Not combinable with tags.",
    },
    "tags_remove": {
        "type": "array",
        "items": {"type": "string"},
        "description": "Tags to remove from the existing ones. Not combinable with tags.",
    },
}

# list_projects filters, shared by the MCP tool and GET /api/projects/.
PROJECT_SEARCH_SCHEMAS = {
    "tag": {
        "type": ["string", "array"],
        "items": {"type": "string"},
        "description": (
            "Only projects that have this exact tag (case-insensitive); a list means all of them."
        ),
    },
    "q": {
        "type": "string",
        "description": (
            "Find a project by words: every word must occur in its folder, name, description "
            "or a tag (plural-insensitive). Best matches first; a tag or folder hit ranks above "
            "a description hit."
        ),
    },
}

IDEA_FIELD_SCHEMAS = {
    "project": {
        # Same union as the MCP project argument: an id or a folder name.
        "type": ["string", "integer"],
        "description": (
            "Move the idea to this project, given as its id or its folder name. The "
            "idea keeps its id, status, sections, plan, report, review, commits, "
            "screenshots and artifacts. Only accepted on an update, not on a create."
        ),
    },
    "parent": {
        "type": ["integer", "null"],
        "description": (
            "Make the idea a part of this one (its number); null removes the link. One "
            "level: a part cannot have parts. Only accepted on an update, not on a create."
        ),
    },
    "title": {"type": "string", "description": "Short summary of the idea."},
    "kind": {
        "type": "string",
        "enum": IDEA_KIND_VALUES,
        "description": _help_text(Idea, "kind"),
    },
    "priority": {
        "type": "string",
        "enum": IDEA_PRIORITY_VALUES,
        "description": _help_text(Idea, "priority"),
    },
    "goal": {"type": "string", "description": _help_text(Idea, "goal")},
    "context": {"type": "string", "description": _help_text(Idea, "context")},
    "notes": {"type": "string", "description": _help_text(Idea, "notes")},
    "plan": {"type": "string", "description": _help_text(Idea, "plan")},
    "report": {"type": "string", "description": _help_text(Idea, "report")},
    "review": {"type": "string", "description": _help_text(Idea, "review")},
    "commits": {
        "type": "array",
        "items": {"type": "string"},
        "description": _help_text(Idea, "commits"),
    },
    "needs_verification": {
        "type": "boolean",
        "description": _help_text(Idea, "needs_verification") + " Defaults to false.",
    },
    "waiting_for": {
        "type": "string",
        "maxLength": Idea._meta.get_field("waiting_for").max_length,
        "description": _help_text(Idea, "waiting_for"),
    },
}

# update_idea's write options (#704), shared by the MCP tool and PATCH /api/ideas/<pk>/.
def _text_addition(verb):
    return {
        "type": "object",
        "properties": {f: {"type": "string"} for f in APPENDABLE_FIELDS},
        "additionalProperties": False,
        "description": (
            f"{{field: text}} to {verb} the stored text of goal, context, notes, plan, report "
            "or review, joined with a blank line (an empty field just takes the text). "
            "Nothing else is re-sent or overwritten. A field cannot be both replaced and "
            "given here in one call."
        ),
    }


IDEA_UPDATE_OPTION_SCHEMAS = {
    "append": _text_addition("add after"),
    "prepend": _text_addition("add before (newest-first logs)"),
    "commits_add": {
        "type": "array",
        "items": {"type": "string"},
        "description": (
            "Commit hashes to add to commits; ones already listed (also abbreviated) are "
            "skipped. Not combinable with commits."
        ),
    },
    "depends_on_add": {
        "type": "array",
        "items": {"type": "integer"},
        "description": (
            "Numbers of ideas, in any project, that have to be finished before this one. "
            "A circle is refused."
        ),
    },
    "depends_on_remove": {
        "type": "array",
        "items": {"type": "integer"},
        "description": "Numbers of ideas this one no longer depends on.",
    },
    "if_unmodified_since": {
        "type": "string",
        "format": "date-time",
        "description": (
            "updated_at from the get_idea read this write is based on. If any field this "
            "call replaces was changed after it (by anyone), nothing is written and the "
            "error names who changed what. Pass it whenever you replace a non-empty "
            "field; append, prepend and commits_add never need it."
        ),
    },
}

REVISION_FIELD_VALUES = list(REVISION_FIELDS)

LINK_SCHEMA = {
    "type": "object",
    "description": "A linked idea.",
    "properties": {
        "id": {"type": "integer"},
        "title": {"type": "string"},
        "status": {"type": "string", "enum": IDEA_STATUS_VALUES},
    },
    "required": ["id", "title", "status"],
}


def _link_list(description):
    return {"type": "array", "items": LINK_SCHEMA, "description": description}

REVISION_SCHEMA = {
    "type": "object",
    "description": "One kept old value of a field, before the write at created_at replaced it.",
    "properties": {
        "id": {"type": "integer"},
        "old_value": {
            "type": ["string", "array"],
            "items": {"type": "string"},
            "description": "The value before the change (a list for commits).",
        },
        "created_at": {"type": "string", "format": "date-time"},
        "source": {
            "type": ["string", "null"],
            "description": "web, admin, api or mcp; null for a write outside a request.",
        },
    },
    "required": ["id", "old_value", "created_at", "source"],
}

SCREENSHOT_SCHEMA = {
    "type": "object",
    "properties": {
        "id": {"type": "integer"},
        "url": {"type": "string", "description": "URL to fetch the stored image from."},
        "caption": {"type": "string"},
        "created_at": {"type": "string", "format": "date-time"},
    },
    "required": ["id", "url", "caption", "created_at"],
}

ARTIFACT_SCHEMA = {
    "type": "object",
    "properties": {
        "id": {"type": "integer"},
        "filename": {"type": "string"},
        "url": {"type": "string", "description": "URL to fetch the stored file from."},
        "caption": {"type": "string"},
        "content_type": {"type": "string"},
        "size": {"type": "integer", "description": "Size of the stored file, in bytes."},
        "created_at": {"type": "string", "format": "date-time"},
    },
    "required": ["id", "filename", "url", "caption", "content_type", "size", "created_at"],
}

TRANSITION_SCHEMA = {
    "type": "object",
    "description": "A legal move out of a record's current status.",
    "properties": {
        "target": {"type": "string", "description": "The status this transition moves to."},
        "label": {"type": "string", "description": "Human-readable label for the transition."},
    },
    "required": ["target", "label"],
}

ERROR_SCHEMA = {
    "type": "object",
    "properties": {"error": {"type": "string"}},
    "required": ["error"],
}

VALIDATION_ERROR_SCHEMA = {
    "type": "object",
    "properties": {
        "errors": {
            "type": "object",
            "description": "Per-field validation messages.",
            "additionalProperties": {"type": "array", "items": {"type": "string"}},
        }
    },
    "required": ["errors"],
}

PROJECT_SCHEMA = {
    "type": "object",
    "properties": {
        "id": {"type": "integer"},
        "name": PROJECT_FIELD_SCHEMAS["name"],
        "folder": PROJECT_FIELD_SCHEMAS["folder"],
        "description": PROJECT_FIELD_SCHEMAS["description"],
        "tags": PROJECT_FIELD_SCHEMAS["tags"],
        "status": {
            "type": "string",
            "enum": PROJECT_STATUS_VALUES,
            "description": "Lifecycle status. Change it with transition_project, not here.",
        },
        "status_display": {"type": "string", "description": "Human-readable status label."},
        "git_status": {
            "type": "string",
            "enum": PROJECT_GIT_STATUS_VALUES,
            "description": (
                "Git status as of the last `sync_git_status` management command run "
                "(clean, uncommitted, unpushed, ...). Run by hand, so this can be stale."
            ),
        },
        "git_status_display": {"type": "string", "description": "Human-readable git status label."},
        "git_detail": {
            "type": "string",
            "description": "Short detail for git_status, e.g. counts of uncommitted/unpushed changes.",
        },
        "git_checked_at": {
            "type": ["string", "null"],
            "format": "date-time",
            "description": "When git_status was last synced, or null if never.",
        },
        "root_path": {
            "type": "string",
            "description": "Absolute path to the project's directory on disk.",
        },
        "code_dir": {
            "type": "string",
            "description": (
                "\"app\" when the code lives in the submodule app/ under root_path (a two-repo "
                "project: cd there for code work), else an empty string."
            ),
        },
        "created_at": {"type": "string", "format": "date-time"},
        "updated_at": {"type": "string", "format": "date-time"},
        "allowed_transitions": {"type": "array", "items": TRANSITION_SCHEMA},
    },
    "required": [
        "id",
        "name",
        "folder",
        "description",
        "tags",
        "status",
        "status_display",
        "git_status",
        "git_status_display",
        "git_detail",
        "git_checked_at",
        "root_path",
        "code_dir",
        "created_at",
        "updated_at",
        "allowed_transitions",
    ],
}

IDEA_SCHEMA = {
    "type": "object",
    "properties": {
        "id": {"type": "integer"},
        "project_id": {"type": "integer"},
        "project_folder": {"type": "string"},
        "project_name": {"type": "string"},
        "title": IDEA_FIELD_SCHEMAS["title"],
        "kind": IDEA_FIELD_SCHEMAS["kind"],
        "kind_display": {
            "type": "string",
            "description": (
                "Human-readable type label. Blank when kind is \"other\" -- that value "
                "means no type was set, not a real category, so it is never displayed."
            ),
        },
        "priority": IDEA_FIELD_SCHEMAS["priority"],
        "goal": IDEA_FIELD_SCHEMAS["goal"],
        "context": IDEA_FIELD_SCHEMAS["context"],
        "notes": IDEA_FIELD_SCHEMAS["notes"],
        "plan": IDEA_FIELD_SCHEMAS["plan"],
        "report": IDEA_FIELD_SCHEMAS["report"],
        "review": IDEA_FIELD_SCHEMAS["review"],
        "commits": IDEA_FIELD_SCHEMAS["commits"],
        "needs_verification": IDEA_FIELD_SCHEMAS["needs_verification"],
        "waiting_for": IDEA_FIELD_SCHEMAS["waiting_for"],
        "parent": {
            "anyOf": [LINK_SCHEMA, {"type": "null"}],
            "description": "The idea this one is a part of, or null.",
        },
        "parts": _link_list("The ideas that are parts of this one."),
        "depends_on": _link_list(
            "Every dependency; those not implemented or abandoned still block this idea."
        ),
        "blocks": _link_list("The ideas that depend on this one."),
        "mentioned_by": _link_list(
            "Ideas naming this one in their text, not linked otherwise. Single-idea reads only."
        ),
        "warning": {
            "type": "string",
            "description": "Only on a transition that went through but looks early.",
        },
        "recurring_id": {
            "type": ["integer", "null"],
            "description": "The recurring task this idea is a run of (see get_recurring), or null.",
        },
        "status": {
            "type": "string",
            "enum": IDEA_STATUS_VALUES,
            "description": "Lifecycle status. Change it with transition_idea, not here.",
        },
        "status_display": {"type": "string", "description": "Human-readable status label."},
        "created_at": {"type": "string", "format": "date-time"},
        "updated_at": {"type": "string", "format": "date-time"},
        "allowed_transitions": {"type": "array", "items": TRANSITION_SCHEMA},
        "prompt": {
            "type": "string",
            "description": "The ready-to-execute instruction text (Idea.build_prompt()).",
        },
        "project_root_path": {
            "type": "string",
            "description": "Absolute path to `cd` into before acting on this idea.",
        },
        "screenshots": {
            "type": "array",
            "items": SCREENSHOT_SCHEMA,
            "description": "Screenshots attached to this idea, oldest first.",
        },
        "artifacts": {
            "type": "array",
            "items": ARTIFACT_SCHEMA,
            "description": (
                "Any files attached to this idea (logs, specs, binaries, ...), oldest "
                "first -- unlike screenshots, attachable in every idea status."
            ),
        },
    },
    "required": [
        "id",
        "project_id",
        "project_folder",
        "project_name",
        "title",
        "kind",
        "kind_display",
        "priority",
        "goal",
        "context",
        "notes",
        "plan",
        "report",
        "review",
        "commits",
        "needs_verification",
        "waiting_for",
        "parent",
        "parts",
        "depends_on",
        "blocks",
        "recurring_id",
        "status",
        "status_display",
        "created_at",
        "updated_at",
        "allowed_transitions",
        "prompt",
        "project_root_path",
        "screenshots",
        "artifacts",
    ],
}


# ---------------------------------------------------------------------------
# Recurring tasks (#836)
# ---------------------------------------------------------------------------

RECURRING_WRITE_FIELDS = tuple(f for f in RecurringTaskForm.Meta.fields if f != "project")
RECURRING_UPDATE_FIELDS = tuple(RecurringTaskForm.Meta.fields)

RECURRING_FIELD_SCHEMAS = {
    "project": {
        "type": ["string", "integer"],
        "description": "Move the task to this project, given as its id or folder name. Only on an update.",
    },
    "title": {"type": "string", "description": _help_text(RecurringTask, "title")},
    "priority": {
        "type": "string",
        "enum": IDEA_PRIORITY_VALUES,
        "description": _help_text(RecurringTask, "priority"),
    },
    "kind": {"type": "string", "enum": IDEA_KIND_VALUES, "description": _help_text(RecurringTask, "kind")},
    "needs_verification": {
        "type": "boolean",
        "description": _help_text(RecurringTask, "needs_verification") + " Defaults to false.",
    },
    "review_plan_each_run": {
        "type": "boolean",
        "description": _help_text(RecurringTask, "review_plan_each_run") + " Defaults to false.",
    },
    "cadence_days": {
        "type": ["integer", "null"],
        "minimum": 1,
        "description": _help_text(RecurringTask, "cadence_days"),
    },
    "active": {"type": "boolean", "description": _help_text(RecurringTask, "active") + " Defaults to true."},
    "goal": {"type": "string", "description": _help_text(RecurringTask, "goal")},
    "context": {"type": "string", "description": _help_text(RecurringTask, "context")},
    "procedure": {"type": "string", "description": _help_text(RecurringTask, "procedure")},
}


def _recurring_text_addition(verb):
    return {
        "type": "object",
        "properties": {f: {"type": "string"} for f in ("goal", "context", "procedure")},
        "additionalProperties": False,
        "description": (
            f"{{field: text}} to {verb} the stored goal, context or procedure, joined with a "
            "blank line. A field cannot be both replaced and given here in one call."
        ),
    }


RECURRING_UPDATE_OPTION_SCHEMAS = {
    "append": _recurring_text_addition("add after"),
    "prepend": _recurring_text_addition("add before"),
    "if_unmodified_since": {
        "type": "string",
        "format": "date-time",
        "description": (
            "updated_at from the get_recurring read this write is based on. If the task was "
            "changed after it, nothing is written. Pass it whenever you replace a non-empty field."
        ),
    },
}

RECURRING_RUN_SCHEMAS = {
    "notes": {
        "type": "string",
        "description": (
            "What is special about this run, in the user's words (e.g. \"also check the R290 "
            "model\"). Goes first into the run's notes."
        ),
    },
    "title": {
        "type": "string",
        "description": "The run's title. Default: the task's title and today's date.",
    },
}

RECURRING_ROW_SCHEMA = {
    "type": "object",
    "properties": {
        "id": {"type": "integer"},
        "label": {"type": "string", "description": "R<id>: how a task is named, unlike an idea's #<id>."},
        "project_folder": {"type": "string"},
        "project_name": {"type": "string"},
        "title": RECURRING_FIELD_SCHEMAS["title"],
        "cadence_days": RECURRING_FIELD_SCHEMAS["cadence_days"],
        "active": RECURRING_FIELD_SCHEMAS["active"],
        "due": {
            "type": "boolean",
            "description": "Active, has a cadence, its time has come, and no run is open.",
        },
        "next_due_at": {
            "type": ["string", "null"],
            "format": "date-time",
            "description": "When it is due next; null when paused or on request only.",
        },
        "last_run_id": {"type": ["integer", "null"], "description": "The newest run's idea id."},
        "last_run_at": {"type": ["string", "null"], "format": "date-time"},
        "last_run_status": {"type": ["string", "null"], "enum": [*IDEA_STATUS_VALUES, None]},
        "open_run_id": {
            "type": ["integer", "null"],
            "description": "A run that is still open (not implemented or abandoned); run_recurring refuses while there is one.",
        },
    },
    "required": [
        "id", "label", "project_folder", "project_name", "title", "cadence_days", "active", "due",
        "next_due_at", "last_run_id", "last_run_at", "last_run_status", "open_run_id",
    ],
}

RECURRING_SCHEMA = {
    "type": "object",
    "properties": {
        **RECURRING_ROW_SCHEMA["properties"],
        "project_id": {"type": "integer"},
        "kind": RECURRING_FIELD_SCHEMAS["kind"],
        "priority": RECURRING_FIELD_SCHEMAS["priority"],
        "needs_verification": RECURRING_FIELD_SCHEMAS["needs_verification"],
        "review_plan_each_run": RECURRING_FIELD_SCHEMAS["review_plan_each_run"],
        "goal": RECURRING_FIELD_SCHEMAS["goal"],
        "context": RECURRING_FIELD_SCHEMAS["context"],
        "procedure": RECURRING_FIELD_SCHEMAS["procedure"],
        "run_count": {"type": "integer"},
        "created_at": {"type": "string", "format": "date-time"},
        "updated_at": {"type": "string", "format": "date-time"},
    },
    "required": [
        *RECURRING_ROW_SCHEMA["required"], "project_id", "kind", "priority", "needs_verification",
        "review_plan_each_run", "goal", "context", "procedure", "run_count", "created_at", "updated_at",
    ],
}
