"""Links between ideas: "part of" (Idea.parent) and "depends on" (Idea.depends_on).

The rules live here and are applied by the one pair of form fields every write path goes
through (core/forms.py), so the web, the API, MCP and the admin cannot disagree.

"Part of" is one level deep: a part cannot have parts of its own. Dependencies may chain,
across projects too, but never in a circle.
"""

import re

from django.core.exceptions import ValidationError
from django.db.models import Q

# Where an idea's text can name another idea.
MENTION_FIELDS = ("title", "goal", "context", "notes", "plan", "report", "review", "waiting_for")

_REF_RE = re.compile(r"#?(\d{1,18})")


def parse_refs(value):
    """Idea ids from `value`: "#12, 15" (the edit form), a list, one number or nothing.

    Duplicates are dropped, order is kept. Raises ValueError on anything else.
    """
    if value is None or value == "":
        return []
    if isinstance(value, str):
        value = [token for token in re.split(r"[\s,;]+", value) if token]
    elif not isinstance(value, (list, tuple)):
        value = [value]
    ids = []
    for item in value:
        pk = getattr(item, "pk", item)
        if isinstance(pk, str):
            match = _REF_RE.fullmatch(pk.strip())
            pk = int(match.group(1)) if match else pk
        if not isinstance(pk, int) or isinstance(pk, bool) or not 0 < pk < 10**18:
            raise ValueError(f"{pk!r} is not an idea number")
        if pk not in ids:
            ids.append(pk)
    return ids


def check_parent(idea, parent):
    """Refuse making `idea` a part of `parent` when that breaks a rule."""
    if parent.pk == idea.pk:
        raise ValidationError("an idea cannot be part of itself")
    if parent.parent_id is not None:
        raise ValidationError(
            f"#{parent.pk} is itself a part of #{parent.parent_id}; a part cannot have parts"
        )
    if idea.pk is not None and idea.parts.exists():
        raise ValidationError(f"#{idea.pk} has parts of its own, so it cannot be a part")


def check_depends_on(idea, added):
    """Refuse new dependencies of `idea` on the ideas in `added` that would close a circle."""
    if idea.pk is None or not added:
        return
    if any(other.pk == idea.pk for other in added):
        raise ValidationError("an idea cannot depend on itself")
    # Every edge at once: there are few, and walking them one query at a time is not.
    through = type(idea).depends_on.through.objects
    edges = {}
    for source, target in through.values_list("from_idea_id", "to_idea_id"):
        edges.setdefault(source, []).append(target)
    for other in added:
        stack, seen = [other.pk], set()
        while stack:
            current = stack.pop()
            if current == idea.pk:
                raise ValidationError(
                    f"#{other.pk} already depends on #{idea.pk}, directly or through others"
                )
            if current not in seen:
                seen.add(current)
                stack.extend(edges.get(current, ()))


def find_mentions(idea):
    """The other ideas whose text names `idea` as #<id> or /ideas/<id>/, oldest first.

    "PR #12" and "issue #12" name something else, as does an anchor in a URL.
    """
    pattern = re.compile(
        rf"(?<![\w&/#])(?<![Pp][Rr] )(?<![Ii]ssue )#{idea.pk}(?!\w)|/ideas/{idea.pk}(?!\d)"
    )
    query = Q()
    for field in MENTION_FIELDS:
        query |= Q(**{f"{field}__contains": f"#{idea.pk}"})
        query |= Q(**{f"{field}__contains": f"/ideas/{idea.pk}"})
    candidates = type(idea).objects.filter(query).exclude(pk=idea.pk)
    return sorted(
        (c for c in candidates if any(pattern.search(getattr(c, f)) for f in MENTION_FIELDS)),
        key=lambda c: c.pk,
    )
