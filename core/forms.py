from django import forms

from . import links
from .models import Idea, Project, RecurringTask, normalize_tags


class TagsField(forms.Field):
    """A project's tags: a list from the API/MCP, or the edit form's comma-separated text."""

    widget = forms.TextInput

    def __init__(self, *args, encoder=None, decoder=None, **kwargs):
        # JSONField.formfield passes its JSON encoder/decoder; a tag list needs neither.
        super().__init__(*args, **kwargs)

    def prepare_value(self, value):
        return ", ".join(value) if isinstance(value, (list, tuple)) else value

    def to_python(self, value):
        try:
            return normalize_tags(value)
        except ValueError as exc:
            raise forms.ValidationError(str(exc))

    def has_changed(self, initial, data):
        return normalize_tags(initial) != self.clean(data)


class IdeaRefsField(forms.Field):
    """Ideas named by number: "#12, 15" from a form, a list of ids from the API/MCP."""

    widget = forms.TextInput

    def prepare_value(self, value):
        if isinstance(value, str):
            return value
        if value is None:
            return ""
        values = value if isinstance(value, (list, tuple)) else [value]
        return ", ".join(f"#{getattr(v, 'pk', v)}" for v in values)

    def to_python(self, value):
        try:
            ids = links.parse_refs(value)
        except ValueError as exc:
            raise forms.ValidationError(str(exc))
        found = Idea.objects.in_bulk(ids)
        missing = [f"#{pk}" for pk in ids if pk not in found]
        if missing:
            raise forms.ValidationError(f"no idea {', '.join(missing)}")
        return [found[pk] for pk in ids]

    def has_changed(self, initial, data):
        try:
            return set(links.parse_refs(initial)) != set(links.parse_refs(data))
        except ValueError:
            return True


class IdeaRefField(IdeaRefsField):
    """At most one idea."""

    def to_python(self, value):
        ideas = super().to_python(value)
        if len(ideas) > 1:
            raise forms.ValidationError("only one idea here")
        return ideas[0] if ideas else None


class IdeaLinkFields(forms.Form):
    """The two link fields with their rules (core/links.py), mixed into every form that
    can write them. A submission that never mentions a field leaves the link alone."""

    parent = IdeaRefField(
        required=False, label="Part of", widget=forms.TextInput(attrs={"placeholder": "#12"})
    )
    depends_on = IdeaRefsField(
        required=False, widget=forms.TextInput(attrs={"placeholder": "#12, #15"})
    )

    def clean_parent(self):
        if self.add_prefix("parent") not in self.data:
            return self.instance.parent
        parent = self.cleaned_data.get("parent")
        if parent is not None and parent.pk != self.instance.parent_id:
            links.check_parent(self.instance, parent)
        return parent

    def clean_depends_on(self):
        current = list(self.instance.depends_on.all()) if self.instance.pk else []
        if self.add_prefix("depends_on") not in self.data:
            return current
        ideas = self.cleaned_data.get("depends_on") or []
        # Only the new ones: a link that already stands is not this edit's to refuse.
        links.check_depends_on(self.instance, [i for i in ideas if i not in current])
        return ideas


class IdeaForm(forms.ModelForm):
    class Meta:
        model = Idea
        fields = [
            "title", "priority", "kind", "needs_verification", "waiting_for", "goal", "context",
            "notes", "plan", "report",
            "review", "commits",
        ]

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        # The model's blank=True only exists so a create that never mentions a type is
        # legal (the JS-off add form, POST /api/ideas/, MCP create_idea). It is not an
        # unset state: "other" is what unset means. So the select drops Django's empty
        # choice, which would otherwise read as a sixth, nameless type.
        self.fields["kind"].required = False
        self.fields["kind"].choices = Idea.Kind.choices
        # Same for priority: omitted means the default, and there is no empty choice.
        self.fields["priority"].required = False
        self.fields["priority"].choices = Idea.Priority.choices

    def clean_priority(self):
        # Like kind: a create or edit that never mentions it means the default.
        return self.cleaned_data.get("priority") or Idea.Priority.MEDIUM

    def clean_kind(self):
        return self.cleaned_data.get("kind") or Idea.Kind.OTHER

    def clean_commits(self):
        commits = self.cleaned_data.get("commits")
        return commits if commits is not None else []


def _with_links(fields):
    at = fields.index("waiting_for") + 1
    return [*fields[:at], "parent", "depends_on", *fields[at:]]


class IdeaEditForm(IdeaLinkFields, IdeaForm):
    # Only an existing idea can be moved: a create takes its project from the URL or
    # the create_idea argument, never from the body, so IdeaForm stays without it and
    # the edit paths (the inline form, PATCH /api/ideas/<pk>/, MCP update_idea) bind
    # this one. First in the field order so the select heads the edit form.
    class Meta(IdeaForm.Meta):
        fields = ["project", *_with_links(IdeaForm.Meta.fields)]

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        # No "---------" row: an idea always belongs to exactly one project. Not
        # required either: a POST that never mentions project (a client written
        # before the select existed) is an edit, not a move -- see clean_project.
        self.fields["project"].empty_label = None
        self.fields["project"].required = False
        self.fields["project"].queryset = Project.objects.order_by("name")

    def clean_project(self):
        return self.cleaned_data.get("project") or self.instance.project


class IdeaAdminForm(IdeaLinkFields, forms.ModelForm):
    class Meta:
        model = Idea
        fields = "__all__"


class IdeaCreateForm(IdeaForm):
    # The add-idea form (htmx and the JS-off page) shows no plan box: a plan is written
    # in a separate pass, after the idea exists. MCP/API can still create with a plan by
    # using IdeaForm directly (see services.create_idea). Unlike plan, kind and
    # needs_verification are one click each, so they belong in the add form too.
    class Meta(IdeaForm.Meta):
        fields = [
            "title", "priority", "kind", "needs_verification", "goal", "context", "notes",
            "waiting_for",
        ]


class ProjectForm(forms.ModelForm):
    class Meta:
        model = Project
        fields = ["name", "folder", "description", "tags"]
        field_classes = {"tags": TagsField}


class RecurringTaskForm(forms.ModelForm):
    """A recurring task (#836), for the web form, the API and MCP alike.

    `project` is included: the task's project is chosen in the add form, and an update
    may move it. The services resolve a folder name to a pk before binding.
    """

    class Meta:
        model = RecurringTask
        fields = [
            "project", "title", "priority", "kind", "needs_verification", "review_plan_each_run",
            "cadence_days", "active", "goal", "context", "procedure",
        ]
        widgets = {
            "goal": forms.Textarea(attrs={"rows": 3}),
            "context": forms.Textarea(attrs={"rows": 4}),
            "procedure": forms.Textarea(attrs={"rows": 10}),
        }

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields["project"].empty_label = None
        self.fields["project"].queryset = Project.objects.order_by("name")
        # Like an idea's: omitted means the default, never an empty choice.
        for name, choices in (("kind", Idea.Kind.choices), ("priority", Idea.Priority.choices)):
            self.fields[name].required = False
            self.fields[name].choices = choices
        self.fields["cadence_days"].min_value = 1
        self.fields["cadence_days"].widget.attrs["min"] = 1

    def clean_priority(self):
        return self.cleaned_data.get("priority") or Idea.Priority.MEDIUM

    def clean_kind(self):
        return self.cleaned_data.get("kind") or Idea.Kind.OTHER

    def clean_cadence_days(self):
        days = self.cleaned_data.get("cadence_days")
        if days is not None and days < 1:
            raise forms.ValidationError("A cadence is at least one day; leave it empty for on request only.")
        return days
