from django import forms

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


class IdeaEditForm(IdeaForm):
    # Only an existing idea can be moved: a create takes its project from the URL or
    # the create_idea argument, never from the body, so IdeaForm stays without it and
    # the edit paths (the inline form, PATCH /api/ideas/<pk>/, MCP update_idea) bind
    # this one. First in the field order so the select heads the edit form.
    class Meta(IdeaForm.Meta):
        fields = ["project", *IdeaForm.Meta.fields]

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
