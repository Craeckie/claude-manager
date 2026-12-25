"""The In progress status, the "waiting for" note and the idle marker (#951)."""

from datetime import timedelta
from unittest import mock

from django.test import TestCase
from django.urls import reverse
from django.utils import timezone

from . import activity, schemas, services
from .models import Event, Idea, IDLE_DAYS_MARKER, Project
from .tests import expand_lazy
from .tests_mcp import MCPTestCase


def make_project(folder="alpha"):
    return Project.objects.create(name=folder.title(), folder=folder)


def age(idea, days):
    """Set an idea's last change `days` back; update() leaves auto_now alone."""
    Idea.objects.filter(pk=idea.pk).update(updated_at=timezone.now() - timedelta(days=days, hours=1))
    return Idea.objects.get(pk=idea.pk)


def targets(idea):
    return [(t.target, t.label) for t in idea.allowed_transitions()]


class InProgressTransitionTests(TestCase):
    def setUp(self):
        self.project = make_project()

    def idea(self, status, **extra):
        return Idea.objects.create(project=self.project, title="T", status=status, **extra)

    def test_planned_offers_start_and_still_finishes_without_it(self):
        self.assertEqual(
            targets(self.idea("planned", needs_verification=True)),
            [("in_progress", "Start"), ("verify", "Ready to verify"), ("abandoned", "Abandon")],
        )
        self.assertEqual(
            targets(self.idea("planned")),
            [("in_progress", "Start"), ("implemented", "Done"), ("abandoned", "Abandon")],
        )

    def test_in_progress_finishes_pauses_or_abandons(self):
        self.assertEqual(
            targets(self.idea("in_progress", needs_verification=True)),
            [("verify", "Ready to verify"), ("planned", "Pause"), ("abandoned", "Abandon")],
        )
        self.assertEqual(
            targets(self.idea("in_progress")),
            [("implemented", "Done"), ("planned", "Pause"), ("abandoned", "Abandon")],
        )

    def test_new_cannot_start(self):
        self.assertFalse(self.idea("new").can_transition_to("in_progress"))

    def test_verify_from_in_progress_without_verification_closes(self):
        idea = self.idea("in_progress")
        self.assertEqual(services.transition_idea(idea.pk, "verify")["status"], "implemented")

    def test_verify_from_in_progress_with_verification_waits(self):
        idea = self.idea("in_progress", needs_verification=True)
        self.assertEqual(services.transition_idea(idea.pk, "verify")["status"], "verify")

    def test_in_progress_is_open(self):
        idea = self.idea("in_progress")
        self.assertFalse(idea.is_closed)
        self.assertIn(idea.pk, [i["id"] for i in services.list_ideas(open_only=True)])

    def test_project_counts_list_it_after_verify(self):
        for status in ("new", "planned", "in_progress", "verify"):
            self.idea(status)
        self.assertEqual(
            self.project.open_idea_counts,
            [("verify", 1), ("in progress", 1), ("planned", 1), ("new", 1)],
        )


class WaitingForTests(TestCase):
    def setUp(self):
        self.project = make_project()
        self.idea = Idea.objects.create(project=self.project, title="T", status="planned")

    def test_stored_as_one_line(self):
        services.update_idea(self.idea.pk, {"waiting_for": "  you:\nmerge   PR 381 "})
        self.assertEqual(Idea.objects.get(pk=self.idea.pk).waiting_for, "you: merge PR 381")

    def test_too_long_is_refused(self):
        with self.assertRaises(services.ValidationFailed):
            services.update_idea(self.idea.pk, {"waiting_for": "x" * 201})

    def test_closing_clears_it_on_every_write_path(self):
        for target in ("abandoned", "implemented"):
            idea = Idea.objects.create(project=self.project, title="T", status="planned", waiting_for="x")
            services.transition_idea(idea.pk, target)
            self.assertEqual(Idea.objects.get(pk=idea.pk).waiting_for, "", target)
        self.idea.status = "abandoned"
        self.idea.waiting_for = "x"
        self.idea.save()
        self.assertEqual(Idea.objects.get(pk=self.idea.pk).waiting_for, "")

    def test_open_transitions_keep_it(self):
        services.update_idea(self.idea.pk, {"waiting_for": "a release"})
        services.transition_idea(self.idea.pk, "in_progress")
        self.assertEqual(Idea.objects.get(pk=self.idea.pk).waiting_for, "a release")

    def test_record_row_and_search_carry_it(self):
        services.update_idea(self.idea.pk, {"waiting_for": "sherpa-onnx > 2.0.4"})
        self.assertEqual(services.get_idea(self.idea.pk)["waiting_for"], "sherpa-onnx > 2.0.4")
        row = services.list_ideas(full=False)[0]
        self.assertEqual(row["waiting_for"], "sherpa-onnx > 2.0.4")
        self.assertEqual(row["updated_at"], Idea.objects.get(pk=self.idea.pk).updated_at.isoformat())
        self.assertEqual([i["id"] for i in services.list_ideas(q="sherpa")], [self.idea.pk])

    def test_create_takes_it(self):
        data = services.create_idea("alpha", {"title": "N", "waiting_for": "you: a key"})
        self.assertEqual(data["waiting_for"], "you: a key")

    def test_schemas_describe_it(self):
        self.assertIn("waiting_for", schemas.IDEA_SCHEMA["properties"])
        self.assertIn("waiting_for", schemas.IDEA_SCHEMA["required"])


class IdleMarkerTests(TestCase):
    def setUp(self):
        self.project = make_project()

    def idea(self, status="in_progress"):
        return Idea.objects.create(project=self.project, title="T", status=status)

    def test_marks_an_in_progress_idea_left_for_a_week(self):
        self.assertEqual(IDLE_DAYS_MARKER, 7)
        self.assertIsNone(age(self.idea(), 6).idle_days)
        self.assertEqual(age(self.idea(), 7).idle_days, 7)
        self.assertEqual(age(self.idea(), 9).idle_days, 9)

    def test_only_in_progress_is_marked(self):
        for status in ("new", "planned", "verify", "implemented"):
            self.assertIsNone(age(self.idea(status), 30).idle_days, status)

    def test_card_version_changes_as_it_ages_without_a_write(self):
        idea = age(self.idea(), 9)
        before = idea.card_version
        with mock.patch("django.utils.timezone.now", return_value=timezone.now() + timedelta(days=1)):
            self.assertNotEqual(Idea.objects.get(pk=idea.pk).card_version, before)


class WorkflowPageTests(TestCase):
    def setUp(self):
        self.project = make_project()
        self.planned = self.idea("Planned one", "planned")
        self.started = self.idea("Started one", "in_progress", plan="1. Do it", needs_verification=True)
        self.verify = self.idea("Check me", "verify")
        self.new = self.idea("Fresh", "new")

    def idea(self, title, status, **extra):
        return Idea.objects.create(project=self.project, title=title, status=status, **extra)

    def page(self, **params):
        return self.client.get(reverse("core:home"), params).content.decode()

    def card(self, html, idea):
        start = html.index(f'id="idea-{idea.pk}"')
        return html[start:html.index("</li>", start)]

    def test_section_order(self):
        html = self.page()
        order = [html.index(f'id="ideas-{s}"') for s in ("verify", "in_progress", "planned", "new")]
        self.assertEqual(order, sorted(order))
        self.assertIn("In progress", html)

    def test_in_progress_card_is_expanded_and_leads_with_its_plan(self):
        html = self.page()
        self.assertIn(f'id="idea-expand-{self.started.pk}" class="idea-expand-toggle" checked>', html)
        card = self.card(expand_lazy(self.client, html), self.started)
        self.assertIn('class="idea-plan-block"', card)
        self.assertIn('class="badge badge-in_progress"', card)
        self.assertIn("needs verification", card)

    def test_chips(self):
        self.planned.waiting_for = "you: merge PR 3"
        self.planned.save()
        age(self.started, 9)
        html = self.page()
        self.assertIn("waiting for you: merge PR 3", self.card(html, self.planned))
        self.assertIn("idle 9 days", self.card(html, self.started))
        self.assertNotIn("waiting for", self.card(html, self.new).split('class="idea-body"')[0].lower())
        self.assertNotIn("idle", self.card(html, self.new))

    def test_waiting_for_you_link_filters_to_those_waiting_on_the_user(self):
        self.planned.waiting_for = "You: merge PR 3"
        self.planned.save()
        self.new.waiting_for = "a new release, you: no"
        self.new.save()
        html = self.page()
        self.assertIn('href="/?q=waiting%20for%20you%3A"', html)
        filtered = self.page(q="waiting for you:")
        tag = lambda idea: filtered[filtered.index(f'id="idea-{idea.pk}"'):].split(">")[0]
        self.assertNotIn("hidden", tag(self.planned))
        self.assertIn("hidden", tag(self.new))
        self.assertIn("hidden", tag(self.started))

    def test_project_page_filter_matches_the_note_too(self):
        self.planned.waiting_for = "you: a key"
        self.planned.save()
        html = self.client.get(reverse("core:project_detail", args=["alpha"]), {"q": "waiting for you:"}).content.decode()
        self.assertNotIn("hidden", html[html.index(f'id="idea-{self.planned.pk}"'):].split(">")[0])
        self.assertIn("hidden", html[html.index(f'id="idea-{self.new.pk}"'):].split(">")[0])

    def test_status_menu_starts_an_idea(self):
        url = reverse("core:idea_transition", args=[self.planned.pk])
        response = self.client.post(url, {"target": "in_progress"}, headers={"HX-Request": "true"})
        self.assertIn('class="badge badge-in_progress"', response.content.decode())

    def test_add_and_edit_forms_offer_waiting_for(self):
        edit = self.client.get(reverse("core:idea_edit", args=[self.new.pk])).content.decode()
        self.assertIn('name="waiting_for"', edit)
        add = self.client.get(reverse("core:idea_new", args=[self.project.pk])).content.decode()
        self.assertIn('name="waiting_for"', add)


class WorkflowMCPTests(MCPTestCase):
    def setUp(self):
        self.project = make_project()
        self.idea = Idea.objects.create(project=self.project, title="T", status="planned")

    def test_start_note_and_finish(self):
        _, ack = self.tool_result("transition_idea", {"idea_id": self.idea.pk, "target": "in_progress"})
        self.assertEqual(ack["status"], "in_progress")
        self.tool_result("update_idea", {"idea_id": self.idea.pk, "waiting_for": "you: merge"})
        self.assertEqual(self.read_back(self.idea.pk)["waiting_for"], "you: merge")
        _, ack = self.tool_result("transition_idea", {"idea_id": self.idea.pk, "target": "verify"})
        self.assertEqual(ack["status"], "implemented")
        self.assertEqual(self.read_back(self.idea.pk)["waiting_for"], "")

    def test_tool_descriptions_tell_agents_to_use_them(self):
        tools = {t["name"]: t for t in self.post({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}).json()["result"]["tools"]}
        for name in ("get_idea", "transition_idea"):
            self.assertIn('"in_progress"', tools[name]["description"], name)
        self.assertIn("you:", tools["update_idea"]["description"])
        for name in ("create_idea", "update_idea"):
            self.assertIn("waiting_for", tools[name]["inputSchema"]["properties"], name)


class WorkflowActivityTests(TestCase):
    def test_feed_reads_without_underscores(self):
        idea = Idea.objects.create(project=make_project(), title="T", status="planned")
        with activity.source(Event.Source.MCP):
            services.transition_idea(idea.pk, "in_progress")
            services.update_idea(idea.pk, {"waiting_for": "you: merge"})
        (group,) = activity.group_events(Event.objects.all())
        self.assertEqual(group.summary, ["planned → in progress", "waiting for edited"])
