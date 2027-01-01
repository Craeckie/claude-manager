"""Links between ideas: "part of", "depends on" and "mentioned by" (#951)."""

from django.contrib.auth.models import User
from django.db import connection
from django.test import TestCase
from django.test.utils import CaptureQueriesContext
from django.urls import reverse

from . import activity, services
from .models import Event, Idea, Project
from .tests_mcp import MCPTestCase


def make_project(folder="alpha"):
    return Project.objects.create(name=folder.title(), folder=folder)


class LinkTestMixin:
    def idea(self, title="T", status="planned", project=None, depends_on=(), **extra):
        project = project or Project.objects.first() or make_project()
        idea = Idea.objects.create(project=project, title=title, status=status, **extra)
        if depends_on:
            idea.depends_on.set(depends_on)
        return idea

    def link(self, idea, **data):
        return services.update_idea(idea.pk, data)

    def errors(self, idea, **data):
        with self.assertRaises(services.ValidationFailed) as caught:
            self.link(idea, **data)
        return " ".join(m for messages in caught.exception.errors.values() for m in messages)

    def ids(self, idea, relation):
        return sorted(getattr(Idea.objects.get(pk=idea.pk), relation).values_list("pk", flat=True))


class ParentRuleTests(LinkTestMixin, TestCase):
    def test_a_part_and_its_parent_see_each_other(self):
        parent, part = self.idea("Parent"), self.idea("Part")
        record = self.link(part, parent=parent.pk)
        self.assertEqual(record["parent"], {"id": parent.pk, "title": "Parent", "status": "planned"})
        self.assertEqual([p["id"] for p in services.get_idea(parent.pk)["parts"]], [part.pk])

    def test_null_removes_the_link(self):
        parent = self.idea()
        part = self.idea(parent=parent)
        self.assertIsNone(self.link(part, parent=None)["parent"])

    def test_not_of_itself(self):
        idea = self.idea()
        self.assertIn("itself", self.errors(idea, parent=idea.pk))

    def test_only_one_level(self):
        top = self.idea()
        middle = self.idea(parent=top)
        other = self.idea()
        self.assertIn("a part cannot have parts", self.errors(other, parent=middle.pk))
        self.assertIn("has parts of its own", self.errors(top, parent=other.pk))

    def test_an_unknown_number_is_refused(self):
        self.assertIn("no idea #999", self.errors(self.idea(), parent=999))

    def test_deleting_the_parent_only_removes_the_link(self):
        parent = self.idea()
        part = self.idea(parent=parent)
        parent.delete()
        self.assertIsNone(Idea.objects.get(pk=part.pk).parent)

    def test_another_write_keeps_the_links(self):
        parent, dependency = self.idea(), self.idea()
        part = self.idea(parent=parent, depends_on=[dependency])
        self.link(part, title="Renamed")
        part.refresh_from_db()
        self.assertEqual(part.parent, parent)
        self.assertEqual(self.ids(part, "depends_on"), [dependency.pk])


class DependencyRuleTests(LinkTestMixin, TestCase):
    def test_add_and_remove_across_projects(self):
        first, second = self.idea(), self.idea(project=make_project("beta"))
        idea = self.idea()
        self.link(idea, depends_on_add=[first.pk, second.pk])
        self.assertEqual(self.ids(idea, "depends_on"), [first.pk, second.pk])
        self.assertEqual(self.ids(first, "blocks"), [idea.pk])
        self.assertEqual(self.ids(first, "depends_on"), [])
        self.link(idea, depends_on_remove=[first.pk, 12345])
        self.assertEqual(self.ids(idea, "depends_on"), [second.pk])

    def test_adding_twice_changes_nothing(self):
        other = self.idea()
        idea = self.idea(depends_on=[other])
        self.link(idea, depends_on_add=[other.pk, f"#{other.pk}"])
        self.assertEqual(self.ids(idea, "depends_on"), [other.pk])

    def test_not_on_itself(self):
        idea = self.idea()
        self.assertIn("itself", self.errors(idea, depends_on_add=[idea.pk]))

    def test_no_circle_however_long(self):
        a = self.idea()
        b = self.idea(depends_on=[a])
        c = self.idea(depends_on=[b])
        self.assertIn(f"#{c.pk} already depends on #{a.pk}", self.errors(a, depends_on_add=[c.pk]))
        self.assertEqual(self.ids(a, "depends_on"), [])

    def test_a_diamond_is_not_a_circle(self):
        a = self.idea()
        b, c = self.idea(depends_on=[a]), self.idea(depends_on=[a])
        d = self.idea()
        self.link(d, depends_on_add=[b.pk, c.pk])
        self.assertEqual(self.ids(d, "depends_on"), [b.pk, c.pk])

    def test_bad_input(self):
        idea = self.idea()
        for bad in (["x"], [True], [10**30], "12"):
            with self.assertRaises(services.Invalid, msg=bad):
                self.link(idea, depends_on_add=bad)
        with self.assertRaises(services.Invalid):
            self.link(idea, depends_on=[1])

    def test_only_open_dependencies_block(self):
        done = self.idea(status="implemented")
        dropped = self.idea(status="abandoned")
        checking = self.idea(status="verify")
        idea = self.idea(depends_on=[done, dropped, checking])
        self.assertEqual(idea.open_dependencies, [checking])
        self.assertEqual(checking.open_blocked, [idea])
        self.assertEqual(len(services.get_idea(idea.pk)["depends_on"]), 3)
        prompt = idea.build_prompt()
        self.assertIn(f"### Open dependencies", prompt)
        self.assertIn(f"- #{checking.pk} T (Verify)", prompt)
        self.assertNotIn(f"#{done.pk}", prompt)

    def test_ready_leaves_out_started_blocked_and_waiting(self):
        done = self.idea(status="implemented")
        blocker = self.idea(status="in_progress")
        free = self.idea(status="new")
        unblocked = self.idea(depends_on=[done])
        self.idea(depends_on=[done, blocker])
        self.idea(waiting_for="upstream")
        ready = [row["id"] for row in services.list_ideas(ready=True)]
        self.assertEqual(sorted(ready), [free.pk, unblocked.pk])
        response = self.client.get("/api/ideas/?ready=1&full=0")
        self.assertEqual(sorted(r["id"] for r in response.json()), [free.pk, unblocked.pk])


class TransitionWarningTests(LinkTestMixin, TestCase):
    def test_starting_a_blocked_idea_works_and_warns(self):
        blocker = self.idea(status="new")
        idea = self.idea(depends_on=[blocker])
        record = services.transition_idea(idea.pk, "in_progress")
        self.assertEqual(record["status"], "in_progress")
        self.assertIn(f"#{blocker.pk} (New)", record["warning"])

    def test_closing_a_parent_with_open_parts_warns(self):
        parent = self.idea()
        part = self.idea(parent=parent)
        record = services.transition_idea(parent.pk, "verify")  # resolves to implemented
        self.assertEqual(record["status"], "implemented")
        self.assertIn(f"#{part.pk}", record["warning"])

    def test_no_warning_otherwise(self):
        parent = self.idea()
        self.idea(parent=parent, status="implemented")
        self.assertNotIn("warning", services.transition_idea(parent.pk, "abandoned"))

    def test_the_card_asks_before_closing_such_a_parent(self):
        parent = self.idea()
        self.idea(parent=parent)
        html = self.client.get(reverse("core:idea_card", args=[parent.pk])).content.decode()
        # On "Done" and "Abandon", not on "Start".
        self.assertEqual(html.count("hx-confirm="), 2)
        lone = self.idea()
        self.assertNotContains(self.client.get(reverse("core:idea_card", args=[lone.pk])), "hx-confirm")


class MentionTests(LinkTestMixin, TestCase):
    def test_hash_and_path_mentions_count(self):
        target = self.idea()
        by_hash = self.idea(notes=f"Related: #{target.pk}.")
        by_link = self.idea(report=f"See [it](/ideas/{target.pk}/).")
        self.idea(notes=f"PR #{target.pk} and issue #{target.pk}, page/#{target.pk}")
        self.idea(notes=f"#{target.pk}0 is another one, so is /ideas/{target.pk}1/")
        self.assertEqual(target.mentioned_by, [by_hash, by_link])

    def test_linked_ideas_are_not_listed_again(self):
        target = self.idea()
        self.idea(parent=target, notes=f"#{target.pk}")
        self.idea(depends_on=[target], notes=f"#{target.pk}")
        self.assertEqual(target.mentioned_by, [])

    def test_only_on_the_ideas_own_page(self):
        target = self.idea(status="new")
        other = self.idea("The other one", status="new", notes=f"#{target.pk}")
        self.assertContains(self.client.get(reverse("core:idea_detail", args=[target.pk])), "Mentioned by")
        self.assertNotContains(self.client.get(reverse("core:home")), "Mentioned by")
        self.assertEqual(services.get_idea(target.pk)["mentioned_by"][0]["id"], other.pk)


class CardTests(LinkTestMixin, TestCase):
    def card(self, idea):
        return self.client.get(reverse("core:idea_card", args=[idea.pk])).content.decode()

    def version(self, idea):
        return Idea.objects.get(pk=idea.pk).card_version

    def test_chips_and_parts_list(self):
        parent = self.idea("Parent")
        blocker = self.idea("Blocker")
        part = self.idea("Part one", parent=parent, depends_on=[blocker])
        self.idea("Part two", parent=parent, status="implemented")
        self.idea("Part three", parent=parent, status="abandoned")
        self.assertIn("1 of 2 parts done", self.card(parent))
        self.assertIn("Parts: 1 of 2 done", self.card(parent))
        self.assertIn("Part three", self.card(parent))
        self.assertIn(f"part of <a href=\"/ideas/{parent.pk}/\"", self.card(part))
        self.assertIn("blocked by <a", self.card(part))
        self.assertIn("blocks <a", self.card(blocker))

    def test_a_finished_dependency_unblocks_by_itself_and_refreshes_the_card(self):
        blocker = self.idea()
        idea = self.idea(depends_on=[blocker])
        before = self.version(idea)
        services.transition_idea(blocker.pk, "implemented")
        self.assertNotEqual(self.version(idea), before)
        self.assertNotIn("blocked by", self.card(idea))

    def test_a_part_moving_on_refreshes_the_parent(self):
        parent = self.idea()
        part = self.idea(parent=parent)
        before = self.version(parent)
        services.transition_idea(part.pk, "in_progress")
        self.assertNotEqual(self.version(parent), before)

    def test_the_polled_version_is_the_rendered_one(self):
        parent = self.idea()
        self.idea(parent=parent, depends_on=[self.idea()])
        polled = {row[0]: row[3] for row in self.client.get(reverse("core:changes")).json()["ideas"]}
        for idea in Idea.objects.all():
            self.assertIn(f'data-version="{polled[idea.pk]}"', self.card(idea))

    def test_the_ideas_view_costs_the_same_queries_however_many_links(self):
        def queries():
            with CaptureQueriesContext(connection) as context:
                self.client.get(reverse("core:home"))
            return len(context)

        def family():
            parent = self.idea()
            self.idea(parent=parent, depends_on=[self.idea()])

        family()
        one = queries()
        for _ in range(5):
            family()
        self.assertEqual(queries(), one)


class EditFormTests(LinkTestMixin, TestCase):
    def post(self, idea, **extra):
        data = {"title": idea.title, "project": idea.project_id, "commits": "[]", **extra}
        return self.client.post(reverse("core:idea_edit", args=[idea.pk]), data)

    def test_the_form_shows_and_takes_numbers(self):
        parent, first, second = self.idea(), self.idea(), self.idea()
        idea = self.idea(parent=parent, depends_on=[first])
        form = self.client.get(reverse("core:idea_edit", args=[idea.pk])).content.decode()
        self.assertIn(f'value="#{parent.pk}"', form)
        self.assertIn(f'value="#{first.pk}"', form)
        self.post(idea, parent="", depends_on=f"#{first.pk}, {second.pk}")
        idea.refresh_from_db()
        self.assertIsNone(idea.parent)
        self.assertEqual(self.ids(idea, "depends_on"), [first.pk, second.pk])
        self.post(idea, depends_on="")
        self.assertEqual(self.ids(idea, "depends_on"), [])

    def test_a_post_without_the_fields_keeps_the_links(self):
        parent, other = self.idea(), self.idea()
        idea = self.idea(parent=parent, depends_on=[other])
        self.post(idea)
        idea.refresh_from_db()
        self.assertEqual(idea.parent, parent)
        self.assertEqual(self.ids(idea, "depends_on"), [other.pk])

    def test_a_broken_rule_is_shown_and_nothing_saved(self):
        idea = self.idea()
        response = self.post(idea, parent=f"#{idea.pk}", depends_on="nonsense")
        self.assertContains(response, "part of itself", status_code=422)
        self.assertContains(response, "not an idea number", status_code=422)

    def test_the_admin_applies_the_same_rules(self):
        self.client.force_login(User.objects.create_superuser("alice", "alice@example.com", "x"))
        a = self.idea()
        b = self.idea(depends_on=[a])
        url = reverse("admin:core_idea_change", args=[a.pk])
        self.assertEqual(self.client.get(url).status_code, 200)
        response = self.client.post(url, {
            "project": a.project_id, "title": "T", "kind": "other", "status": "planned",
            "commits": "[]", "depends_on": f"#{b.pk}",
        })
        self.assertContains(response, "already depends on")


class ActivityTests(LinkTestMixin, TestCase):
    def summary(self, idea):
        events = Event.objects.filter(idea_id=idea.pk)
        return [line for group in activity.group_events(events) for line in group.summary]

    def test_both_links_show_in_the_feed(self):
        parent, other, idea = self.idea(), self.idea(), self.idea()
        with activity.source(Event.Source.API):
            self.link(idea, parent=parent.pk, depends_on_add=[other.pk])
        self.assertEqual(self.summary(idea), ["part of, dependencies edited"])

    def test_nothing_for_a_write_that_changes_no_link(self):
        other = self.idea()
        idea = self.idea(depends_on=[other])
        with activity.source(Event.Source.API):
            self.link(idea, depends_on_add=[other.pk])
        self.assertEqual(self.summary(idea), [])


class MCPLinkTests(LinkTestMixin, MCPTestCase):
    def test_link_warn_and_list_ready(self):
        blocker, parent, idea = self.idea(), self.idea(), self.idea()
        _, ack = self.tool_result(
            "update_idea", {"idea_id": idea.pk, "parent": parent.pk, "depends_on_add": [blocker.pk]}
        )
        self.assertEqual(ack["updated"], ["depends_on", "parent"])
        _, record = self.tool_result("get_idea", {"idea_id": idea.pk})
        self.assertEqual(record["parent"]["id"], parent.pk)
        self.assertEqual(record["depends_on"][0]["id"], blocker.pk)
        ready = [row["id"] for row in self.tool_result("list_ideas", {"ready": True})[1]]
        self.assertNotIn(idea.pk, ready)
        _, moved = self.tool_result("transition_idea", {"idea_id": idea.pk, "target": "in_progress"})
        self.assertIn(f"#{blocker.pk}", moved["warning"])
