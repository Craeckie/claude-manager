"""Recurring tasks (#836): the service, the MCP tools, the API and the pages."""

import json
from datetime import timedelta
from unittest import mock

from django.test import TestCase
from django.urls import reverse
from django.utils import timezone

from . import services
from .models import Event, Idea, Project, RecurringTask
from .tests_mcp import MCPTestCase


def make_task(project, **fields):
    defaults = {
        "title": "Sync with upstream",
        "goal": "The fork is on the newest upstream release.",
        "context": "Upstream is example/notes.",
        "procedure": "1. Fetch upstream.\n2. Merge the newest tag.\n3. Build and test.",
    }
    return RecurringTask.objects.create(project=project, **{**defaults, **fields})


class RecurringServiceTests(TestCase):
    def setUp(self):
        self.project = Project.objects.create(name="MusicBox", folder="MusicBox")

    def test_create_and_get(self):
        data = services.create_recurring(
            "MusicBox", {"title": "Price check", "procedure": "Check the shops.", "cadence_days": 7}
        )
        self.assertEqual(data["label"], f"R{data['id']}")
        self.assertEqual(data["project_folder"], "MusicBox")
        self.assertEqual(data["cadence_days"], 7)
        self.assertTrue(data["active"])
        self.assertEqual(data["kind"], "other")
        self.assertEqual(data["priority"], "medium")
        # Never run and on a cadence: due straight away.
        self.assertTrue(data["due"])
        self.assertIsNone(data["last_run_id"])
        self.assertEqual(services.get_recurring(data["id"])["procedure"], "Check the shops.")
        self.assertEqual(services.get_recurring(f"R{data['id']}")["id"], data["id"])

    def test_create_rejects_unknown_and_bad_fields(self):
        with self.assertRaises(services.Invalid):
            services.create_recurring("MusicBox", {"title": "x", "status": "new"})
        with self.assertRaises(services.ValidationFailed):
            services.create_recurring("MusicBox", {"title": "x", "cadence_days": 0})
        with self.assertRaises(services.NotFound):
            services.create_recurring("nope", {"title": "x"})

    def test_run_creates_planned_idea_from_task(self):
        task = make_task(self.project, kind="feature", priority="high", needs_verification=True)
        run = services.run_recurring(task.pk, notes="Also check the beta branch.")
        self.assertEqual(run["status"], "planned")
        self.assertEqual(run["recurring_id"], task.pk)
        self.assertEqual(run["project_folder"], "MusicBox")
        self.assertEqual(run["kind"], "feature")
        self.assertEqual(run["priority"], "high")
        self.assertTrue(run["needs_verification"])
        self.assertEqual(run["plan"], task.procedure)
        self.assertEqual(run["goal"], task.goal)
        self.assertTrue(run["title"].startswith("Sync with upstream — "))
        self.assertIn(timezone.localdate().isoformat(), run["title"])
        self.assertIn("Upstream is example/notes.", run["context"])
        self.assertIn("**Last run:** none", run["context"])
        self.assertTrue(run["notes"].startswith("**For this run:** Also check the beta branch."))
        self.assertIn(f"update_recurring(task_id={task.pk})", run["notes"])
        # The procedure is the plan, so the prompt tells the agent to follow it.
        self.assertIn("Follow this plan", run["prompt"])

    def test_run_with_title_and_without_notes(self):
        task = make_task(self.project)
        run = services.run_recurring(task.pk, title="Sync with upstream 1.2.3")
        self.assertEqual(run["title"], "Sync with upstream 1.2.3")
        self.assertNotIn("For this run", run["notes"])

    def test_review_plan_each_run_or_no_procedure_starts_new(self):
        reviewed = make_task(self.project, review_plan_each_run=True)
        self.assertEqual(services.run_recurring(reviewed.pk)["status"], "new")
        bare = make_task(self.project, title="Audit", procedure="")
        self.assertEqual(services.run_recurring(bare.pk)["status"], "new")

    def test_second_run_refused_while_one_is_open(self):
        task = make_task(self.project)
        first = services.run_recurring(task.pk)
        with self.assertRaisesMessage(services.Invalid, f"open run: #{first['id']}"):
            services.run_recurring(task.pk)
        self.assertEqual(Idea.objects.filter(recurring=task).count(), 1)
        # Verify still counts as open: the user has not checked it yet.
        Idea.objects.filter(pk=first["id"]).update(status="verify")
        with self.assertRaises(services.Invalid):
            services.run_recurring(task.pk)

    def test_next_run_quotes_last_report(self):
        task = make_task(self.project)
        first = services.run_recurring(task.pk)
        idea = Idea.objects.get(pk=first["id"])
        idea.report = "Merged v1.2.3.\nBuild green."
        idea.status = "implemented"
        idea.save()
        second = services.run_recurring(task.pk)
        self.assertIn(f"[#{idea.pk}](/ideas/{idea.pk}/)", second["context"])
        self.assertIn("now implemented", second["context"])
        self.assertIn("> Merged v1.2.3.\n> Build green.", second["context"])
        self.assertEqual(services.get_recurring(task.pk)["last_run_id"], second["id"])

    def test_long_last_report_is_cut(self):
        task = make_task(self.project)
        first = services.run_recurring(task.pk)
        Idea.objects.filter(pk=first["id"]).update(
            report="x" * (services.LAST_RUN_REPORT_MAX_CHARS + 500), status="abandoned"
        )
        context = services.run_recurring(task.pk)["context"]
        self.assertIn(f"the whole report is on #{first['id']}", context)
        self.assertLess(context.count("x"), services.LAST_RUN_REPORT_MAX_CHARS + 50)

    def test_due_follows_cadence_and_open_run(self):
        task = make_task(self.project, cadence_days=7)
        self.assertTrue(services.get_recurring(task.pk)["due"])
        run = services.run_recurring(task.pk)
        # An open run: the work is underway, so not due.
        self.assertFalse(services.get_recurring(task.pk)["due"])
        Idea.objects.filter(pk=run["id"]).update(status="implemented")
        self.assertFalse(services.get_recurring(task.pk)["due"])
        Idea.objects.filter(pk=run["id"]).update(created_at=timezone.now() - timedelta(days=8))
        data = services.get_recurring(task.pk)
        self.assertTrue(data["due"])
        self.assertEqual(
            services.list_recurring(due_only=True)[0]["id"], task.pk, "due tasks are listed"
        )

    def test_on_request_and_paused_tasks_are_never_due(self):
        on_request = make_task(self.project, title="Release")
        paused = make_task(self.project, title="Old audit", cadence_days=1, active=False)
        self.assertFalse(services.get_recurring(on_request.pk)["due"])
        self.assertIsNone(services.get_recurring(on_request.pk)["next_due_at"])
        self.assertFalse(services.get_recurring(paused.pk)["due"])
        self.assertEqual([r["id"] for r in services.list_recurring()], [on_request.pk])
        self.assertEqual(len(services.list_recurring(include_paused=True)), 2)

    def test_list_orders_due_first_and_filters(self):
        other = Project.objects.create(name="Notes", folder="notes")
        a = make_task(self.project, title="Alpha")
        b = make_task(other, title="Beta price check", cadence_days=3)
        rows = services.list_recurring()
        self.assertEqual([r["id"] for r in rows], [b.pk, a.pk])
        self.assertNotIn("procedure", rows[0])
        self.assertIn("procedure", services.list_recurring(full=True)[0])
        self.assertEqual([r["id"] for r in services.list_recurring(project="MusicBox")], [a.pk])
        self.assertEqual([r["id"] for r in services.list_recurring(q="price")], [b.pk])
        self.assertEqual([r["id"] for r in services.list_recurring(q="notes check")], [b.pk])

    def test_update_replaces_appends_and_guards(self):
        task = make_task(self.project)
        read = services.get_recurring(task.pk)
        result = services.update_recurring(
            task.pk, {"cadence_days": 30, "append": {"procedure": "4. Push."}}
        )
        self.assertEqual(result["updated"], ["cadence_days", "procedure"])
        task.refresh_from_db()
        self.assertEqual(task.cadence_days, 30)
        self.assertTrue(task.procedure.endswith("3. Build and test.\n\n4. Push."))
        self.assertEqual(task.title, "Sync with upstream")
        with self.assertRaisesMessage(services.Invalid, "Nothing was written"):
            services.update_recurring(
                task.pk, {"goal": "new", "if_unmodified_since": read["updated_at"]}
            )
        with self.assertRaises(services.Invalid):
            services.update_recurring(task.pk, {"goal": "a", "append": {"goal": "b"}})
        with self.assertRaises(services.Invalid):
            services.update_recurring(task.pk, {"append": {"title": "b"}})
        services.update_recurring(task.pk, {"active": False, "cadence_days": None})
        task.refresh_from_db()
        self.assertFalse(task.active)
        self.assertIsNone(task.cadence_days)

    def test_update_moves_project(self):
        other = Project.objects.create(name="Notes", folder="notes")
        task = make_task(self.project)
        services.update_recurring(task.pk, {"project": "notes"})
        task.refresh_from_db()
        self.assertEqual(task.project, other)

    def test_list_ideas_filters_runs(self):
        task = make_task(self.project)
        run = services.run_recurring(task.pk)
        Idea.objects.create(project=self.project, title="Unrelated")
        self.assertEqual([i["id"] for i in services.list_ideas(recurring=task.pk, full=False)], [run["id"]])
        with self.assertRaises(services.NotFound):
            services.list_ideas(recurring=999)

    def test_deleting_task_keeps_runs(self):
        task = make_task(self.project)
        run = services.run_recurring(task.pk)
        task.delete()
        self.assertIsNone(Idea.objects.get(pk=run["id"]).recurring_id)

    def test_run_is_recorded_as_idea_created(self):
        task = make_task(self.project)
        response = self.client.post(f"/api/recurring/{task.pk}/run/", data="{}", content_type="application/json")
        self.assertEqual(response.status_code, 201)
        event = Event.objects.get(action=Event.Action.IDEA_CREATED)
        self.assertEqual(event.source, "api")
        self.assertEqual(event.to_status, "planned")


class RecurringMCPTests(MCPTestCase):
    def setUp(self):
        self.project = Project.objects.create(name="MusicBox", folder="MusicBox")

    def test_create_run_list_update(self):
        _, created = self.tool_result(
            "create_recurring",
            {"project": "MusicBox", "title": "Release", "procedure": "Bump and push.", "cadence_days": 30},
        )
        self.assertEqual(set(created), {"id", "label", "project_folder", "title", "due", "open_run_id"})
        task_id = created["id"]

        result, rows = self.tool_result("list_recurring", {})
        self.assertNotIn("isError", result)
        self.assertEqual(rows[0]["id"], task_id)
        self.assertNotIn("procedure", rows[0])

        _, run = self.tool_result("run_recurring", {"task_id": task_id, "notes": "Version 2.0."})
        self.assertEqual(run["status"], "planned")
        self.assertEqual(run["recurring_id"], task_id)
        self.assertIn("project_root_path", run)
        self.assertNotIn("prompt", run)

        result, err = self.tool_result("run_recurring", {"task_id": task_id})
        self.assertTrue(result.get("isError"))
        self.assertIn(f"#{run['id']}", err["error"])

        _, full = self.tool_result("get_recurring", {"task_id": task_id})
        self.assertEqual(full["open_run_id"], run["id"])
        _, ack = self.tool_result("update_recurring", {"task_id": task_id, "append": {"procedure": "Tag it."}})
        self.assertEqual(ack["updated"], ["procedure"])

        _, ideas = self.tool_result("list_ideas", {"recurring": task_id})
        self.assertEqual([i["id"] for i in ideas], [run["id"]])
        _, idea = self.tool_result("get_idea", {"idea_id": run["id"], "fields": ["recurring_id"]})
        self.assertEqual(idea["recurring_id"], task_id)

    def test_unknown_task_is_error(self):
        result, err = self.tool_result("get_recurring", {"task_id": 999})
        self.assertTrue(result.get("isError"))
        self.assertIn("no recurring task", err["error"])


class RecurringAPITests(TestCase):
    def setUp(self):
        self.project = Project.objects.create(name="MusicBox", folder="MusicBox")

    def post(self, url, data):
        return self.client.post(url, data=json.dumps(data), content_type="application/json")

    def test_create_list_get_patch_run(self):
        response = self.post("/api/recurring/", {"project": "MusicBox", "title": "Audit", "cadence_days": 90})
        self.assertEqual(response.status_code, 201)
        task_id = response.json()["id"]
        self.assertEqual(self.client.get("/api/recurring/").json()[0]["id"], task_id)
        rows = self.client.get("/api/recurring/?full=0&due=1").json()
        self.assertEqual([r["id"] for r in rows], [task_id])
        self.assertNotIn("procedure", rows[0])
        response = self.client.patch(
            f"/api/recurring/{task_id}/", data=json.dumps({"procedure": "Look."}), content_type="application/json"
        )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(self.client.get(f"/api/recurring/{task_id}/").json()["procedure"], "Look.")
        response = self.post(f"/api/recurring/{task_id}/run/", {"notes": "Quick one."})
        self.assertEqual(response.status_code, 201)
        run = response.json()
        self.assertEqual(run["recurring_id"], task_id)
        self.assertEqual(self.post(f"/api/recurring/{task_id}/run/", {}).status_code, 400)
        ideas = self.client.get(f"/api/ideas/?recurring={task_id}").json()
        self.assertEqual([i["id"] for i in ideas], [run["id"]])

    def test_errors(self):
        self.assertEqual(self.post("/api/recurring/", {"title": "x"}).status_code, 400)
        self.assertEqual(self.post("/api/recurring/", {"project": "MusicBox"}).status_code, 422)
        self.assertEqual(self.client.get("/api/recurring/999/").status_code, 404)
        task = make_task(self.project)
        self.assertEqual(self.post(f"/api/recurring/{task.pk}/run/", {"status": "x"}).status_code, 400)

    def test_openapi_lists_recurring_paths(self):
        schema = self.client.get("/api/openapi.json").json()
        for path in ("/api/recurring/", "/api/recurring/{pk}/", "/api/recurring/{pk}/run/"):
            self.assertIn(path, schema["paths"])
        self.assertIn("RecurringTask", schema["components"]["schemas"])


class RecurringPageTests(TestCase):
    def setUp(self):
        self.project = Project.objects.create(name="MusicBox", folder="MusicBox")

    def test_list_groups_and_run_button(self):
        due = make_task(self.project, title="Weekly check", cadence_days=7)
        quiet = make_task(self.project, title="Release")
        paused = make_task(self.project, title="Old audit", active=False)
        html = self.client.get(reverse("core:recurring")).content.decode()
        self.assertLess(html.index(">Due<"), html.index("Weekly check"))
        self.assertLess(html.index(">Not due<"), html.index("Release"))
        self.assertLess(html.index(">Paused<"), html.index("Old audit"))
        self.assertIn(f'id="recurring-{due.pk}"', html)
        self.assertIn(reverse("core:recurring_run", args=[quiet.pk]), html)
        self.assertIn(f"R{paused.pk}", html)
        self.assertIn(f'data-copy-text="run R{due.pk}"', html)

    def test_run_redirects_to_new_idea_and_then_to_open_run(self):
        task = make_task(self.project)
        response = self.client.post(reverse("core:recurring_run", args=[task.pk]), {"notes": "Beta too."})
        run = Idea.objects.get(recurring=task)
        self.assertRedirects(response, reverse("core:idea_detail", args=[run.pk]))
        self.assertIn("Beta too.", run.notes)
        self.assertEqual(Event.objects.get(action=Event.Action.IDEA_CREATED).source, "web")
        # Second click: no second run, the open one is shown.
        response = self.client.post(reverse("core:recurring_run", args=[task.pk]))
        self.assertRedirects(response, reverse("core:idea_detail", args=[run.pk]))
        self.assertEqual(Idea.objects.filter(recurring=task).count(), 1)
        html = self.client.get(reverse("core:recurring")).content.decode()
        self.assertIn(f"Running: <a href=\"{reverse('core:idea_detail', args=[run.pk])}\"", html)
        card = self.client.get(reverse("core:idea_detail", args=[run.pk])).content.decode()
        self.assertIn(f"run of R{task.pk}", card)

    def test_new_and_edit_forms(self):
        response = self.client.get(reverse("core:recurring_new") + "?project=MusicBox&from=project")
        self.assertEqual(response.status_code, 200)
        response = self.client.post(
            reverse("core:recurring_new"),
            {"project": self.project.pk, "title": "Audit", "priority": "medium", "kind": "other",
             "cadence_days": "", "active": "on", "procedure": "Look."},
        )
        task = RecurringTask.objects.get(title="Audit")
        self.assertRedirects(response, reverse("core:recurring") + f"#recurring-{task.pk}", fetch_redirect_response=False)
        self.assertTrue(task.active)
        self.assertIsNone(task.cadence_days)
        response = self.client.post(
            reverse("core:recurring_edit", args=[task.pk]),
            {"project": self.project.pk, "title": "Audit", "cadence_days": "0"},
        )
        self.assertEqual(response.status_code, 422)
        response = self.client.post(
            reverse("core:recurring_edit", args=[task.pk]),
            {"project": self.project.pk, "title": "Audit", "cadence_days": "90"},
        )
        task.refresh_from_db()
        self.assertEqual(task.cadence_days, 90)
        self.assertFalse(task.active, "an unchecked box on the edit form pauses the task")

    def test_project_page_lists_its_tasks(self):
        task = make_task(self.project)
        html = self.client.get(reverse("core:project_detail", args=["MusicBox"])).content.decode()
        self.assertIn(f'id="recurring-{task.pk}"', html)
        self.assertIn("?project=MusicBox&amp;from=project", html)
