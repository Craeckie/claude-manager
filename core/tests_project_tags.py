"""Project tags and project search (idea 738)."""

import json
import os
import tempfile

from django.test import TestCase, override_settings
from django.urls import reverse

from . import services
from .models import Project, normalize_tags


class NormalizeTagsTests(TestCase):
    def test_lowercases_strips_dedupes_and_sorts(self):
        self.assertEqual(normalize_tags([" Music ", "music", "Type:CLI", "alpha"]), ["alpha", "music", "type:cli"])

    def test_splits_a_comma_or_newline_separated_string(self):
        self.assertEqual(normalize_tags("b, a\nc,,  a"), ["a", "b", "c"])

    def test_inner_whitespace_becomes_a_dash(self):
        self.assertEqual(normalize_tags(["smart home"]), ["smart-home"])

    def test_none_and_empty_are_an_empty_list(self):
        self.assertEqual(normalize_tags(None), [])
        self.assertEqual(normalize_tags(""), [])
        self.assertEqual(normalize_tags([]), [])

    def test_rejects_a_non_string_item(self):
        with self.assertRaises(ValueError):
            normalize_tags(["ok", 3])

    def test_rejects_a_tag_with_odd_characters(self):
        with self.assertRaises(ValueError):
            normalize_tags(["bad/tag"])

    def test_rejects_an_overlong_tag(self):
        with self.assertRaises(ValueError):
            normalize_tags(["x" * 41])


class ProjectTagsWriteTests(TestCase):
    def test_model_save_normalises(self):
        project = Project.objects.create(name="A", folder="a", tags=["B", "a", "b"])
        project.refresh_from_db()
        self.assertEqual(project.tags, ["a", "b"])

    def test_create_project_takes_tags(self):
        record = services.create_project({"name": "A", "folder": "a", "tags": ["Music", "type:android-app"]})
        self.assertEqual(record["tags"], ["music", "type:android-app"])

    def test_create_project_without_tags_has_an_empty_list(self):
        self.assertEqual(services.create_project({"name": "A", "folder": "a"})["tags"], [])

    def test_create_project_with_a_bad_tag_is_a_validation_error(self):
        with self.assertRaises(services.ValidationFailed) as ctx:
            services.create_project({"name": "A", "folder": "a", "tags": ["no/slash"]})
        self.assertIn("tags", ctx.exception.errors)

    def test_update_project_replaces_tags(self):
        Project.objects.create(name="A", folder="a", tags=["old"])
        record = services.update_project("a", {"tags": ["new"]})
        self.assertEqual(record["tags"], ["new"])

    def test_update_project_without_tags_keeps_them(self):
        Project.objects.create(name="A", folder="a", tags=["keep"])
        record = services.update_project("a", {"description": "x"})
        self.assertEqual(record["tags"], ["keep"])

    def test_tags_add_and_remove(self):
        Project.objects.create(name="A", folder="a", tags=["one", "two"])
        record = services.update_project("a", {"tags_add": ["Three", "one"], "tags_remove": ["two"]})
        self.assertEqual(record["tags"], ["one", "three"])

    def test_tags_cannot_be_combined_with_tags_add(self):
        Project.objects.create(name="A", folder="a")
        with self.assertRaises(services.Invalid):
            services.update_project("a", {"tags": ["x"], "tags_add": ["y"]})

    def test_tags_add_must_be_a_list(self):
        Project.objects.create(name="A", folder="a")
        with self.assertRaises(services.Invalid):
            services.update_project("a", {"tags_add": 5})

    def test_form_accepts_a_comma_separated_string(self):
        record = services.create_project({"name": "A", "folder": "a", "tags": "Music, type:cli"})
        self.assertEqual(record["tags"], ["music", "type:cli"])


class ListProjectsSearchTests(TestCase):
    def setUp(self):
        Project.objects.create(
            name="Recipe PDF Maker", folder="pdf-gen", tags=["recipes", "type:web-app"],
            description="Generates PDFs of cooking recipes",
        )
        Project.objects.create(
            name="Cooking Notes", folder="notes", tags=["recipes", "type:web-app", "django"],
            description="Notes for a course",
        )
        Project.objects.create(
            name="Package Tracker", folder="packages", tags=["type:android-app", "shipping"],
            description="Tracks packages; mentions recipes once",
        )
        Project.objects.create(
            name="Heating", folder="thermo", tags=["thermostat", "type:infra"],
            description="Radiator automation",
        )

    def folders(self, **kw):
        return [p["folder"] for p in services.list_projects(**kw)]

    def test_tag_filter_is_exact(self):
        self.assertEqual(set(self.folders(tag="recipes")), {"pdf-gen", "notes"})
        self.assertEqual(self.folders(tag="recip"), [])

    def test_tag_filter_is_case_insensitive(self):
        self.assertEqual(set(self.folders(tag="Recipes")), {"pdf-gen", "notes"})

    def test_several_tags_are_anded(self):
        self.assertEqual(self.folders(tag=["recipes", "django"]), ["notes"])

    def test_q_words_must_all_hit(self):
        self.assertEqual(self.folders(q="recipes pdf"), ["pdf-gen"])

    def test_q_matches_a_tag_only_word(self):
        self.assertEqual(self.folders(q="shipping"), ["packages"])

    def test_q_matches_a_description_word(self):
        self.assertEqual(self.folders(q="radiator"), ["thermo"])

    def test_q_uses_plural_stemming(self):
        self.assertEqual(set(self.folders(q="recipe")), {"pdf-gen", "notes", "packages"})

    def test_q_matches_a_type_tag_by_its_words(self):
        self.assertEqual(set(self.folders(q="android app")), {"packages"})

    def test_q_matches_the_folder(self):
        self.assertEqual(self.folders(q="packages"), ["packages"])

    def test_tag_and_folder_hits_rank_before_description_hits(self):
        # "recipes" is a tag of two projects and only a description word of the third.
        self.assertEqual(self.folders(q="recipes")[-1], "packages")

    def test_q_and_tag_combine(self):
        self.assertEqual(self.folders(q="recipes", tag="django"), ["notes"])

    def test_q_with_no_hit_is_empty(self):
        self.assertEqual(self.folders(q="zeppelin"), [])

    def test_blank_q_lists_everything(self):
        self.assertEqual(len(self.folders(q="  ")), 4)

    def test_status_still_filters_with_q(self):
        notes = Project.objects.get(folder="notes")
        notes.status = Project.Status.IMPLEMENTED
        notes.save()
        self.assertEqual(self.folders(q="recipes", status="implemented"), ["notes"])


class ProjectCodeDirTests(TestCase):
    def test_two_repo_project_reports_app(self):
        with tempfile.TemporaryDirectory() as root, override_settings(WORKSPACE_ROOT=root):
            os.makedirs(os.path.join(root, "two", "app"))
            with open(os.path.join(root, "two", "app", ".git"), "w") as fh:
                fh.write("gitdir: ../.git/modules/app\n")
            os.makedirs(os.path.join(root, "plain", "app"))
            Project.objects.create(name="Two", folder="two")
            Project.objects.create(name="Plain", folder="plain")
            Project.objects.create(name="Missing", folder="missing")
            by_folder = {p["folder"]: p for p in services.list_projects()}
        self.assertEqual(by_folder["two"]["code_dir"], "app")
        self.assertEqual(by_folder["plain"]["code_dir"], "")
        self.assertEqual(by_folder["missing"]["code_dir"], "")


class ProjectTagsApiTests(TestCase):
    def test_list_filters_by_repeated_tag_and_q(self):
        Project.objects.create(name="A", folder="a", tags=["x", "y"])
        Project.objects.create(name="B", folder="b", tags=["x"])
        data = self.client.get(reverse("api:project_list"), {"tag": ["x", "y"]}).json()
        self.assertEqual([p["folder"] for p in data], ["a"])
        data = self.client.get(reverse("api:project_list"), {"q": "x"}).json()
        self.assertEqual({p["folder"] for p in data}, {"a", "b"})

    def test_patch_tags_add(self):
        project = Project.objects.create(name="A", folder="a", tags=["x"])
        response = self.client.patch(
            reverse("api:project_detail", args=[project.pk]),
            data=json.dumps({"tags_add": ["y"]}),
            content_type="application/json",
        )
        self.assertEqual(response.json()["tags"], ["x", "y"])

    def test_openapi_documents_tags_and_filters(self):
        spec = self.client.get("/api/openapi.json").json()
        get = spec["paths"]["/api/projects/"]["get"]
        self.assertTrue({"tag", "q"} <= {p["name"] for p in get["parameters"]})
        self.assertIn("tags", spec["components"]["schemas"]["Project"]["properties"])


class ProjectTagsMcpTests(TestCase):
    def call(self, name, arguments):
        response = self.client.post(
            "/mcp/",
            data=json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                             "params": {"name": name, "arguments": arguments}}),
            content_type="application/json",
        )
        result = response.json()["result"]
        return result, json.loads(result["content"][0]["text"])

    def test_list_projects_takes_q_and_tag(self):
        Project.objects.create(name="Music Box", folder="box", tags=["music"])
        Project.objects.create(name="Other", folder="other", tags=["x"])
        result, rows = self.call("list_projects", {"q": "music"})
        self.assertFalse(result.get("isError"))
        self.assertEqual([r["folder"] for r in rows], ["box"])
        _, rows = self.call("list_projects", {"tag": "x"})
        self.assertEqual([r["folder"] for r in rows], ["other"])
        _, rows = self.call("list_projects", {"tag": ["x", "music"]})
        self.assertEqual(rows, [])

    def test_create_and_update_project_take_tags(self):
        _, created = self.call("create_project", {"name": "A", "folder": "a", "tags": ["one"]})
        self.assertEqual(created["tags"], ["one"])
        _, updated = self.call("update_project", {"project": "a", "tags_add": ["two"], "tags_remove": ["one"]})
        self.assertEqual(updated["tags"], ["two"])

    def test_schemas_advertise_the_new_arguments(self):
        tools = {t["name"]: t for t in self.client.post(
            "/mcp/", data=json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}),
            content_type="application/json").json()["result"]["tools"]}
        self.assertTrue({"tag", "q"} <= set(tools["list_projects"]["inputSchema"]["properties"]))
        for name in ("create_project", "update_project"):
            self.assertIn("tags", tools[name]["inputSchema"]["properties"])
        self.assertTrue({"tags_add", "tags_remove"} <= set(tools["update_project"]["inputSchema"]["properties"]))


class ProjectTagsPageTests(TestCase):
    def setUp(self):
        self.project = Project.objects.create(name="Music Box", folder="box", tags=["music", "type:android-app"])
        Project.objects.create(name="Other", folder="other", tags=["x"])

    def test_projects_view_shows_tag_chips_that_link_to_a_filter(self):
        html = self.client.get(reverse("core:projects")).content.decode()
        self.assertIn('class="tag"', html)
        self.assertIn("?q=music", html)

    def test_projects_filter_matches_tags_server_side(self):
        html = self.client.get(reverse("core:projects"), {"q": "music"}).content.decode()
        row_box = html.split('id="project-%d"' % self.project.pk)[1].split(">")[0]
        self.assertNotIn("hidden", row_box)
        other = Project.objects.get(folder="other")
        row_other = html.split('id="project-%d"' % other.pk)[1].split(">")[0]
        self.assertIn("hidden", row_other)

    def test_project_page_header_shows_tags(self):
        html = self.client.get(reverse("core:project_detail", args=["box"])).content.decode()
        self.assertIn("type:android-app", html)

    def test_edit_form_saves_comma_separated_tags(self):
        response = self.client.post(
            reverse("core:project_edit", args=[self.project.pk]),
            {"name": "Music Box", "folder": "box", "description": "", "tags": "Audio, type:cli"},
        )
        self.assertEqual(response.status_code, 302)
        self.project.refresh_from_db()
        self.assertEqual(self.project.tags, ["audio", "type:cli"])

    def test_edit_form_shows_current_tags_comma_separated(self):
        html = self.client.get(reverse("core:project_edit", args=[self.project.pk])).content.decode()
        self.assertIn('value="music, type:android-app"', html)

    def test_edit_form_rejects_a_bad_tag(self):
        response = self.client.post(
            reverse("core:project_edit", args=[self.project.pk]),
            {"name": "Music Box", "folder": "box", "description": "", "tags": "a/b"},
        )
        self.assertEqual(response.status_code, 422)

    def test_head_signature_changes_with_tags(self):
        before = self.project.head_signature
        self.project.tags = ["new"]
        self.project.save()
        self.assertNotEqual(before, Project.objects.get(pk=self.project.pk).head_signature)
