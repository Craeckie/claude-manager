import os
import subprocess
import tempfile

from django.test import TestCase, override_settings
from django.urls import reverse

from . import commits
from .models import Idea, Project


def _git(cwd, *args):
    return subprocess.run(
        ["git", "-C", cwd, *args], check=True, capture_output=True, text=True
    ).stdout.strip()


def _repo(path, origin=None):
    """A repo at `path` with one commit; returns the commit's full hash."""
    os.makedirs(path, exist_ok=True)
    _git(path, "init", "-q")
    if origin:
        _git(path, "remote", "add", "origin", origin)
    _git(path, "-c", "user.email=t@example.com", "-c", "user.name=Test",
         "commit", "-q", "--allow-empty", "-m", path)
    return _git(path, "rev-parse", "HEAD")


@override_settings(GIT_WEB_HOST="https://git.example.org", GIT_WEB_BASE="")
class OriginUrlTests(TestCase):
    def test_every_clone_url_form_gives_owner_and_repo(self):
        for origin in (
            "ssh://git@git.example.org:2222/you/tools-cli.git",
            "http://git-gateway:3000/you/tools-cli.git",
            "https://git.example.org/you/tools-cli.git",
            "https://git.example.org/you/tools-cli/",
            "git@git.example.org:you/tools-cli.git",
        ):
            with self.subTest(origin=origin):
                self.assertEqual(commits.web_repo_url(origin), "https://git.example.org/you/tools-cli")

    def test_public_hosts_link_to_themselves(self):
        for origin, url in (
            ("https://github.com/user/repo.git", "https://github.com/user/repo"),
            ("git@github.com:user/repo.git", "https://github.com/user/repo"),
            ("ssh://git@codeberg.org/user/repo.git", "https://codeberg.org/user/repo"),
            ("https://gitlab.com/group/sub/repo", "https://gitlab.com/group/sub/repo"),
        ):
            with self.subTest(origin=origin):
                self.assertEqual(commits.web_repo_url(origin), url)

    def test_origin_without_a_web_page_gives_none(self):
        for origin in ("", "/srv/repos/tools-cli.git", "../tools-cli", "file:///srv/tools-cli.git"):
            with self.subTest(origin=origin):
                self.assertIsNone(commits.web_repo_url(origin))

    @override_settings(GIT_WEB_HOST="")
    def test_other_hosts_need_the_setting(self):
        self.assertIsNone(commits.web_repo_url("https://git.example.org/you/tools-cli.git"))

    def test_old_base_setting_supplies_the_host(self):
        for base in ("https://git.example.org/you", "https://git.example.org"):
            with self.subTest(base=base), self.settings(GIT_WEB_HOST="", GIT_WEB_BASE=base):
                self.assertEqual(
                    commits.web_repo_url("http://git-gateway:3000/team/tools-cli.git"),
                    "https://git.example.org/team/tools-cli",
                )


@override_settings(GIT_WEB_HOST="https://git.example.org", GIT_WEB_BASE="")
class CommitUrlTests(TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = tmp.name
        override = self.settings(WORKSPACE_ROOT=self.root)
        override.enable()
        self.addCleanup(override.disable)
        self.project = Project.objects.create(name="Tools", folder="tools")

    def path(self, *parts):
        return os.path.join(self.root, *parts)

    def url(self, commit):
        return self.project.commit_urls([commit])[0]

    def test_repo_name_comes_from_origin_not_the_folder(self):
        sha = _repo(self.path("tools"), "ssh://git@git.example.org:2222/you/tools-cli.git")
        self.assertEqual(self.url(sha[:8]), f"https://git.example.org/you/tools-cli/commit/{sha}")

    def test_a_hash_listed_twice_is_linked_twice(self):
        sha = _repo(self.path("tools"), "https://git.example.org/you/tools.git")
        url = f"https://git.example.org/you/tools/commit/{sha}"
        self.assertEqual(self.project.commit_urls([sha, sha]), [url, url])

    def test_finds_the_repo_that_holds_the_commit(self):
        _repo(self.path("tools"), "https://git.example.org/you/tools.git")
        root = _repo(self.root, "https://git.example.org/you/workspace.git")
        app = _repo(self.path("tools", "app"), "https://github.com/user/tools.git")
        stack = _repo(self.path("infra", "stacks"), "https://git.example.org/ops/stacks.git")
        _repo(self.path("infra"), "https://git.example.org/ops/infra.git")
        with open(self.path("infra", ".gitmodules"), "w") as f:
            f.write('[submodule "stacks"]\n\tpath = stacks\n\turl = ../stacks.git\n')
        Project.objects.create(name="Infra", folder="infra")

        self.assertEqual(
            self.project.commit_urls([app, stack[:7], root]),
            [
                f"https://github.com/user/tools/commit/{app}",
                f"https://git.example.org/ops/stacks/commit/{stack}",
                f"https://git.example.org/you/workspace/commit/{root}",
            ],
        )

    def test_no_link_for_a_commit_no_repo_holds(self):
        _repo(self.path("tools"), "https://git.example.org/you/tools.git")
        with self.settings(GIT_WEB_BASE="https://git.example.org/you"):
            self.assertIsNone(self.url("0123456789abcdef"))

    def test_only_hashes_are_looked_up(self):
        _repo(self.path("tools"), "https://git.example.org/you/tools.git")
        for text in ("HEAD", "master", "abc", "", "abcd\nHEAD"):
            with self.subTest(text=text):
                self.assertIsNone(self.url(text))

    def test_no_link_without_an_origin(self):
        sha = _repo(self.path("tools"))
        self.assertIsNone(self.url(sha))

    def test_without_any_readable_repo_the_old_base_guesses_from_the_folder(self):
        with self.settings(GIT_WEB_BASE="https://git.example.org/you"):
            self.assertEqual(self.url("abc1234"), "https://git.example.org/you/tools/commit/abc1234")
        self.assertIsNone(self.url("abc1234"))

    def test_verify_and_planned_cards_show_the_commits(self):
        sha = _repo(self.path("tools"), "https://git.example.org/you/tools.git")
        for status in (Idea.Status.VERIFY, Idea.Status.PLANNED, Idea.Status.IMPLEMENTED):
            with self.subTest(status=status):
                idea = Idea.objects.create(
                    project=self.project, title="T", status=status, plan="p",
                    report="r", commits=[sha[:8]],
                )
                response = self.client.get(reverse("core:idea_body", args=[idea.pk]))
                self.assertContains(response, "Commits (1)", count=1)
                self.assertContains(response, f'href="https://git.example.org/you/tools/commit/{sha}"')
