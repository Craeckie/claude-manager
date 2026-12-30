"""What only shows up in a deployment, where DEBUG is off."""

import os
import subprocess
import sys
import tempfile

from django.conf import settings
from django.core.management import call_command
from django.test import SimpleTestCase, override_settings

PLACEHOLDER = "django-insecure-change-this-before-deploying-to-production"


def secret_key(debug, key):
    """SECRET_KEY as a fresh process computes it; settings are evaluated only once."""
    return subprocess.run(
        [sys.executable, "-c", "from claude_manager import settings; print(settings.SECRET_KEY)"],
        cwd=settings.BASE_DIR,
        env={**os.environ, "DEBUG": debug, "SECRET_KEY": key},
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()


class SecretKeyTests(SimpleTestCase):
    def test_key_from_environment_wins(self):
        for debug in ("True", "False"):
            self.assertEqual(secret_key(debug, "from-the-env"), "from-the-env")

    def test_unset_key_in_debug_is_the_placeholder(self):
        self.assertEqual(secret_key("True", ""), PLACEHOLDER)

    def test_unset_key_without_debug_is_random_per_start(self):
        first, second = secret_key("False", ""), secret_key("False", "")
        self.assertNotEqual(first, second)
        self.assertNotIn(PLACEHOLDER, (first, second))
        self.assertGreaterEqual(len(first), 50)


class CollectStaticTests(SimpleTestCase):
    def test_collectstatic_with_hashed_names(self):
        # The container runs this before starting, so a static file that names a
        # missing one (a source map, an image) would keep it from starting at all.
        with tempfile.TemporaryDirectory() as tmp:
            storages = {
                **settings.STORAGES,
                "staticfiles": {
                    "BACKEND": "whitenoise.storage.CompressedManifestStaticFilesStorage"
                },
            }
            with override_settings(STATIC_ROOT=tmp, STORAGES=storages):
                call_command("collectstatic", interactive=False, verbosity=0)
            self.assertTrue(os.path.exists(os.path.join(tmp, "staticfiles.json")))
