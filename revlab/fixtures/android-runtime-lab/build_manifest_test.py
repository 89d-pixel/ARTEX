"""Source/manifest checks only. These do not build or manufacture an APK."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import xml.etree.ElementTree as ET

import build_manifest as build


class FixtureManifestTest(unittest.TestCase):
    root = Path(__file__).resolve().parent

    def test_pinned_wrapper_and_source_manifest(self):
        template = json.loads((self.root / "fixture-manifest.json").read_text())
        wrapper = build.properties(self.root / "gradle/wrapper/gradle-wrapper.properties")
        self.assertEqual(build.digest(self.root / "gradle/wrapper/gradle-wrapper.jar"), template["gradle_wrapper_sha256"])
        self.assertEqual(wrapper["distributionSha256Sum"], template["gradle_distribution_sha256"])
        self.assertEqual(template["build_status"], "not_run")
        self.assertEqual(template["device_validation"], "not_run")
        self.assertFalse(template["execution_enabled"])
        self.assertEqual(template["scripts"], [])
        files = build.source_index(self.root)
        self.assertIn("app/gradle.lockfile", files)
        self.assertFalse(any(name.endswith(".apk") for name in files))

    def test_fixed_resource_ids_and_no_network_permission(self):
        manifest = ET.parse(self.root / "app/src/main/AndroidManifest.xml")
        self.assertEqual(manifest.findall("uses-permission"), [])
        ids = {node.attrib["name"] for node in ET.parse(self.root / "app/src/main/res/values/ids.xml").findall("item")}
        for key in ("fixture_sign_in", "fixture_check", "fixture_add", "fixture_reset", "fixture_state", "fixture_event_seq", "fixture_generation"):
            self.assertIn(key, ids)
        native = (self.root / "app/src/main/cpp/fixturelogic.c").read_text()
        self.assertIn("Java_io_artex_revlab_fixture_FixtureNative_scoreDelta", native)
        instrumentation = (self.root / "app/src/androidTest/java/io/artex/revlab/fixture/FixtureInstrumentation.java").read_text()
        template = json.loads((self.root / "fixture-manifest.json").read_text())
        cases = template["cases"].copy()
        self.assertEqual(cases.count("liveScoreSequence"), 1)
        cases.remove("liveScoreSequence")
        android = "{http://schemas.android.com/apk/res/android}"
        runners = ET.parse(self.root / "app/src/androidTest/AndroidManifest.xml").findall("instrumentation")
        self.assertIn((template["package"] + ".LiveScoreRunner", template["test_package"]),
                      [(item.get(android + "name"), item.get(android + "targetPackage")) for item in runners])
        live = (self.root / "app/src/androidTest/java/io/artex/revlab/fixture/LiveScoreRunner.java").read_text()
        self.assertIn("class LiveScoreRunner extends Instrumentation", live)
        self.assertIn("void onStart()", live)
        for name in cases:
            self.assertIn("void " + name + "()", instrumentation)

    def test_test_apk_runtime_contract(self):
        android = "{http://schemas.android.com/apk/res/android}"
        doc = ET.parse(self.root / "app/src/androidTest/AndroidManifest.xml")
        libraries = {x.get(android + "name"): x.get(android + "required")
                     for x in doc.findall("application/uses-library")}
        self.assertEqual(libraries, {})
        template = json.loads((self.root / "fixture-manifest.json").read_text())
        self.assertEqual(template["runner"], template["package"] + ".FixtureSuiteRunner")
        self.assertIn("testInstrumentationRunner '" + template["runner"] + "'",
                      (self.root / "app/build.gradle").read_text())
        sources = self.root / "app/src/androidTest/java/io/artex/revlab/fixture"
        suite = (sources / "FixtureSuiteRunner.java").read_text()
        self.assertIn("class FixtureSuiteRunner extends Instrumentation", suite)
        for source in sources.glob("*.java"):
            self.assertNotIn("import android.test.", source.read_text())
            self.assertNotIn("import androidx.", source.read_text())
        cases = ["testBaselineEntitlement", "testAuthenticatedEntitlement", "testScoreSequence",
                 "testResetRestoresLocalState"]
        self.assertCountEqual(template["cases"], ["liveScoreSequence", *cases])
        for name in cases:
            self.assertEqual(suite.count(f'runCase("{name}", FixtureInstrumentation::{name});'), 1)
        registrations = {(x.get(android + "name"), x.get(android + "targetPackage"))
                         for x in doc.findall("instrumentation")}
        self.assertEqual(registrations, {(template["runner"], template["package"]),
                                         (template["package"] + ".LiveScoreRunner", template["test_package"])})

    def test_missing_local_dependencies_fail_before_build(self):
        with tempfile.TemporaryDirectory() as directory:
            absent = Path(directory)
            with patch.object(build, "run", return_value='openjdk version "17.0.1"'):
                with self.assertRaisesRegex(RuntimeError, "Build not run; missing prerequisites"):
                    build.check(self.root, absent, absent)
            self.assertEqual(list(absent.iterdir()), [])


if __name__ == "__main__":
    unittest.main()
