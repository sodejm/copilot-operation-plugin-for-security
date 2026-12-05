"""Installer boundaries and genuine copied-runtime execution outside the checkout."""

import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from cops.catalog import ROOT
from cops.skill_install import CLIENT_PATHS, SKILLS, SkillInstallError, extension_skill, install_skills


class SkillInstallTests(unittest.TestCase):
    def test_every_client_layout_is_repeatable(self):
        with tempfile.TemporaryDirectory() as raw:
            for client, relative in CLIENT_PATHS.items():
                with self.subTest(client=client):
                    project = Path(raw) / client
                    first = install_skills(client, project)
                    self.assertEqual(first["installed"], [s.name for s in SKILLS])
                    self.assertEqual(first["unchanged"], [])
                    self.assertEqual(Path(first["skills_root"]), project.resolve() / relative)
                    second = install_skills(client, project)
                    self.assertEqual(second["installed"], [])
                    self.assertEqual(second["unchanged"], first["installed"])

    def test_selected_source_and_scoped_workflow_are_published(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            package = root / "plugins/example/workbench/skills/review"
            package.mkdir(parents=True)
            (package / "SKILL.md").write_text("broader source workflow")
            shared = root / "library"
            shared.mkdir()
            (shared / "parser.py").write_text("parse saved input")
            (shared / "SKILL.md").write_text("nested discovery entry")
            spec = extension_skill(
                category="example",
                plugin_id="workbench",
                source_skill="review",
                description='Review "saved" input',
                workflow="Review a saved report.",
                launcher="print('offline review')",
                extra_assets={"library": "parser"},
            )
            project = root / "project"
            with patch("cops.skill_install.SKILLS", (spec,)):
                result = install_skills("codex", project, root=root)
            installed = Path(result["skills_root"]) / "cops-review"
            self.assertEqual((installed / "assets/parser/parser.py").read_text(), "parse saved input")
            self.assertEqual((installed / "references/workflow.md").read_text(), spec.workflow)
            self.assertEqual((installed / "scripts/run.py").read_text(), spec.launcher)
            self.assertEqual(list(installed.rglob("SKILL.md")), [installed / "SKILL.md"])

    def test_invalid_asset_mappings_fail_before_installation(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            package = root / "plugins/example/workbench"
            manifest = package / "skills/review/SKILL.md"
            manifest.parent.mkdir(parents=True)
            manifest.write_text("source")
            (package / "runtime.py").write_text("source code")
            (root / "link").symlink_to(package, target_is_directory=True)
            for mapping, error in (
                ({"../other": "valid.py"}, "Invalid skill asset path"),
                ({"missing": "../other"}, "Invalid skill asset path"),
                ({"missing": "/outside"}, "Invalid skill asset path"),
                ({"link/runtime.py": "selected.py"}, "symbolic links"),
                ({"plugins/example/workbench/runtime.py": "runtime.py"}, "Duplicate installed asset"),
            ):
                with self.subTest(mapping=mapping):
                    spec = extension_skill(
                        category="example",
                        plugin_id="workbench",
                        source_skill="review",
                        description="Example",
                        assets=("runtime.py",),
                        extra_assets=mapping,
                    )
                    with patch("cops.skill_install.SKILLS", (spec,)), self.assertRaisesRegex(SkillInstallError, error):
                        install_skills("codex", root / "project", root=root)
                    self.assertFalse((root / "project").exists())

    def test_conflict_preflight_preserves_all_skills(self):
        with tempfile.TemporaryDirectory() as raw:
            project = Path(raw)
            conflict = project / CLIENT_PATHS["codex"] / SKILLS[-1].name
            conflict.mkdir(parents=True)
            (conflict / "SKILL.md").write_text("User-owned skill\n")
            with self.assertRaisesRegex(SkillInstallError, "conflicts"):
                install_skills("codex", project)
            self.assertEqual(list(conflict.parent.iterdir()), [conflict])
            self.assertEqual((conflict / "SKILL.md").read_text(), "User-owned skill\n")

    def test_modified_installed_asset_is_not_overwritten(self):
        with tempfile.TemporaryDirectory() as raw:
            project = Path(raw)
            result = install_skills("claude", project)
            changed = Path(result["skills_root"]) / SKILLS[0].name / "scripts/run.py"
            changed.write_text("# local modification\n")
            with self.assertRaisesRegex(SkillInstallError, "conflicts"):
                install_skills("claude", project)
            self.assertEqual(changed.read_text(), "# local modification\n")

    def test_failed_publication_removes_new_skills(self):
        with tempfile.TemporaryDirectory() as raw:
            project = Path(raw)
            with patch("cops.skill_install.shutil.move", side_effect=OSError("fixture failure")):
                with self.assertRaisesRegex(SkillInstallError, "rolled back"):
                    install_skills("codex", project)
            self.assertEqual(list((project / CLIENT_PATHS["codex"]).iterdir()), [])

    def test_failed_publication_preserves_concurrent_additions_and_changes(self):
        for modification in ("addition", "change", "replacement"):
            with self.subTest(modification=modification), tempfile.TemporaryDirectory() as raw:
                project = Path(raw)
                move = shutil.move
                retained = []

                def interrupted_move(source, destination):
                    if retained:
                        raise OSError("fixture publication failure")
                    result = move(source, destination)
                    destination = Path(destination)
                    if modification == "addition":
                        changed = destination.parent / "user-note.txt"
                        changed.write_bytes(b"User-owned addition")
                    else:
                        changed = (
                            next(path for path in destination.rglob("*") if path.is_file())
                            if destination.is_dir()
                            else destination
                        )
                        if modification == "replacement":
                            # Keep the old inode alive so the replacement cannot reuse it.
                            changed.rename(changed.with_name(changed.name + ".user-backup"))
                        changed.write_bytes(b"User-owned change")
                    retained.append((changed, changed.read_bytes()))
                    return result

                with patch("cops.skill_install.shutil.move", side_effect=interrupted_move):
                    with self.assertRaisesRegex(SkillInstallError, "rolled back"):
                        install_skills("codex", project)
                self.assertEqual(retained[0][0].read_bytes(), retained[0][1])
                self.assertFalse(
                    any(path.name.startswith(".cops-stage-") for path in (project / CLIENT_PATHS["codex"]).iterdir())
                )

    def test_symlinks_and_non_directories_are_rejected(self):
        with tempfile.TemporaryDirectory() as raw:
            project = Path(raw)
            outside = project / "outside"
            outside.mkdir()
            (project / ".agents").symlink_to(outside, target_is_directory=True)
            with self.assertRaises(SkillInstallError):
                install_skills("codex", project)
            self.assertEqual(list(outside.iterdir()), [])
            (project / ".claude").write_text("file")
            with self.assertRaises(SkillInstallError):
                install_skills("claude", project)
            with self.assertRaises(SkillInstallError):
                install_skills("unsupported", project)

    def test_installed_runtimes_are_self_contained(self):
        expected = {spec.name for spec in SKILLS}
        self.assertEqual(len(expected), 38)
        git = shutil.which("git")
        self.assertIsNotNone(git, "Patch review requires local Git")
        with tempfile.TemporaryDirectory() as raw:
            away = Path(raw).resolve() / "unrelated"
            away.mkdir()
            environment = {
                key: os.environ[key] for key in ("SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT") if key in os.environ
            }
            environment.update(
                PATH=os.pathsep.join((str(Path(git).parent), str(Path(sys.executable).parent), os.defpath)),
                HOME=str(away),
                USERPROFILE=str(away),
                TMP=str(away),
                TEMP=str(away),
                TMPDIR=str(away),
                PYTHONNOUSERSITE="1",
                PYTHONUTF8="1",
            )
            context = away / "context.json"
            context.write_text(
                '{"languages": {}, "frameworks_and_libraries": [], "iac_and_cloud": []}', encoding="utf-8"
            )
            linked_context = away / "linked-context.json"
            linked_context.symlink_to(context)
            for client, layout in (("codex", ".agents/skills"), ("opencode", ".opencode/skills")):
                project = away.parent / client
                installed = subprocess.run(
                    [
                        sys.executable,
                        "-m",
                        "cops",
                        "install-skills",
                        "--client",
                        client,
                        "--root",
                        str(project),
                        "--json",
                    ],
                    cwd=ROOT,
                    env=environment,
                    capture_output=True,
                    timeout=90,
                )
                self.assertEqual(installed.returncode, 0, installed.stderr)
                result = json.loads(installed.stdout)
                skills_root = project / layout
                self.assertEqual(Path(result["skills_root"]), skills_root)
                self.assertCountEqual(result["installed"], expected)
                self.assertEqual(set(project.rglob("SKILL.md")), {skills_root / name / "SKILL.md" for name in expected})
                for name in sorted(expected):
                    skill = skills_root / name
                    with self.subTest(client=client, skill=name):
                        manifest = (skill / "SKILL.md").read_text(encoding="utf-8")
                        self.assertIn(f"name: {name}", manifest.split("---", 2)[1].splitlines())
                        self.assertNotIn(str(ROOT), manifest)
                        self.assertTrue((skill / "references/workflow.md").is_file())
                        self.assertFalse(any(path.is_symlink() for path in skill.rglob("*")))
                    for argument in ("--help", "demo"):
                        with self.subTest(client=client, skill=name, argument=argument):
                            completed = subprocess.run(
                                [sys.executable, "-I", "-X", "utf8", str(skill / "scripts/run.py"), argument],
                                cwd=away,
                                env=environment,
                                capture_output=True,
                                timeout=40,
                            )
                            self.assertEqual(completed.returncode, 0, completed.stderr + completed.stdout)
                            self.assertTrue(completed.stdout.strip())

                launcher = skills_root / "cops-logging-recommendations/scripts/run.py"
                for input_path in (context, linked_context):
                    with self.subTest(client=client, context=input_path.name):
                        result = subprocess.run(
                            [
                                sys.executable,
                                "-I",
                                str(launcher),
                                "recommend",
                                "--environment",
                                "development",
                                "--context",
                                str(input_path),
                            ],
                            cwd=away,
                            env=environment,
                            capture_output=True,
                            timeout=40,
                        )
                        if input_path == context:
                            self.assertEqual(result.returncode, 0, result.stderr)
                            self.assertEqual(json.loads(result.stdout)["status"], "draft_requires_analyst_review")
                        else:
                            self.assertEqual(result.returncode, 1, result.stderr)
                            self.assertIn(b"invalid or unsafe", result.stderr)
                            self.assertFalse(result.stdout)

    def test_graph_facets_disclose_shared_evaluator_limits(self):
        with tempfile.TemporaryDirectory() as raw:
            project = Path(raw) / "project"
            installed = install_skills("codex", project)
            skills_root = Path(installed["skills_root"])
            away = Path(raw) / "unrelated"
            away.mkdir()
            environment = {"PATH": os.defpath, "HOME": str(away), "PYTHONNOUSERSITE": "1"}
            for spec in SKILLS:
                if spec.source_skill.startswith("attack-path-"):
                    instructions = (skills_root / spec.name / "SKILL.md").read_text()
                    self.assertIn("same `analyze` evaluator", instructions)
                    self.assertIn("does not perform specialist review", instructions)
                    self.assertTrue((skills_root / spec.name / "assets/docs/gates.md").is_file())
            skill = skills_root / "cops-attack-path-trace"
            output = away / "report"
            result = subprocess.run(
                [
                    sys.executable,
                    "-I",
                    str(skill / "scripts/run.py"),
                    "analyze",
                    str(skill / "assets/fixtures/illustrative/input.json"),
                    "--output-dir",
                    str(output),
                ],
                cwd=away,
                env=environment,
                capture_output=True,
                text=True,
                timeout=40,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            report = json.loads((output / "report.json").read_text())
            self.assertEqual(report["gate_results"]["G5"], "unrated_pending_profile")
            self.assertEqual(report["gate_results"]["G6"], "pending_reference_bundle")
            self.assertEqual(report["human_review"], [])
            self.assertEqual(report["technique_mappings"], [])
            self.assertEqual(len(report["supported_paths"]), 1)
            self.assertEqual(len(report["candidate_paths"]), 1)
            self.assertTrue(report["quarantine"])
            marker = json.loads((output / "completion.json").read_text())
            self.assertEqual(len(marker["files"]), 4)
            for filename, digest in marker["files"].items():
                self.assertEqual(hashlib.sha256((output / filename).read_bytes()).hexdigest(), digest)
            skill = skills_root / "cops-attack-path-map"
            result = subprocess.run(
                [
                    sys.executable,
                    "-I",
                    str(skill / "scripts/run.py"),
                    "query-intent",
                    "--start",
                    "ILL-FINDING",
                    "--target",
                    "ILL-CROWN",
                    "--scope",
                    "ILL-SCOPE",
                ],
                cwd=away,
                env=environment,
                capture_output=True,
                text=True,
                timeout=20,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(json.loads(result.stdout)["render_status"], "blocked_pending_docs")

    def test_public_module_requires_explicit_root(self):
        completed = subprocess.run(
            [sys.executable, "-m", "cops.skill_install", "--client", "codex"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=10,
        )
        self.assertEqual(completed.returncode, 2)
        with tempfile.TemporaryDirectory() as raw:
            completed = subprocess.run(
                [sys.executable, "-m", "cops.skill_install", "--target", "codex", "--root", raw, "--json"],
                cwd=ROOT,
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(completed.returncode, 0, completed.stderr)
            self.assertEqual(len(json.loads(completed.stdout)["installed"]), len(SKILLS))


if __name__ == "__main__":
    unittest.main()
