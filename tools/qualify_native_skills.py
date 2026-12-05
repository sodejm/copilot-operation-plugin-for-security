#!/usr/bin/env python3
"""Qualify the registered offline pack through Codex and OpenCode native APIs.

Run from the integration checkout with Python 3.14::

    python3.14 tools/qualify_native_skills.py --output /tmp/native-skills.json

Both clients are required by default. Each gets a fresh temporary project, HOME,
CODEX_HOME and XDG roots. Discovery must return exactly the installed registry.
Then each discovered manifest's sibling scripts/run.py is invoked with --help
and demo using isolated Python (-I), from a separate external working directory.
Codex uses app-server command/exec; OpenCode uses its loopback shell API. Neither
starts a model turn. No fallback subprocess execution is represented as native.
Only run against reviewed, licensed, offline registrations: the installer registry
is the execution allowlist. This is qualification, not an OS isolation boundary.
OpenCode's shell API does not itself enforce a network sandbox. Shared facet demos
are shared evidence, not independent analyses. Reports contain output hashes and
sizes, not raw terminal output or ephemeral server credentials. Temporary trees
are removed and child servers stopped on success and failure.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import selectors
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter
from contextlib import contextmanager
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
from cops.skill_install import CLIENT_PATHS, SKILLS, install_skills  # noqa: E402

CAP = 4 * 1024 * 1024


class QualificationError(RuntimeError):
    """A native API or command failed its qualification boundary."""


def clean_environment(root: Path, executable_dirs: list[Path]) -> dict[str, str]:
    """Construct, rather than inherit, a host environment without credentials."""
    env = {
        "PATH": os.pathsep.join(dict.fromkeys(str(p) for p in executable_dirs)),
        "SHELL": "/bin/sh",
        "LANG": "C.UTF-8",
        "NO_COLOR": "1",
        "OPENCODE_DISABLE_MODELS_FETCH": "true",
        "OPENCODE_DISABLE_AUTOUPDATE": "true",
    }
    for key, name in (
        ("HOME", "home"),
        ("CODEX_HOME", "codex"),
        ("XDG_CONFIG_HOME", "config"),
        ("XDG_DATA_HOME", "data"),
        ("XDG_CACHE_HOME", "cache"),
        ("XDG_STATE_HOME", "state"),
        ("TMPDIR", "tmp"),
    ):
        directory = root / name
        directory.mkdir(parents=True, exist_ok=True)
        env[key] = str(directory)
    return env


def validate_manifests(entries: list[dict], expected: dict[str, Path]) -> dict[str, Path]:
    """Reject duplicate, disabled, missing, extra, relocated or symlink manifests."""
    counts = Counter(e.get("name") for e in entries)
    if counts != Counter({name: 1 for name in expected}):
        raise QualificationError(
            "native discovery registry mismatch: "
            + json.dumps(
                {
                    "missing": sorted(set(expected) - set(counts)),
                    "unexpected": sorted(set(counts) - set(expected)),
                    "duplicates": sorted(str(n) for n, count in counts.items() if count != 1),
                }
            )
        )
    found = {}
    for entry in entries:
        name = entry["name"]
        path = Path(entry.get("path", ""))
        if entry.get("enabled", True) is not True:
            raise QualificationError(f"native skill disabled: {name}")
        if not path.is_absolute() or path != expected[name]:
            raise QualificationError(f"native manifest path mismatch: {name}")
        if any(p.is_symlink() for p in (path, *path.parents)):
            raise QualificationError(f"native manifest symlink: {name}")
        if not path.is_file() or path.resolve() != expected[name].resolve():
            raise QualificationError(f"native manifest missing: {name}")
        found[name] = path
    return found


class Lines:
    """Bounded, deadline-aware JSONL/startup reads without TextIO buffering races."""

    def __init__(self, stream):
        self.stream = stream
        self.buffer = b""
        self.selector = selectors.DefaultSelector()
        self.selector.register(stream, selectors.EVENT_READ)

    def line(self, timeout: float) -> bytes:
        deadline = time.monotonic() + timeout
        while b"\n" not in self.buffer:
            remaining = deadline - time.monotonic()
            if remaining <= 0 or not self.selector.select(remaining):
                raise QualificationError("native host response timed out")
            chunk = os.read(self.stream.fileno(), 65536)
            if not chunk:
                raise QualificationError("native host closed its output")
            self.buffer += chunk
            if len(self.buffer) > CAP:
                raise QualificationError("native host response exceeded output cap")
        line, self.buffer = self.buffer.split(b"\n", 1)
        return line

    def close(self):
        self.selector.close()


@contextmanager
def server(argv: list[str], project: Path, env: dict[str, str]):
    process = subprocess.Popen(
        argv,
        cwd=project,
        env=env,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    )
    lines = Lines(process.stdout)
    try:
        yield process, lines
    finally:
        lines.close()
        # Include descendants, e.g. a timed-out native shell child, in cleanup.
        try:
            os.killpg(process.pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            os.killpg(process.pid, signal.SIGKILL)
            process.wait(timeout=5)
        process.stdin.close()
        process.stdout.close()


def command_record(result: dict, name: str, action: str, manifest: Path, base: Path) -> dict:
    if result["exitCode"] != 0:
        raise QualificationError(f"native {action} failed: {name} (exit {result['exitCode']})")
    stdout = result["stdout"].encode()
    stderr = result["stderr"].encode()
    if not stdout.strip() or len(stdout) + len(stderr) >= CAP:
        raise QualificationError(f"empty or oversized native {action} output: {name}")
    return {
        "skill": name,
        "action": action,
        "manifest": str(manifest.relative_to(base)),
        "manifest_sha256": hashlib.sha256(manifest.read_bytes()).hexdigest(),
        "exit_code": result["exitCode"],
        "stdout_bytes": len(stdout),
        "stderr_bytes": len(stderr),
        "stdout_sha256": hashlib.sha256(stdout).hexdigest(),
        "stderr_sha256": hashlib.sha256(stderr).hexdigest(),
    }


def codex_qualify(executable, python, project, env, expected, external, timeout, base):
    with server([executable, "app-server", "--stdio"], project, env) as (process, lines):
        sequence = 0

        def rpc(method, params):
            nonlocal sequence
            sequence += 1
            process.stdin.write((json.dumps({"id": sequence, "method": method, "params": params}) + "\n").encode())
            process.stdin.flush()
            deadline = time.monotonic() + timeout + 5
            while time.monotonic() < deadline:
                message = json.loads(lines.line(max(0.01, deadline - time.monotonic())))
                if message.get("id") == sequence:
                    if "error" in message:
                        raise QualificationError(f"Codex {method} API error")
                    return message["result"]
            raise QualificationError(f"Codex {method} timed out")

        rpc("initialize", {"clientInfo": {"name": "cops-native-qualification", "version": "1"}})
        process.stdin.write(b'{"method":"initialized","params":{}}\n')
        process.stdin.flush()
        response = rpc("skills/list", {"cwds": [str(project)], "forceReload": True})
        if len(response["data"]) != 1 or response["data"][0].get("errors"):
            raise QualificationError("Codex reported skill discovery errors")
        entries = [s for s in response["data"][0]["skills"] if s.get("scope") == "repo"]
        found = validate_manifests(entries, expected)
        commands = []
        for name, manifest in sorted(found.items()):
            launcher = manifest.parent / "scripts" / "run.py"
            for action in ("--help", "demo"):
                result = rpc(
                    "command/exec",
                    {
                        "command": [python, "-I", str(launcher), action],
                        "cwd": str(external),
                        "env": env,
                        "timeoutMs": int(timeout * 1000),
                        "outputBytesCap": CAP,
                        "sandboxPolicy": {
                            "type": "workspaceWrite",
                            "writableRoots": [str(base)],
                            "networkAccess": False,
                        },
                    },
                )
                commands.append(command_record(result, name, action, manifest, base))
    return {
        "discovery_api": "app-server skills/list",
        "execution_api": "app-server command/exec",
        "execution_network_policy": "workspaceWrite networkAccess=false",
        "parse_errors": [],
        "discovered_count": len(found),
        "commands": commands,
    }


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise QualificationError("OpenCode loopback API redirect refused")


class OpenCodeAPI:
    def __init__(self, url, password, project, timeout):
        parsed = urllib.parse.urlsplit(url)
        if (
            parsed.scheme != "http"
            or parsed.hostname != "127.0.0.1"
            or parsed.port is None
            or parsed.username
            or parsed.password
            or parsed.path
            or parsed.query
            or parsed.fragment
        ):
            raise QualificationError("OpenCode API must use its isolated loopback origin")
        self.url = url
        self.auth = "Basic " + base64.b64encode(("opencode:" + password).encode()).decode()
        self.query = urllib.parse.urlencode({"directory": str(project)})
        self.timeout = timeout
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())

    def request(self, path, data=None, method=None, extra_query=""):
        request = urllib.request.Request(  # noqa: S310 - origin validated as loopback HTTP; redirects refused
            self.url + path + "?" + self.query + extra_query,
            data=None if data is None else json.dumps(data).encode(),
            method=method,
            headers={"Authorization": self.auth, "Content-Type": "application/json"},
        )
        try:
            with self.opener.open(request, timeout=self.timeout) as response:
                body = response.read(CAP + 1)
        except urllib.error.HTTPError as exc:
            raise QualificationError(f"OpenCode {path} HTTP {exc.code}") from None
        except OSError, urllib.error.URLError:
            raise QualificationError(f"OpenCode {path} request failed") from None
        if len(body) > CAP:
            raise QualificationError("OpenCode response exceeded output cap")
        if not body:
            return None
        result = json.loads(body)
        if isinstance(result, dict) and (result.get("error") or result.get("errors")):
            raise QualificationError(f"OpenCode {path} API errors")
        return result.get("data", result) if isinstance(result, dict) else result


def opencode_discover(api, expected, timeout):
    """Wait for asynchronous project loading; only virtual built-ins are excluded."""
    deadline = time.monotonic() + timeout
    while True:
        skills = api.request("/api/skill")
        # OpenCode reports its virtual built-ins alongside filesystem manifests.
        # Never hide a registry ID merely because its path is unexpectedly virtual.
        builtin = [
            s
            for s in skills
            if str(s.get("path", "")).startswith("skill://")
            and s.get("id") not in expected
            and not s.get("id", "").startswith("cops-")
        ]
        entries = [
            {"name": s["id"], "path": s["path"], "enabled": s.get("enabled", True)} for s in skills if s not in builtin
        ]
        names = [e["name"] for e in entries]
        if (
            set(names) >= set(expected)
            or set(names) - set(expected)
            or len(names) != len(set(names))
            or time.monotonic() >= deadline
        ):
            return validate_manifests(entries, expected), len(builtin)
        time.sleep(0.1)


def opencode_qualify(executable, python, project, env, expected, external, timeout, base):
    with server([executable, "serve", "--hostname", "127.0.0.1", "--port", "0"], project, env) as (_, lines):
        url_line = lines.line(timeout).decode().strip()
        password_line = lines.line(timeout).decode().strip()
        if not url_line.startswith("server listening on http://127.0.0.1:") or not password_line.startswith(
            "server password "
        ):
            raise QualificationError("OpenCode did not report isolated loopback startup")
        api = OpenCodeAPI(
            url_line.removeprefix("server listening on "),
            password_line.removeprefix("server password "),
            project,
            timeout,
        )
        api.request("/api/agent")  # Prime asynchronous project skill loading.
        found, builtin_count = opencode_discover(api, expected, timeout)
        commands = []
        for name, manifest in sorted(found.items()):
            for action in ("--help", "demo"):
                # Quote each fixed argv element for the native shell API; no manifest text
                # is interpreted as a command. env -i prevents host-injected credentials.
                argv = [
                    "/usr/bin/env",
                    "-i",
                    *[f"{k}={v}" for k, v in env.items()],
                    python,
                    "-I",
                    str(manifest.parent / "scripts" / "run.py"),
                    action,
                ]
                shell = api.request(
                    "/api/shell", {"command": shlex.join(argv), "cwd": str(external), "timeout": int(timeout * 1000)}
                )
                command_id = urllib.parse.quote(shell["id"], safe="")
                endpoint = "/api/shell/" + command_id
                try:
                    deadline = time.monotonic() + timeout + 5
                    while shell["status"] == "running" and time.monotonic() < deadline:
                        time.sleep(0.05)
                        shell = api.request(endpoint)
                    if shell["status"] != "exited":
                        raise QualificationError(f"OpenCode command did not exit: {name} {action}")
                    output = api.request(endpoint + "/output", extra_query=f"&cursor=0&limit={CAP}")
                    if output["truncated"] or output["size"] >= CAP:
                        raise QualificationError("OpenCode shell output truncated")
                    result = {"exitCode": shell["exit"], "stdout": output["output"], "stderr": ""}
                    record = command_record(result, name, action, manifest, base)
                    record["output_stream"] = "combined stdout/stderr (OpenCode shell API)"
                    commands.append(record)
                finally:
                    api.request(endpoint, method="DELETE")
    return {
        "discovery_api": "loopback /api/skill",
        "execution_api": "loopback /api/shell",
        "execution_network_policy": "no host-enforced network sandbox; reviewed offline commands",
        "parse_error_reporting": "API does not expose parser errors; exact manifest set is required",
        "virtual_builtin_count": builtin_count,
        "discovered_count": len(found),
        "commands": commands,
    }


def qualify(clients, executables, python, timeout):
    python_version = subprocess.check_output(
        [python, "-I", "-c", "import sys; print('.'.join(map(str,sys.version_info[:3])))"],
        env={"PATH": "/usr/bin:/bin"},
        cwd="/",
        text=True,
        timeout=timeout,
    ).strip()
    if tuple(map(int, python_version.split(".")[:2])) < (3, 14):
        raise QualificationError("copied skill commands require Python 3.14+")
    names = [s.name for s in SKILLS]
    if not names or len(names) != len(set(names)):
        raise QualificationError("installer registry must contain unique skill names")
    report = {
        "schema_version": 1,
        "expected_skills": sorted(names),
        "expected_count": len(names),
        "python_version": python_version,
        "python_isolated": True,
        "external_cwd": True,
        "fresh_home_and_project": True,
        "model_turns_requested": 0,
        "hosts": {},
    }
    with tempfile.TemporaryDirectory(prefix="cops-native-qualification-") as temporary:
        base = Path(temporary).resolve()
        for client in clients:
            host_root = base / client
            project = host_root / "project"
            external = host_root / "external-cwd"
            external.mkdir(parents=True)
            env = clean_environment(
                host_root / "environment",
                [Path(p).parent for p in (executables[client], python)] + [Path("/usr/bin"), Path("/bin")],
            )
            installation = install_skills(client, project)
            if set(installation["installed"]) != set(names) or installation["unchanged"]:
                raise QualificationError("fresh installation did not install the exact registry")
            expected = {name: project / CLIENT_PATHS[client] / name / "SKILL.md" for name in names}
            version = subprocess.check_output(
                [executables[client], "--version"], env=env, cwd=external, text=True, timeout=timeout
            ).strip()
            implementation = codex_qualify if client == "codex" else opencode_qualify
            evidence = implementation(executables[client], python, project, env, expected, external, timeout, base)
            evidence["version"] = version
            evidence["command_count"] = len(evidence["commands"])
            if evidence["command_count"] != 2 * len(names):
                raise QualificationError("native execution did not cover the whole registry")
            report["hosts"][client] = evidence
    report["temporary_roots_removed"] = True
    report["status"] = "passed"
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--client", choices=("both", "codex", "opencode"), default="both")
    parser.add_argument("--codex", default="codex", help="installed Codex executable")
    parser.add_argument("--opencode", default="opencode", help="installed OpenCode executable")
    parser.add_argument("--python", default=sys.executable, help="Python 3.14+ executable for copied commands")
    parser.add_argument("--timeout", type=float, default=60, help="seconds per native command or API startup")
    parser.add_argument("--output", type=Path, help="write JSON evidence after successful qualification")
    args = parser.parse_args(argv)
    if args.timeout <= 0:
        parser.error("--timeout must be positive")
    clients = ("codex", "opencode") if args.client == "both" else (args.client,)
    try:
        requested = {client: getattr(args, client) for client in clients} | {"python": args.python}
        resolved = {key: shutil.which(value) for key, value in requested.items()}
        if not all(resolved.values()):
            raise QualificationError("required native host or Python executable not found")
        report = qualify(clients, resolved, resolved["python"], args.timeout)
    except (QualificationError, OSError, ValueError, KeyError, subprocess.SubprocessError) as exc:
        # Avoid echoing native response bodies or server startup credentials on failure.
        message = str(exc) if isinstance(exc, QualificationError) else type(exc).__name__
        print(json.dumps({"status": "failed", "error": message}), file=sys.stderr)
        return 1
    output = json.dumps(report, indent=2) + "\n"
    if args.output:
        args.output.write_text(output, encoding="utf-8")
    print(output, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
