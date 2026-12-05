"""Local MCP entry point for bounded offline defensive reviews and legacy Copilot requests."""

import json
import sqlite3
import subprocess
import sys

from cops.catalog import ROOT
from cops.defensive import FLOW_IDS, SKILL_IDS, execute, prepare, resume
from cops.workflows.detection_quality import SELECTION, clarification, review_package

VERSIONS = ("2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05")
TOOL = {
    "name": "request",
    "description": (
        "Submit the user's original request for both packaged Detection Quality suites. "
        "On accepted, immediately call this tool with the returned run_id. "
        "To resume, use the run_id from the same chat."
    ),
    "inputSchema": {
        "type": "object",
        "properties": {
            "request": {"type": "string", "description": "The user's original ask for a new review.", "maxLength": 600},
            "run_id": {
                "type": "string",
                "description": "The accepted review to continue.",
                "pattern": "^[0-9a-f]{32}$",
            },
        },
        "additionalProperties": False,
    },
}


def _tool(name: str, description: str, key: str | None = None) -> dict:
    properties = {} if key is None else {key: {"type": "string"}}
    if key in {"skill_id", "flow_id"}:
        properties[key]["enum"] = list(SKILL_IDS if key == "skill_id" else FLOW_IDS)
        properties["inputs"] = {"type": "object", "properties": {}, "additionalProperties": False}
    if key == "run_id":
        properties[key]["pattern"] = "^[0-9a-f]{32}$"
    schema = {"type": "object", "properties": properties, "additionalProperties": False}
    if key:
        schema["required"] = [key]
    return {"name": name, "description": description, "inputSchema": schema}


TOOLS = [
    TOOL,
    _tool("cops.list_skills", "List runnable offline defensive skills and flow presets with evidence boundaries."),
    _tool("cops.run_skill", "Synchronously run a listed skill on bundled synthetic fixtures only.", "skill_id"),
    _tool("cops.run_flow", "Synchronously run a listed offline flow preset; no commands or destinations.", "flow_id"),
    _tool("cops.resume", "Continue an offline run using its opaque run ID from this checkout.", "run_id"),
]


def request(arguments: dict) -> dict:
    if set(arguments) == {"request"} and isinstance(arguments["request"], str):
        package = review_package(ROOT, arguments["request"])
        if package is None:
            return clarification()
        run_id = prepare(ROOT)
        return {
            "status": "accepted",
            "run_id": run_id,
            **SELECTION,
            "message": "Call request with this run_id now to complete the review.",
        }
    if set(arguments) == {"run_id"} and isinstance(arguments["run_id"], str):
        return resume(arguments["run_id"], ROOT)
    return {"status": "failed", "message": "Supply the original request or one valid run ID."}


def reply(message: object) -> dict | None:
    def error(code: int, detail: str) -> dict:
        return {"jsonrpc": "2.0", "id": identifier, "error": {"code": code, "message": detail}}

    identifier = message.get("id") if isinstance(message, dict) else None
    if not isinstance(message, dict) or message.get("jsonrpc") != "2.0" or not isinstance(message.get("method"), str):
        return error(-32600, "Invalid request")
    if "id" not in message:
        return None
    method, params = message["method"], message.get("params", {})
    if not isinstance(params, dict):
        return error(-32602, "Expected an object for params")
    if method == "initialize":
        version = params.get("protocolVersion")
        result = {
            "protocolVersion": version if version in VERSIONS else VERSIONS[0],
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "cops", "version": "1"},
        }
    elif method == "tools/list":
        result = {"tools": TOOLS}
    elif method == "ping":
        result = {}
    elif method == "tools/call":
        if (
            not isinstance(params.get("name"), str)
            or params["name"] not in {tool["name"] for tool in TOOLS}
            or not isinstance(params.get("arguments", {}), dict)
        ):
            return error(-32602, "Unknown tool or invalid arguments")
        try:
            arguments = params.get("arguments", {})
            report = request(arguments) if params["name"] == "request" else execute(params["name"], arguments)
        except ValueError, KeyError, OSError, sqlite3.Error, subprocess.SubprocessError:
            report = {"status": "failed", "message": "COPS could not open or verify this local fixture review."}
        result = {"content": [{"type": "text", "text": json.dumps(report)}], "isError": report["status"] == "failed"}
    else:
        return error(-32601, "Method not found")
    return {"jsonrpc": "2.0", "id": identifier, "result": result}


def main() -> None:
    for line in sys.stdin.buffer:
        try:
            response = reply(json.loads(line))
        except ValueError, RecursionError:
            response = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}}
        if response is not None:
            print(json.dumps(response), flush=True)


if __name__ == "__main__":
    main()
