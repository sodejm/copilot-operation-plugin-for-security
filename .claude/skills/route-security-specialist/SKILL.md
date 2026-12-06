---
name: route-security-specialist
description: Help choose a security workbench from an ordinary-language goal, such as planning an assessment, investigating a suspicious login, reviewing code, or deciding what to log.
---

# Route Security Specialist

Use this skill to identify, select, and route incoming security requests to the most qualified COPS specialist agent profile.

Start with the user’s goal. Routing selects offline advisory profiles and supported local evidence workbenches. Ask a short clarifying question when the goal could fit several workbenches. Active execution, worker dispatch, and authorization issuance are retired; see the [retirement decision](../../../docs/decisions/0002-lab-engine-retirement.md).

## Model and effort preflight

Before implementing an issue, read the full scope and acceptance criteria and
assess whether specialized cybersecurity reasoning would materially help. Follow
the [model and effort guide](../../../docs/model-effort-routing.md): obtain a
fresh exact host catalog and the current model/effort, then run:

```bash
python3 -m cops route "<issue scope and acceptance criteria>" \
  --suggest-model --model-catalog model-catalog.json \
  --current-model <exact-host-model-id> --current-effort <supported-effort> --json
```

Review the inferred task and correct it with `--task-kind` or `--complexity` when
needed. Inspect `model_advice.current`, exclusions, and the recommendation. Pause
before implementation when the current pair is unverified or a change is
recommended. If a qualified Daybreak model would benefit the issue and requires
a change, suggest its exact model and supported effort before proceeding.
Otherwise verify that the current pair is adequate.

Apply a change only through supported host settings or an already authorized,
bounded subagent workflow that meets the launcher model-router and workboard
requirements. Verify the selected settings; a child override does not switch the
parent. The advisor does not launch agents, change settings, or grant access.
Blue and Red have separate access checks; unavailable access cannot be forced.
Keep `xhigh`, `max`, and `ultra` as explicit manual choices.

## Operational Workflow

1. **Analyze Incoming Intent & Context**:
   - Run the deterministic zero-token classifier:
     ```bash
     python3 -m cops.routing route "<request-or-task-description>"
     ```
     If the request names evidence without a clear goal, add `--input-kind` for
     each known evidence category. For example, use `--input-kind source-diff`
     for a pull request diff. Add `--json` for structured automation pipelines.

2. **Evaluate Routing Decision**:
   - Review the selected profile, confidence score, and primary plugin.
   - If clarification is required, use the returned question. Show the suggested
     specialists, tools, and redacted inputs so the user can clarify their goal.
     Wait for that clarification before selecting a specialist.
   - For high-confidence matches, adopt the persona and operational charter defined in `agents/profiles/<specialist-id>.agent.md`.

3. **Review Critical Tasks with Advisory Roles**:
   - Critical profiles return the compatibility field `triad_plan`, describing three offline review roles:
     - **Primary Specialist**: Drafts findings from supplied evidence and records limitations.
     - **Domain Skeptic**: Challenges assumptions and checks benign alternatives against that evidence.
     - **Evidence Auditor**: Reviews supplied provenance, available hashes, and unresolved evidence gaps.
   - This advisory plan does not launch agents, perform actions, certify evidence, or issue authorization. Keep unverified claims explicit in the review output.

4. **Interpret Offline Routing Metadata**:
   - `interactive_authorization_required` remains a compatibility field and is false for offline profiles. Profile criticality describes review needs; it does not enable a retired command or grant execution access.
   - The former `authorize` command and receipt issuance are unavailable. A saved receipt does not restore an execution path.
   - For a request that requires live activity, explain the unsupported boundary and offer supported offline review of supplied files or exports.

5. **Use Supported Offline Tooling**:
   - Select a registered offline skill for local logs, source diffs, evidence exports, or synthetic fixtures. Verify its current help and input contract before invocation.
   - A routing profile's tools and historical skill names are descriptive metadata; confirm the selected tool is available rather than assuming every listed action can run.
   - Delegate parsing, hashing, and other deterministic processing to the selected skill's declared scripts, then review the output and its limitations.
