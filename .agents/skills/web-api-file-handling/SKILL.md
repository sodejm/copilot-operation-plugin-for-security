---
name: web-api-file-handling
description: Validate path traversal, local/remote inclusion, upload processing, exposed repositories, and unintended file disclosure using synthetic canaries and verified artifact cleanup.
---

# Web and API File and Content Handling Assessment

Assess path traversal, LFI/RFI, upload processing, exposed repositories, and file disclosure using synthetic canary files and explicit read/write boundaries.

## Core Rules
- Use synthetic canary markers only; never collect unrelated file contents.
- Verify removal of uploaded or generated assessment artifacts via cleanup checks.

## CLI Usage
```bash
python3 -m cops web-api file-handling --spec file_cases.json --allowed-hosts api.corp.local --synthetic-routes routes.json --output file_report.json
```
