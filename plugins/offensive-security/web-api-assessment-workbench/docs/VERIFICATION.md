# Offline package verification

## Scope and prerequisites

Use Python 3 and the repository's standard-library workflow with checked-in synthetic evidence. No credentials, account changes, network access or retired engine are required.

## Baseline checks

From the repository root:

```sh
python3 -m cops info web-api-assessment-workbench
python3 -m cops demo web-api-assessment-workbench
python3 -m cops check web-api-assessment-workbench
```

## End-to-end exercise

The demo checks four synthetic endpoint declarations imported into a redacted local inventory. Run it twice and compare the documented counts and stable output fields; temporary output paths are not identity evidence.

## Acceptance criteria

The inventory reports offline-inventory, redaction and zero network requests. The package check must complete successfully. These observations establish only fixture behavior and structural validation.

## Failure and recovery

Stop on a parser, missing-file or assertion failure. Preserve the local error, restore the documented synthetic input and rerun the same bounded command. Do not substitute active collection or dispatch.

## Host exercise

Run the documented CLI in the selected host terminal and record the host and exact command separately from native skill discovery. A successful repository command does not establish installed-host discovery or execution. No provider inference is required.

## Record and promote

Record revision, command, return code, input provenance and observed output. Keep fixture, package validation and installed-host evidence separate. These checks do not establish live environment, authorization, isolation or independent human verification.
