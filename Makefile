PYTHON ?= python3
.PHONY: doctor list-plugins validate-packages check-packages generate-marketplaces \
	check-marketplaces validate-contract check-docs sync-agent-adapters check-agent-adapters \
	check-prerequisites check-issue-coverage setup-hooks generate-playbooks check-playbooks \
	build-wheel check-offline-wheel test-fast check check-full

check-docs:
	"$(PYTHON)" scripts/agent/validate_docs.py

generate-playbooks:
	"$(PYTHON)" scripts/generate_plugin_playbooks.py

check-playbooks:
	"$(PYTHON)" scripts/generate_plugin_playbooks.py --check

doctor:
	"$(PYTHON)" scripts/agent/doctor.py

list-plugins:
	"$(PYTHON)" -m cops list

validate-packages:
	"$(PYTHON)" -m cops validate

check-packages:
	"$(PYTHON)" -m cops check

generate-marketplaces:
	"$(PYTHON)" -m cops generate

check-marketplaces:
	"$(PYTHON)" -m cops generate --check

validate-contract:
	"$(PYTHON)" scripts/agent/validate_contract.py

sync-agent-adapters:
	"$(PYTHON)" scripts/agent/sync_adapters.py

check-agent-adapters:
	"$(PYTHON)" scripts/agent/sync_adapters.py --check

check-prerequisites:
	"$(PYTHON)" scripts/agent/check_prerequisites.py

check-issue-coverage:
	"$(PYTHON)" scripts/agent/check_issue_coverage.py

build-wheel:
	"$(PYTHON)" -m build --wheel --outdir dist

# This uses only the copied packs' saved fixtures; no network or host service.
check-offline-wheel: build-wheel
	"$(PYTHON)" tools/check_offline_wheel.py --wheel-dir dist

setup-hooks:
	"$(PYTHON)" scripts/agent/install_hooks.py

# Keep this list limited to quick contributor and saved-input defensive checks.
TEST_FAST_CASES := \
	tests/test_makefile_fast_checks.py \
	tests/test_capability_truth.py \
	tests/test_instruction_budget.py \
	tests/test_agent_adapters.py \
	tests/test_squad_configuration.py \
	tests/test_validate_docs.py \
	tests/test_pack_artifacts.py \
	tests/test_pack_inventory.py \
	tests/test_pack_inventory_reports.py \
	tests/test_pack_logging.py \
	tests/test_pack_soc.py \
	tests/test_skill_install.py::SkillInstallTests::test_every_client_layout_is_repeatable \
	tests/test_skill_install.py::SkillInstallTests::test_conflict_preflight_preserves_all_skills

test-fast:
	"$(PYTHON)" -m pytest -q $(TEST_FAST_CASES)

check: check-prerequisites
	"$(PYTHON)" scripts/agent/check.py

check-full: check-prerequisites
	"$(PYTHON)" scripts/agent/check.py --coverage
