"""Deterministic defensive telemetry indicators derived from modeled attack paths and blast radius."""

from __future__ import annotations

import re
from html import escape
from typing import Any

from .core import digest

SUPPORTED_PLATFORMS = ("sentinel", "splunk", "azure", "wiz")

ANALYSIS_DISCLAIMER = (
    "Strictly defensive monitoring and threat-hunting indicators derived from modeled structural paths. "
    "These are investigative hypotheses and telemetry queries, never proof of compromise, exploitation, "
    "or offensive authorization."
)


def _safe_literal(value: str, max_len: int = 256) -> str:
    cleaned = re.sub(r"[\x00-\x1f\x7f\"'\\;|`]", "", str(value or ""))
    return cleaned[:max_len]


def _kql_list(values: list[str]) -> str:
    safe = [f'"{_safe_literal(v)}"' for v in values if _safe_literal(v)]
    return ", ".join(safe[:20]) or '"<TARGET_ENTITY>"'


def _spl_or(field: str, values: list[str]) -> str:
    safe = [f'{field}="{_safe_literal(v)}"' for v in values if _safe_literal(v)]
    return "(" + " OR ".join(safe[:20]) + ")" if safe else f'{field}="*"'


# Deterministic rule/relation catalog: strictly defensive telemetry mappings.
INDICATOR_CATALOG: dict[str, dict[str, Any]] = {
    "rbac_grant": {
        "signal_name": "Azure RBAC Role Assignment Modification",
        "review_priority": "high",
        "telemetry_sources": ["AzureActivity"],
        "observable_operations": [
            "Microsoft.Authorization/roleAssignments/write",
            "Microsoft.Authorization/roleAssignments/delete",
        ],
        "correlation_keys": ["Caller", "CallerIpAddress", "CorrelationId", "ResourceId", "SubscriptionId"],
        "benign_confounders": [
            "Approved Terraform/Bicep IaC deployments",
            "PIM just-in-time activation workflows",
            "Scheduled platform landing-zone automation",
        ],
        "coverage_caveats": [
            "Requires Azure Activity Log diagnostic export to Log Analytics or SIEM.",
            "Does not distinguish authorized admin changes without change-ticket correlation.",
        ],
        "sentinel_table": "AzureActivity",
        "splunk_sourcetype": "mscs:azure:audit",
        "azure_surface": "AzureActivity",
    },
    "rbac_assignment": {
        "signal_name": "Standing or Activated Azure RBAC Scope Activity",
        "review_priority": "medium",
        "telemetry_sources": ["AzureActivity"],
        "observable_operations": [
            "Microsoft.Authorization/roleAssignments/write",
            "Microsoft.Resources/deployments/write",
        ],
        "correlation_keys": ["Caller", "CallerIpAddress", "ResourceId", "SubscriptionId"],
        "benign_confounders": [
            "Routine administrative operations by the assigned principal",
            "CI/CD deployment service principals",
        ],
        "coverage_caveats": [
            "Standing RBAC assignments generate activity events only when exercised.",
        ],
        "sentinel_table": "AzureActivity",
        "splunk_sourcetype": "mscs:azure:audit",
        "azure_surface": "AzureActivity",
    },
    "pim_rbac_assignment": {
        "signal_name": "Azure PIM Role Eligibility Activation",
        "review_priority": "high",
        "telemetry_sources": ["AzureActivity", "AuditLogs"],
        "observable_operations": [
            "Microsoft.Authorization/roleAssignmentScheduleRequests/write",
            "Add member to role completed (PIM activation)",
        ],
        "correlation_keys": ["Caller", "CorrelationId", "InitiatedBy", "ResourceId"],
        "benign_confounders": [
            "Approved on-call or break-glass PIM elevation with ticket justification",
        ],
        "coverage_caveats": [
            "Verify justification, ticket reference, and MFA claim in activation telemetry.",
        ],
        "sentinel_table": "AzureActivity",
        "splunk_sourcetype": "mscs:azure:audit",
        "azure_surface": "AzureActivity / EntraAudit",
    },
    "directory_role_assignment": {
        "signal_name": "Entra ID Directory Role Assignment or Activation",
        "review_priority": "high",
        "telemetry_sources": ["AuditLogs", "SigninLogs"],
        "observable_operations": [
            "Add member to role",
            "Add eligible member to role",
            "Add member to role completed (PIM activation)",
        ],
        "correlation_keys": ["InitiatedBy", "TargetResources", "CorrelationId", "AADTenantId"],
        "benign_confounders": [
            "Approved PIM activations and identity-governance lifecycle automation",
        ],
        "coverage_caveats": [
            "Requires Entra ID AuditLogs and SigninLogs ingestion.",
        ],
        "sentinel_table": "AuditLogs",
        "splunk_sourcetype": "azure:aad:audit",
        "azure_surface": "EntraAudit",
    },
    "app_role_assignment": {
        "signal_name": "Application Role Assignment and Service Principal API Activity",
        "review_priority": "high",
        "telemetry_sources": ["AuditLogs", "AADServicePrincipalSignInLogs", "MicrosoftGraphActivityLogs"],
        "observable_operations": [
            "Add app role assignment to service principal",
            "Add delegated permission grant",
            "Service principal sign-in",
        ],
        "correlation_keys": ["ServicePrincipalId", "AppId", "CorrelationId", "IPAddress", "AADTenantId"],
        "benign_confounders": [
            "Scheduled enterprise application integrations and approved API connectors",
        ],
        "coverage_caveats": [
            "MicrosoftGraphActivityLogs may require explicit diagnostic opt-in.",
        ],
        "sentinel_table": "AADServicePrincipalSignInLogs",
        "splunk_sourcetype": "azure:aad:serviceprincipal_signin",
        "azure_surface": "EntraAudit / ServicePrincipalSignIns",
    },
    "application_credentials": {
        "signal_name": "Application or Service Principal Credential Addition",
        "review_priority": "high",
        "telemetry_sources": ["AuditLogs", "AADServicePrincipalSignInLogs"],
        "observable_operations": [
            "Add service principal credentials",
            "Update application - Certificates and secrets management",
        ],
        "correlation_keys": ["InitiatedBy", "TargetResources", "ServicePrincipalId", "AppId", "CorrelationId"],
        "benign_confounders": [
            "Automated secret/certificate rotation pipelines",
            "Approved application onboarding",
        ],
        "coverage_caveats": [
            "Correlate credential addition in AuditLogs with subsequent AADServicePrincipalSignInLogs from new IPs.",
        ],
        "sentinel_table": "AuditLogs",
        "splunk_sourcetype": "azure:aad:audit",
        "azure_surface": "EntraAudit",
    },
    "federation": {
        "signal_name": "Workload Identity Federation Change or Token Exchange",
        "review_priority": "high",
        "telemetry_sources": ["AuditLogs", "AADServicePrincipalSignInLogs"],
        "observable_operations": [
            "Add federated identity credential",
            "Update federated identity credential",
            "Microsoft.ManagedIdentity/userAssignedIdentities/federatedIdentityCredentials/write",
        ],
        "correlation_keys": ["AppId", "ServicePrincipalId", "FederatedCredentialSubject", "IPAddress", "CorrelationId"],
        "benign_confounders": [
            "Legitimate GitHub Actions / Kubernetes OIDC workload identity deployments",
        ],
        "coverage_caveats": [
            "External OIDC issuer logs (e.g., GitHub/K8s) are outside Azure/Entra tables.",
        ],
        "sentinel_table": "AuditLogs",
        "splunk_sourcetype": "azure:aad:audit",
        "azure_surface": "EntraAudit / AzureActivity",
    },
    "vm_execution": {
        "signal_name": "Virtual Machine Extension or Run Command Execution",
        "review_priority": "high",
        "telemetry_sources": ["AzureActivity", "AADManagedIdentitySignInLogs"],
        "observable_operations": [
            "Microsoft.Compute/virtualMachines/extensions/write",
            "Microsoft.Compute/virtualMachines/runCommand/action",
            "Microsoft.Compute/virtualMachines/write",
        ],
        "correlation_keys": ["Caller", "CallerIpAddress", "ResourceId", "ServicePrincipalId", "CorrelationId"],
        "benign_confounders": [
            "Azure Policy guest configuration extensions, AMA/Defender agent updates, planned maintenance",
        ],
        "coverage_caveats": [
            "Control-plane logs show extension write; host-level process telemetry requires EDR/Sysmon.",
        ],
        "sentinel_table": "AzureActivity",
        "splunk_sourcetype": "mscs:azure:audit",
        "azure_surface": "AzureActivity",
    },
    "arm_deployment": {
        "signal_name": "ARM Template Deployment Validation and Execution",
        "review_priority": "high",
        "telemetry_sources": ["AzureActivity"],
        "observable_operations": [
            "Microsoft.Resources/deployments/write",
            "Microsoft.Resources/deployments/validate/action",
            "Microsoft.Compute/virtualMachines/extensions/write",
        ],
        "correlation_keys": ["Caller", "CallerIpAddress", "CorrelationId", "ResourceGroup", "SubscriptionId"],
        "benign_confounders": [
            "Authorized ARM/Bicep/Terraform resource group deployments",
        ],
        "coverage_caveats": [
            "Deployment template parameters may be redacted or truncated in Activity logs.",
        ],
        "sentinel_table": "AzureActivity",
        "splunk_sourcetype": "mscs:azure:audit",
        "azure_surface": "AzureActivity",
    },
    "arm_deployment_execution": {
        "signal_name": "ARM Deployment Induced Extension Execution on VM",
        "review_priority": "high",
        "telemetry_sources": ["AzureActivity", "AADManagedIdentitySignInLogs"],
        "observable_operations": [
            "Microsoft.Resources/deployments/write",
            "Microsoft.Compute/virtualMachines/extensions/write",
        ],
        "correlation_keys": ["Caller", "CorrelationId", "ResourceId", "ServicePrincipalId"],
        "benign_confounders": ["Infrastructure-as-Code VM provisioning pipelines"],
        "coverage_caveats": ["Correlate deployment CorrelationId with managed identity sign-in window."],
        "sentinel_table": "AzureActivity",
        "splunk_sourcetype": "mscs:azure:audit",
        "azure_surface": "AzureActivity",
    },
    "automation_execution": {
        "signal_name": "Azure Automation Runbook Publish or Job Execution",
        "review_priority": "high",
        "telemetry_sources": ["AzureActivity", "AzureDiagnostics", "AADManagedIdentitySignInLogs"],
        "observable_operations": [
            "Microsoft.Automation/automationAccounts/runbooks/draft/content/write",
            "Microsoft.Automation/automationAccounts/runbooks/publish/action",
            "Microsoft.Automation/automationAccounts/jobs/write",
        ],
        "correlation_keys": ["Caller", "CallerIpAddress", "ResourceId", "CorrelationId"],
        "benign_confounders": ["Scheduled update management and operational runbooks"],
        "coverage_caveats": ["Runbook JobStreams require Automation diagnostic settings enabled."],
        "sentinel_table": "AzureActivity",
        "splunk_sourcetype": "mscs:azure:audit",
        "azure_surface": "AzureActivity",
    },
    "functions_execution": {
        "signal_name": "Azure Functions Code Publish or App Modification",
        "review_priority": "high",
        "telemetry_sources": ["AzureActivity", "FunctionAppLogs", "AADManagedIdentitySignInLogs"],
        "observable_operations": [
            "Microsoft.Web/sites/write",
            "Microsoft.Web/sites/publish/action",
            "Microsoft.Web/sites/config/write",
        ],
        "correlation_keys": ["Caller", "CallerIpAddress", "ResourceId", "ServicePrincipalId"],
        "benign_confounders": ["CI/CD function app deployments"],
        "coverage_caveats": ["Kudu/zipdeploy details require App Service diagnostic logs."],
        "sentinel_table": "AzureActivity",
        "splunk_sourcetype": "mscs:azure:audit",
        "azure_surface": "AzureActivity",
    },
    "logic_execution": {
        "signal_name": "Azure Logic Apps Workflow Modification or Trigger Run",
        "review_priority": "high",
        "telemetry_sources": ["AzureActivity", "AzureDiagnostics", "AADManagedIdentitySignInLogs"],
        "observable_operations": [
            "Microsoft.Logic/workflows/write",
            "Microsoft.Logic/workflows/triggers/run/action",
        ],
        "correlation_keys": ["Caller", "CallerIpAddress", "ResourceId", "CorrelationId"],
        "benign_confounders": ["SOAR playbook runs and approved workflow integrations"],
        "coverage_caveats": ["Workflow runtime action outputs require Logic App diagnostic logging."],
        "sentinel_table": "AzureActivity",
        "splunk_sourcetype": "mscs:azure:audit",
        "azure_surface": "AzureActivity",
    },
    "uami_attach": {
        "signal_name": "User-Assigned Managed Identity Attachment to Workload",
        "review_priority": "high",
        "telemetry_sources": ["AzureActivity", "AADManagedIdentitySignInLogs"],
        "observable_operations": [
            "Microsoft.ManagedIdentity/userAssignedIdentities/assign/action",
            "Microsoft.Compute/virtualMachines/write",
            "Microsoft.Web/sites/write",
        ],
        "correlation_keys": ["Caller", "ResourceId", "PrincipalId", "CorrelationId"],
        "benign_confounders": ["Standard workload identity provisioning in IaC"],
        "coverage_caveats": ["Follow subsequent managed identity token usage in AADManagedIdentitySignInLogs."],
        "sentinel_table": "AzureActivity",
        "splunk_sourcetype": "mscs:azure:audit",
        "azure_surface": "AzureActivity",
    },
    "key_vault_access_policy": {
        "signal_name": "Key Vault Secret Access via Access Policy",
        "review_priority": "high",
        "telemetry_sources": ["AzureDiagnostics"],
        "observable_operations": ["SecretGet", "SecretList", "KeyGet"],
        "correlation_keys": ["CallerIPAddress", "identity_claim_oid_g", "ResourceId", "CorrelationId"],
        "benign_confounders": ["Routine secret retrieval by authorized application workloads"],
        "coverage_caveats": ["Requires Key Vault AuditEvent diagnostic logs routed to SIEM/Log Analytics."],
        "sentinel_table": "AzureDiagnostics",
        "splunk_sourcetype": "mscs:azure:diagnostics",
        "azure_surface": "AzureDiagnostics (KeyVault)",
    },
    "key_vault_policy_change": {
        "signal_name": "Key Vault Access Policy Modification",
        "review_priority": "high",
        "telemetry_sources": ["AzureActivity", "AzureDiagnostics"],
        "observable_operations": [
            "Microsoft.KeyVault/vaults/accessPolicies/write",
            "VaultPatch",
            "SecretGet",
        ],
        "correlation_keys": ["Caller", "CallerIpAddress", "ResourceId", "CorrelationId"],
        "benign_confounders": ["Authorized Key Vault Terraform/ARM updates"],
        "coverage_caveats": ["Monitor both vault policy write and subsequent SecretGet events."],
        "sentinel_table": "AzureActivity",
        "splunk_sourcetype": "mscs:azure:audit",
        "azure_surface": "AzureActivity",
    },
    "lighthouse": {
        "signal_name": "Cross-Tenant Azure Lighthouse Delegated Activity",
        "review_priority": "high",
        "telemetry_sources": ["AzureActivity", "AuditLogs"],
        "observable_operations": [
            "Microsoft.ManagedServices/registrationAssignments/write",
            "Cross-tenant delegated ARM activity",
        ],
        "correlation_keys": ["Caller", "Authorization", "SubscriptionId", "TenantId"],
        "benign_confounders": ["Authorized Managed Security Service Provider (MSSP) operations"],
        "coverage_caveats": ["Cross-tenant caller tenant ID appears in AzureActivity Authorization/Claims."],
        "sentinel_table": "AzureActivity",
        "splunk_sourcetype": "mscs:azure:audit",
        "azure_surface": "AzureActivity",
    },
    "lighthouse_uami_grant": {
        "signal_name": "Lighthouse Delegated Managed Identity Role Grant",
        "review_priority": "high",
        "telemetry_sources": ["AzureActivity"],
        "observable_operations": ["Microsoft.Authorization/roleAssignments/write"],
        "correlation_keys": ["Caller", "SubscriptionId", "ResourceId", "CorrelationId"],
        "benign_confounders": ["Approved MSSP onboarding role assignments"],
        "coverage_caveats": ["Inspect cross-tenant actor claims on roleAssignment writes."],
        "sentinel_table": "AzureActivity",
        "splunk_sourcetype": "mscs:azure:audit",
        "azure_surface": "AzureActivity",
    },
    "target_permission": {
        "signal_name": "Target Control or Data-Plane Resource Access",
        "review_priority": "medium",
        "telemetry_sources": ["AzureActivity", "AzureDiagnostics", "StorageBlobLogs"],
        "observable_operations": ["SecretGet", "GetBlob", "Control-plane resource action"],
        "correlation_keys": ["Caller", "CallerIpAddress", "ResourceId", "AccountName"],
        "benign_confounders": ["Normal application data reads and scheduled backups"],
        "coverage_caveats": ["StorageBlobLogs and Key Vault AuditEvent require explicit diagnostic settings."],
        "sentinel_table": "StorageBlobLogs",
        "splunk_sourcetype": "mscs:storage:blob",
        "azure_surface": "AzureActivity / StorageBlobLogs / KeyVault",
    },
    "delegates_to": {
        "signal_name": "Identity Delegation or Impersonation Grant Activity",
        "review_priority": "high",
        "telemetry_sources": ["AuditLogs", "SigninLogs"],
        "observable_operations": ["Delegated permission grant", "Assume/impersonate identity"],
        "correlation_keys": ["InitiatedBy", "TargetResources", "CorrelationId"],
        "benign_confounders": ["Approved service account delegation"],
        "coverage_caveats": ["Normalized graph edge; verify exact provider audit schema."],
        "sentinel_table": "AuditLogs",
        "splunk_sourcetype": "azure:aad:audit",
        "azure_surface": "EntraAudit",
    },
    "member_of": {
        "signal_name": "Privileged Group Membership Change or Inherited Access",
        "review_priority": "medium",
        "telemetry_sources": ["AuditLogs"],
        "observable_operations": ["Add member to group", "Add eligible member to group"],
        "correlation_keys": ["InitiatedBy", "TargetResources", "CorrelationId"],
        "benign_confounders": ["Normal IAM joiner/mover group provisioning"],
        "coverage_caveats": ["Group membership alone shows static path; check recent group additions."],
        "sentinel_table": "AuditLogs",
        "splunk_sourcetype": "azure:aad:audit",
        "azure_surface": "EntraAudit",
    },
    "can_impersonate": {
        "signal_name": "Identity Impersonation or Token Exchange Activity",
        "review_priority": "high",
        "telemetry_sources": ["SigninLogs", "AADServicePrincipalSignInLogs", "AuditLogs"],
        "observable_operations": ["Token exchange", "On-Behalf-Of assertion", "Service principal sign-in"],
        "correlation_keys": ["UserId", "ServicePrincipalId", "AppId", "IPAddress", "CorrelationId"],
        "benign_confounders": ["Authorized OBO middleware calls"],
        "coverage_caveats": ["Requires sign-in and audit correlation for actor vs target principal."],
        "sentinel_table": "SigninLogs",
        "splunk_sourcetype": "azure:aad:signin",
        "azure_surface": "EntraSignIns",
    },
    "permission_to_act": {
        "signal_name": "Privileged Control or Action Execution on Target Asset",
        "review_priority": "medium",
        "telemetry_sources": ["AzureActivity", "CloudAppEvents"],
        "observable_operations": ["Control or modify operation on target resource"],
        "correlation_keys": ["Caller", "AccountObjectId", "ObjectId", "ResourceId"],
        "benign_confounders": ["Authorized administration and scheduled jobs"],
        "coverage_caveats": ["Generic graph edge; refine target table from exact asset type."],
        "sentinel_table": "AzureActivity",
        "splunk_sourcetype": "mscs:azure:audit",
        "azure_surface": "AzureActivity",
    },
    "accesses_data": {
        "signal_name": "Data-Plane Access to Sensitive Store",
        "review_priority": "high",
        "telemetry_sources": ["AzureDiagnostics", "StorageBlobLogs", "CloudAppEvents"],
        "observable_operations": ["Read/list/export data objects"],
        "correlation_keys": ["AccountObjectId", "CallerIpAddress", "ObjectId", "ResourceId"],
        "benign_confounders": ["ETL jobs, backups, authorized analytical queries"],
        "coverage_caveats": ["Data-plane logging is often off by default and must be verified."],
        "sentinel_table": "StorageBlobLogs",
        "splunk_sourcetype": "mscs:storage:blob",
        "azure_surface": "StorageBlobLogs / KeyVault",
    },
    "reachable_from": {
        "signal_name": "Network Reachability or Lateral Remote Service Connection",
        "review_priority": "medium",
        "telemetry_sources": ["DeviceNetworkEvents", "AzureNetworkAnalytics_CL"],
        "observable_operations": ["Inbound/lateral connection across segmented boundary"],
        "correlation_keys": ["SourceIP", "DestinationIP", "DestinationPort", "DeviceId"],
        "benign_confounders": ["Monitoring scanners, jump hosts, approved management traffic"],
        "coverage_caveats": ["Network reachability alone does not establish authentication success."],
        "sentinel_table": "DeviceNetworkEvents",
        "splunk_sourcetype": "XmlWinEventLog:Security",
        "azure_surface": "AzureNetworkAnalytics / MDE",
    },
}


def _render_queries(
    rule: str,
    spec: dict[str, Any],
    entities: list[str],
    *,
    platforms: tuple[str, ...],
    tenant: str | None,
    workspace_id: str,
    time_window_hours: int,
    root_query: str | None,
) -> dict[str, Any]:
    queries: dict[str, Any] = {}
    safe_ws = _safe_literal(workspace_id, 128) or "<WORKSPACE_ID>"
    safe_tenant = _safe_literal(tenant or "<TENANT_ID>", 128)
    hours = max(1, min(int(time_window_hours), 720))
    target_literals = _kql_list(entities)
    ops_literals = _kql_list(spec["observable_operations"])
    root_lit = _safe_literal(root_query or (entities[0] if entities else "<IDENTITY>"))
    actor_and_targets = _kql_list(([root_lit] if root_lit else []) + entities)
    tenant_clause = f'| where AADTenantId == "{safe_tenant}"\n' if tenant and safe_tenant != "<TENANT_ID>" else ""

    if "sentinel" in platforms:
        table = spec["sentinel_table"]
        if table == "AzureActivity":
            kql = (
                f"// Defensive hunting template ({rule}) — verify workspace scope before execution\n"
                f"let lookback = {hours}h;\n"
                f"AzureActivity\n"
                f"| where TimeGenerated >= ago(lookback)\n"
                f"| where OperationNameValue in~ ({ops_literals})\n"
                f"| where _ResourceId in~ ({target_literals}) or Caller =~ \"{root_lit}\"\n"
                f"| project TimeGenerated, Caller, CallerIpAddress, OperationNameValue, ActivityStatusValue, _ResourceId, CorrelationId\n"
                f"| take 100"
            )
        elif table == "AuditLogs":
            kql = (
                f"// Defensive hunting template ({rule}) — identity/target-scoped read-only query\n"
                f"let lookback = {hours}h;\n"
                f"let actors = dynamic([{actor_and_targets}]);\n"
                f"AuditLogs\n"
                f"| where TimeGenerated >= ago(lookback)\n"
                f"{tenant_clause}"
                f"| where OperationName in~ ({ops_literals})\n"
                f"| where tostring(InitiatedBy) has_any (actors) or tostring(TargetResources) has_any (actors)\n"
                f"| project TimeGenerated, CorrelationId, OperationName, InitiatedBy, TargetResources, Result\n"
                f"| take 100"
            )
        elif table == "SigninLogs":
            kql = (
                f"// Defensive hunting template ({rule}) — identity/target-scoped read-only query\n"
                f"let lookback = {hours}h;\n"
                f"let actors = dynamic([{actor_and_targets}]);\n"
                f"SigninLogs\n"
                f"| where TimeGenerated >= ago(lookback)\n"
                f"{tenant_clause}"
                f"| where UserPrincipalName has_any (actors) or UserId has_any (actors) or AppId has_any (actors) or ResourceDisplayName has_any (actors)\n"
                f"| project TimeGenerated, CorrelationId, UserPrincipalName, UserId, AppId, ResourceDisplayName, IPAddress, ResultType\n"
                f"| take 100"
            )
        elif table == "AADServicePrincipalSignInLogs":
            kql = (
                f"// Defensive hunting template ({rule}) — identity/target-scoped read-only query\n"
                f"let lookback = {hours}h;\n"
                f"let actors = dynamic([{actor_and_targets}]);\n"
                f"AADServicePrincipalSignInLogs\n"
                f"| where TimeGenerated >= ago(lookback)\n"
                f"{tenant_clause}"
                f"| where ServicePrincipalId has_any (actors) or ServicePrincipalName has_any (actors) or AppId has_any (actors) or ResourceDisplayName has_any (actors)\n"
                f"| project TimeGenerated, CorrelationId, ServicePrincipalId, ServicePrincipalName, AppId, ResourceDisplayName, IPAddress, ResultType\n"
                f"| take 100"
            )
        else:
            kql = (
                f"// Defensive hunting template ({rule})\n"
                f"let lookback = {hours}h;\n"
                f"{table}\n"
                f"| where TimeGenerated >= ago(lookback)\n"
                f"| where * has_any ({actor_and_targets})\n"
                f"| take 100"
            )
        queries["sentinel"] = {
            "language": "KQL",
            "status": "ready_offline_template",
            "workspace_id": safe_ws,
            "table": table,
            "query": kql,
        }

    if "splunk" in platforms:
        st = spec["splunk_sourcetype"]
        ops_spl = _spl_or("action", spec["observable_operations"])
        ent_spl = _spl_or("resource_id", entities)
        spl = (
            f'search sourcetype="{st}" earliest=-{hours}h latest=now '
            f'({ops_spl} OR user="{root_lit}" OR {ent_spl}) '
            f"| stats count min(_time) as first_seen max(_time) as last_seen by src_ip, user, action, resource_id "
            f"| head 100"
        )
        queries["splunk"] = {
            "language": "SPL",
            "status": "ready_offline_template",
            "sourcetype": st,
            "query": spl,
        }

    if "azure" in platforms:
        queries["azure"] = {
            "language": "AzureMonitor_ReadOnly",
            "status": "ready_offline_template",
            "surface": spec["azure_surface"],
            "query": (
                f"Read-only audit filter ({spec['azure_surface']}): "
                f"tenant={safe_tenant}, lookback={hours}h, actor={root_lit}, "
                f"operations={', '.join(spec['observable_operations'])}, targets={', '.join(entities[:5])}"
            ),
        }

    if "wiz" in platforms:
        queries["wiz"] = {
            "language": "wiz_query_intent",
            "status": "blocked_pending_docs",
            "intent": {
                "schema_version": "attackpath.query_intent/v1",
                "start_selector": root_lit,
                "target_selector": _safe_literal(entities[0] if entities else "<TARGET>"),
                "relationships": ["[DOCUMENTED_WIZ_RELATIONSHIP_TYPES]"],
                "scope_filters": [safe_tenant],
                "projected_fields": ["[DOCUMENTED_WIZ_FIELDS]"],
                "documentation_profile_id": "[PENDING_WIZ_DOCS]",
                "operation_profile_id": "[PENDING_WIZ_DOCS]",
                "api_operation": "[PENDING_WIZ_DOCS]",
                "pagination": "[PENDING_WIZ_DOCS]",
                "authentication": "[PENDING_WIZ_DOCS]",
                "render_status": "blocked_pending_docs",
            },
        }

    return queries


def _extract_step_observations(analysis: dict[str, Any]) -> tuple[str | None, str | None, dict[str, dict[str, Any]]]:
    schema = analysis.get("schema_version")
    buckets: dict[str, dict[str, Any]] = {}
    root_query: str | None = None
    inferred_tenant: str | None = None

    def add_obs(rule: str, resource: str, ev_refs: list[str]):
        if not rule:
            return
        entry = buckets.setdefault(rule, {"entities": set(), "evidence_refs": set()})
        if resource:
            entry["entities"].add(str(resource))
        for ref in ev_refs:
            entry["evidence_refs"].add(str(ref))

    if schema == "attackpath.blast_radius/v1":
        root_id_obj = analysis.get("root_identity", {})
        root_query = root_id_obj.get("query")
        resolved = root_id_obj.get("resolved_principals", [])
        if resolved:
            inferred_tenant = resolved[0].get("tenant")
        for path in analysis.get("paths", []):
            ev = path.get("evidence", [])
            for st in path.get("steps", []):
                add_obs(st.get("rule", ""), st.get("resource", ""), ev)
    elif schema == "attackpath.azure.report/v1":
        for path in analysis.get("paths", []):
            if not root_query:
                root_query = path.get("start", {}).get("id")
                inferred_tenant = path.get("start", {}).get("tenant")
            ev = path.get("evidence", [])
            for st in path.get("steps", []):
                add_obs(st.get("rule", ""), st.get("resource", ""), ev)
    elif schema in ("attackpath.report/v1", "attackpath.report/v2"):
        inferred_tenant = analysis.get("context", {}).get("scope")
        for path in analysis.get("supported_paths", []) + analysis.get("candidate_paths", []):
            ev = path.get("evidence_refs", [])
            for st in path.get("steps", []):
                add_obs(st.get("relation", ""), st.get("to", ""), ev)
    else:
        raise ValueError(f"unsupported analysis schema for indicator derivation: {schema}")

    return root_query, inferred_tenant, buckets


def derive_indicators(
    analysis: dict[str, Any],
    *,
    platforms: tuple[str, ...] | list[str] = SUPPORTED_PLATFORMS,
    tenant: str | None = None,
    workspace_id: str = "<WORKSPACE_ID>",
    time_window_hours: int = 24,
) -> dict[str, Any]:
    """Deterministically derive defensive environment indicators and read-only hunt queries from modeled paths."""
    norm_platforms = tuple(p.strip().lower() for p in platforms if p and p.strip())
    if not norm_platforms or any(p not in SUPPORTED_PLATFORMS for p in norm_platforms):
        raise ValueError(f"unsupported platform in {platforms}; supported={SUPPORTED_PLATFORMS}")

    root_query, inferred_tenant, buckets = _extract_step_observations(analysis)
    eff_tenant = tenant or inferred_tenant
    source_run_id = analysis.get("run_id") or analysis.get("run", {}).get("run_id") or "RUN-UNKNOWN"

    indicators: list[dict[str, Any]] = []
    for rule in sorted(buckets):
        spec = INDICATOR_CATALOG.get(
            rule,
            {
                "signal_name": f"Activity Related to {rule}",
                "review_priority": "medium",
                "telemetry_sources": ["AzureActivity", "AuditLogs"],
                "observable_operations": [rule],
                "correlation_keys": ["PrincipalId", "ResourceId", "CorrelationId"],
                "benign_confounders": ["Approved administrative or automated workflows"],
                "coverage_caveats": ["Generic fallback mapping; confirm exact log source in target environment."],
                "sentinel_table": "AzureActivity",
                "splunk_sourcetype": "mscs:azure:audit",
                "azure_surface": "AzureActivity",
            },
        )
        entities = sorted(buckets[rule]["entities"])
        evidence_refs = sorted(buckets[rule]["evidence_refs"])
        queries = _render_queries(
            rule,
            spec,
            entities,
            platforms=norm_platforms,
            tenant=eff_tenant,
            workspace_id=workspace_id,
            time_window_hours=time_window_hours,
            root_query=root_query,
        )
        ind_id = "IND-" + digest({"rule": rule, "entities": entities, "run_id": source_run_id})[:16]
        indicators.append(
            {
                "indicator_id": ind_id,
                "rule_or_relation": rule,
                "signal_name": spec["signal_name"],
                "review_priority": spec["review_priority"],
                "telemetry_sources": list(spec["telemetry_sources"]),
                "observable_operations": list(spec["observable_operations"]),
                "correlation_keys": list(spec["correlation_keys"]),
                "target_entities": entities,
                "benign_confounders": list(spec["benign_confounders"]),
                "coverage_caveats": list(spec["coverage_caveats"]),
                "evidence_refs": evidence_refs,
                "queries": queries,
            }
        )

    return {
        "schema_version": "attackpath.indicators/v1",
        "source_run_id": source_run_id,
        "source_schema_version": analysis.get("schema_version"),
        "root_identity": root_query,
        "tenant": eff_tenant,
        "analysis_disclaimer": ANALYSIS_DISCLAIMER,
        "platforms_requested": list(norm_platforms),
        "indicator_count": len(indicators),
        "indicators": indicators,
    }


def indicators_markdown(doc: dict[str, Any]) -> str:
    """Render deterministic defensive Markdown for attackpath.indicators/v1."""
    lines = [
        "# Defensive Potential Indicators to Look For",
        "",
        f"> {escape(str(doc['analysis_disclaimer']))}",
        "",
        f"- Source Run ID: `{escape(str(doc['source_run_id']))}`",
        f"- Root identity: `{escape(str(doc.get('root_identity') or 'none'))}`",
        f"- Platforms: `{', '.join(escape(p) for p in doc['platforms_requested'])}`",
        f"- Indicator count: {doc['indicator_count']}",
        "",
    ]
    if not doc["indicators"]:
        lines.append("No path-derived indicators in this model.")
        return "\n".join(lines) + "\n"
    for ind in doc["indicators"]:
        lines += [
            f"## {escape(ind['signal_name'])} (`{escape(ind['indicator_id'])}`)",
            "",
            f"- Rule / relation: `{escape(ind['rule_or_relation'])}`; review priority: `{escape(ind['review_priority'])}`",
            f"- Telemetry sources: {', '.join(escape(s) for s in ind['telemetry_sources'])}",
            f"- Observable operations: {', '.join(escape(o) for o in ind['observable_operations'])}",
            f"- Correlation keys: {', '.join(escape(k) for k in ind['correlation_keys'])}",
            f"- Benign confounders: {'; '.join(escape(c) for c in ind['benign_confounders'])}",
            f"- Coverage caveats: {'; '.join(escape(c) for c in ind['coverage_caveats'])}",
            "",
        ]
        for platform, qobj in sorted(ind["queries"].items()):
            lines.append(f"### {escape(platform)} (`{escape(qobj['status'])}`)")
            if "query" in qobj:
                lines += ["", "```", qobj["query"], "```", ""]
            elif "intent" in qobj:
                lines.append(f"- Blocked query intent: `render_status={escape(qobj['intent']['render_status'])}`")
                lines.append("")
    return "\n".join(lines) + "\n"
