"""Read-only connector adapters for COPS evidence acquisition."""

from .m365 import GraphCollection
from .microsoft import GraphUsers, ResourceGraph
from .sentinel import SentinelLogAnalyticsAdapter
from .splunk import SplunkHttpsTransport, SplunkSearchAdapter, validate_splunk_origin
from .wiz_mcp import (
    READ_ONLY_TOOLS,
    WizMcpAdapter,
    WizMcpClient,
    WizMcpConfig,
    load_wiz_mcp_config,
    normalize_wiz_mcp_result,
    validate_read_only_tool,
)

__all__ = [
    "GraphCollection",
    "GraphUsers",
    "READ_ONLY_TOOLS",
    "ResourceGraph",
    "SentinelLogAnalyticsAdapter",
    "SplunkHttpsTransport",
    "SplunkSearchAdapter",
    "WizMcpAdapter",
    "WizMcpClient",
    "WizMcpConfig",
    "load_wiz_mcp_config",
    "normalize_wiz_mcp_result",
    "validate_read_only_tool",
    "validate_splunk_origin",
]
