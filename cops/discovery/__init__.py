"""Offline local evidence analysis APIs."""

from .fingerprinter import infer_service_fingerprint
from .importer import import_masscan_json, import_nmap_xml
from .merger import merge_inventories, merge_two_assets
from .models import (
    AssetType,
    DiscoveredAsset,
    DiscoveryInventory,
    EvidenceProvenance,
    QuarantineReason,
    ReconciliationStatus,
)
from .normalizers import (
    normalize_certificate_record,
    normalize_cloud_export,
    normalize_dns_record,
    normalize_endpoint_record,
    normalize_ip_record,
)
from .reconciler import reconcile_asset, reconcile_inventory

__all__ = [
    "infer_service_fingerprint",
    "import_masscan_json",
    "import_nmap_xml",
    "merge_inventories",
    "merge_two_assets",
    "AssetType",
    "DiscoveredAsset",
    "DiscoveryInventory",
    "EvidenceProvenance",
    "QuarantineReason",
    "ReconciliationStatus",
    "normalize_certificate_record",
    "normalize_cloud_export",
    "normalize_dns_record",
    "normalize_endpoint_record",
    "normalize_ip_record",
    "reconcile_asset",
    "reconcile_inventory",
]
