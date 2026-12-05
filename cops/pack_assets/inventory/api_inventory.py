"""Count HTTP operations in a saved OpenAPI 3.x or Swagger 2.0 JSON document."""

from collections import Counter

from reader_cli import run

from cops.web_api.importer import ImporterError, import_openapi


def summarize(document):
    paths = document.get("paths")
    if not isinstance(paths, dict):
        raise ValueError("Expected a paths object")
    metadata = {"summary", "description", "parameters", "servers"}
    methods = {"get", "post", "put", "patch", "delete", "head", "options"}
    for item in paths.values():
        if not isinstance(item, dict):
            raise ValueError("Invalid path item")
        for key, operation in item.items():
            if key in metadata or key.startswith("x-"):
                continue
            if key not in methods or not isinstance(operation, dict):
                raise ValueError("Unsupported path item member")
            if not isinstance(operation.get("deprecated", False), bool):
                raise ValueError("Invalid deprecation flag")
    try:
        inventory = import_openapi(document)
    except ImporterError, AttributeError, KeyError, IndexError:
        raise ValueError("Unsupported API document") from None
    return {
        "endpoint_count": len(inventory.endpoints),
        "methods": dict(Counter(endpoint.method for endpoint in inventory.endpoints)),
        "deprecated_operations": sum(endpoint.deprecated for endpoint in inventory.endpoints),
        "unsupported_feature_count": len(inventory.unsupported_features),
    }


if __name__ == "__main__":
    raise SystemExit(run(__doc__, summarize))
