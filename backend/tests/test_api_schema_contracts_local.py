from pathlib import Path

from tools.check_api_schema_contracts import validate_schema_contract_manifest


def test_local_api_schema_contract_manifest() -> None:
    manifest_path = Path(__file__).resolve().parents[1] / "contracts" / "local_api_schema_contracts.json"
    errors = validate_schema_contract_manifest(manifest_path)
    assert not errors, "\n".join(errors)
