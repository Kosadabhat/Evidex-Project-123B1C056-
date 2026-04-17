from pathlib import Path

from tools.check_permissions_matrix import validate_permissions_manifest


def test_local_permissions_matrix_manifest() -> None:
    manifest_path = Path(__file__).resolve().parents[1] / "contracts" / "local_permissions_matrix.json"
    errors = validate_permissions_manifest(manifest_path)
    assert not errors, "\n".join(errors)
