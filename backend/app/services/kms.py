"""KMS provider abstraction for envelope key operations."""

from __future__ import annotations

from dataclasses import dataclass
from functools import lru_cache
from typing import Optional

from app.core.config import (
    ENCRYPTION_KEY_ID,
    KMS_AWS_REGION,
    KMS_KEY_ID,
    KMS_PROVIDER,
    MASTER_ENCRYPTION_KEY,
)
from app.utils.key_wrap import unwrap_data_key, wrap_data_key


class KMSConfigurationError(RuntimeError):
    """Raised when KMS provider settings are invalid."""


@dataclass
class KMSProvider:
    provider_name: str
    key_id: str

    def wrap_data_key(self, data_key: bytes) -> str:
        raise NotImplementedError

    def unwrap_data_key(self, wrapped_data_key: str) -> bytes:
        raise NotImplementedError

    def bootstrap_check(self) -> dict:
        raise NotImplementedError


@dataclass
class LocalKMSProvider(KMSProvider):
    wrapping_key: bytes

    def wrap_data_key(self, data_key: bytes) -> str:
        return wrap_data_key(data_key, self.wrapping_key)

    def unwrap_data_key(self, wrapped_data_key: str) -> bytes:
        return unwrap_data_key(wrapped_data_key, self.wrapping_key)

    def bootstrap_check(self) -> dict:
        return {
            "ready": True,
            "provider": self.provider_name,
            "key_id": self.key_id,
            "details": "Local KMS provider active (development mode)",
        }


@dataclass
class AwsKMSProvider(KMSProvider):
    region_name: str

    def __post_init__(self) -> None:
        try:
            import boto3  # type: ignore
        except ImportError as exc:
            raise KMSConfigurationError(
                "AWS KMS provider selected but boto3 is not installed"
            ) from exc

        self._client = boto3.client("kms", region_name=self.region_name)

    def wrap_data_key(self, data_key: bytes) -> str:
        import base64

        response = self._client.encrypt(KeyId=self.key_id, Plaintext=data_key)
        ciphertext_blob = response["CiphertextBlob"]
        return base64.b64encode(ciphertext_blob).decode("ascii")

    def unwrap_data_key(self, wrapped_data_key: str) -> bytes:
        import base64

        ciphertext_blob = base64.b64decode(wrapped_data_key)
        response = self._client.decrypt(CiphertextBlob=ciphertext_blob)
        return response["Plaintext"]

    def bootstrap_check(self) -> dict:
        response = self._client.describe_key(KeyId=self.key_id)
        metadata = response.get("KeyMetadata", {})
        enabled = bool(metadata.get("Enabled", False))
        if not enabled:
            raise KMSConfigurationError(f"AWS KMS key {self.key_id} is not enabled")

        return {
            "ready": True,
            "provider": self.provider_name,
            "key_id": self.key_id,
            "details": f"AWS KMS key enabled in region {self.region_name}",
            "key_arn": metadata.get("Arn"),
        }


def _create_provider(configured_provider: str, key_id: str) -> KMSProvider:
    provider_name = configured_provider.lower().strip()

    if provider_name == "local":
        return LocalKMSProvider(
            provider_name="local",
            key_id=key_id,
            wrapping_key=MASTER_ENCRYPTION_KEY,
        )

    if provider_name == "aws-kms":
        if not KMS_AWS_REGION:
            raise KMSConfigurationError("KMS_AWS_REGION must be set when using aws-kms provider")
        return AwsKMSProvider(
            provider_name="aws-kms",
            key_id=key_id,
            region_name=KMS_AWS_REGION,
        )

    raise KMSConfigurationError(f"Unsupported KMS provider: {configured_provider}")


@lru_cache(maxsize=8)
def _get_cached_provider(configured_provider: str, key_id: str) -> KMSProvider:
    return _create_provider(configured_provider, key_id)


def get_kms_provider(key_id: Optional[str] = None) -> KMSProvider:
    """Return active KMS provider instance for key wrapping operations."""

    effective_key_id = key_id or KMS_KEY_ID or ENCRYPTION_KEY_ID
    return _get_cached_provider(KMS_PROVIDER, effective_key_id)


def validate_kms_bootstrap(key_id: Optional[str] = None) -> dict:
    """Validate KMS provider configuration and key readiness at startup."""

    provider = get_kms_provider(key_id=key_id)
    return provider.bootstrap_check()
