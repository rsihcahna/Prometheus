# SPDX-License-Identifier: AGPL-3.0-only
"""Optional application settings; deliberately absent from frozen policy fields."""

from pydantic import BaseModel, ConfigDict, Field, StrictBool

NATIVE_ACTIVITIES = {
    "subfinder_discovery_v1": "passive_collection",
    "dnsx_records_v1": "low_impact_validation",
    "httpx_metadata_v1": "low_impact_validation",
    "katana_endpoints_v1": "low_impact_validation",
    "gau_history_v1": "passive_collection",
    "wafw00f_observation_v1": "active_validation",
}
NATIVE_CAPABILITIES = frozenset(NATIVE_ACTIVITIES)


class NativeToolSettings(BaseModel):
    """Operator settings only; never part of an AI-generated argument object."""

    model_config = ConfigDict(extra="forbid", frozen=True)
    enabled: StrictBool = False
    executable: str | None = Field(default=None, min_length=1, max_length=4096)
    sha256: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")
    timeout_seconds: int = Field(default=30, strict=True, ge=1, le=120)
    maximum_output_bytes: int = Field(default=1_000_000, strict=True, ge=1024, le=2_000_000)
    container_sha256: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")
    maximum_requests: int = Field(default=5, strict=True, ge=1, le=20)


class NativeHostConfig(BaseModel):
    """Optional local-only engine; never pull images or enable it implicitly."""

    model_config = ConfigDict(extra="forbid", frozen=True)
    enabled: StrictBool = False
    image_id: str | None = Field(default=None, pattern=r"^sha256:[0-9a-f]{64}$")
    docker_executable: str = "docker"
    docker_sha256: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")
    docker_endpoint: str | None = None


class NativeToolsConfig(BaseModel):
    """Six independent optional integrations, all disabled by default."""

    model_config = ConfigDict(extra="forbid", frozen=True)
    host: NativeHostConfig = NativeHostConfig()
    subfinder: NativeToolSettings = NativeToolSettings()
    dnsx: NativeToolSettings = NativeToolSettings()
    httpx: NativeToolSettings = NativeToolSettings()
    katana: NativeToolSettings = NativeToolSettings()
    gau: NativeToolSettings = NativeToolSettings()
    wafw00f: NativeToolSettings = NativeToolSettings()
