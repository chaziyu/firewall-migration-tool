from __future__ import annotations

from ..common.base import FGScopedSourceModel


class FGSSHSetting(FGScopedSourceModel):
    vdom: str = "root"
    caname: str | None = None
    untrusted_caname: str | None = None
    host_trusted_checking: str | None = None
    hostkey_dsa1024: str | None = None
    hostkey_ecdsa256: str | None = None
    hostkey_ecdsa384: str | None = None
    hostkey_ecdsa521: str | None = None
    hostkey_ed25519: str | None = None
    hostkey_rsa2048: str | None = None


class FGSSHLocalCredential(FGScopedSourceModel):
    name: str
    source: str | None = None
    private_key_configured: bool = False
    password_configured: bool = False
    public_key_configured: bool = False
