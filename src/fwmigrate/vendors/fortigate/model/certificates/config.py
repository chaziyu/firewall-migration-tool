from __future__ import annotations

from pydantic import BaseModel, Field

from .certificate import FGCertificate
from .kerberos import FGKerberosKeytab
from .kmip import FGKMIPServer
from .ssh import FGSSHLocalCredential, FGSSHSetting


class FGCertificateConfig(BaseModel):
    """Own the certificates source collections."""

    kmip_servers: list[FGKMIPServer] = Field(default_factory=list)
    kerberos_keytabs: list[FGKerberosKeytab] = Field(default_factory=list)
    ssh_settings: list[FGSSHSetting] = Field(default_factory=list)
    ssh_local_cas: list[FGSSHLocalCredential] = Field(default_factory=list)
    ssh_local_keys: list[FGSSHLocalCredential] = Field(default_factory=list)
    certificates: list[FGCertificate] = Field(default_factory=list)
