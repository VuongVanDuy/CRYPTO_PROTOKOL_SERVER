
from __future__ import annotations
import base64, time
from dataclasses import dataclass, field
from typing import Optional, Set
from Crypto.rsapkg import Rsa
from .cert import encode_cert_pem, decode_cert_pem, canonicalize_tbs

@dataclass
class CertificateAuthority:
    name: str
    rsa: Rsa
    serial: int = 1
    crl: Set[int] = field(default_factory=set)

    @staticmethod
    def create(name: str, bits: int = 2048) -> "CertificateAuthority":
        ctx = Rsa.generate(bits=bits)
        return CertificateAuthority(name=name, rsa=ctx, serial=1)

    def export_private_pem(self) -> str:
        return self.rsa.to_private_pem()

    def export_public_pem(self) -> str:
        return self.rsa.to_public_pem()

    @staticmethod
    def from_private_pem(name: str, priv_pem: str, serial: int = 1, crl: Optional[set[int]] = None) -> "CertificateAuthority":
        ctx = Rsa.from_private_pem(priv_pem)
        return CertificateAuthority(name=name, rsa=ctx, serial=serial, crl=set(crl or []))

    def issue_certificate(self, subject_name: str,
                          subject_public_encrypt_pem: str,
                          subject_public_sign_pem: str,
                          days_valid: int = 365) -> str:
        subj_1 = Rsa.from_public_pem(subject_public_encrypt_pem)
        subj_2 = Rsa.from_public_pem(subject_public_sign_pem)
        now = int(time.time())
        not_before = now
        not_after = now + days_valid * 24 * 3600
        serial = self.serial
        self.serial += 1
        tbs = {
            "version": 1,
            "algorithm": "RSA-PSS-SHA256",
            "issuer": self.name,
            "serial": serial,
            "not_before": not_before,
            "not_after": not_after,
            "subject": subject_name,
            "subject_key_encrypt": {"n": subj_1.n, "e": subj_1.e},
            "subject_key_sign": {"n": subj_2.n, "e": subj_2.e}
            # "subject_key": {"n": format(subj.n, "x"), "e": format(subj.e, "x")},
        }
        tbs_bytes = canonicalize_tbs(tbs)
        signature = self.rsa.sign(tbs_bytes, padding="pss")
        cert = {"tbs": tbs, "signature": {"alg": "RSA-PSS-SHA256", "value": base64.b64encode(signature).decode("ascii")}}
        return encode_cert_pem(cert)

    def revoke(self, serial: int) -> None:
        self.crl.add(serial)

    def is_revoked(self, serial: int) -> bool:
        return serial in self.crl

    def verify_certificate(self, cert_pem: str) -> bool:
        cert = decode_cert_pem(cert_pem)
        tbs_bytes = canonicalize_tbs(cert["tbs"])
        sig_b = base64.b64decode(cert["signature"]["value"])
        if not self.rsa.verify(tbs_bytes, sig_b, padding="pss"):
            return False
        now = int(time.time())
        nb = cert["tbs"]["not_before"]
        na = cert["tbs"]["not_after"]
        if not (nb <= now <= na):
            return False
        if self.is_revoked(cert["tbs"]["serial"]):
            return False
        return True
