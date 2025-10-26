
import json, base64, textwrap
from typing import Dict, Any
from Crypto.rsapkg import Rsa

PEM_HEADER = "-----BEGIN EDU CERTIFICATE-----"
PEM_FOOTER = "-----END EDU CERTIFICATE-----"

def canonicalize_tbs(tbs: Dict[str, Any]) -> bytes:
    return json.dumps(tbs, sort_keys=True, separators=(",", ":")).encode("utf-8")

def encode_cert_pem(cert: Dict[str, Any]) -> str:
    data = json.dumps(cert, separators=(",", ":")).encode("utf-8")
    b64 = base64.b64encode(data).decode("ascii")
    body = "\n".join(textwrap.wrap(b64, 64))
    return f"{PEM_HEADER}\n{body}\n{PEM_FOOTER}\n"

def decode_cert_pem(pem: str) -> Dict[str, Any]:
    lines = [ln.strip() for ln in pem.strip().splitlines() if not ln.startswith("-----")]
    data = base64.b64decode("".join(lines))
    return json.loads(data.decode("utf-8"))

def verify_certificate(cert: Dict[str, Any], ca_public_pem: str) -> bool:
    try:
        ctx = Rsa.from_public_pem(ca_public_pem)
        sig = base64.b64decode(cert["signature"]["value"])
        tbs = canonicalize_tbs(cert["tbs"])
        return ctx.verify(tbs, sig, padding="pss")
    except Exception:
        return False
