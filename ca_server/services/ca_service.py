
import os, json, threading
from typing import Optional
from capkg import CertificateAuthority
from ..config import CA_NAME, CA_BITS, PRIV_PATH, PUB_PATH, CRL_PATH, SERIAL_PATH

_lock = threading.Lock()

def read_text(path: str) -> Optional[str]:
    if not os.path.exists(path): return None
    with open(path, "r", encoding="utf-8") as f:
        return f.read()

def write_text(path: str, text: str) -> None:
    with open(path, "w", encoding="utf-8") as f:
        f.write(text)

def read_json(path: str, default):
    if not os.path.exists(path): return default
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)

def write_json(path: str, obj):
    with open(path, "w", encoding="utf-8") as f:
        json.dump(obj, f, indent=2)

def read_serial() -> int:
    s = read_text(SERIAL_PATH)
    return int(s.strip()) if s and s.strip().isdigit() else 1

def write_serial(v: int) -> None:
    write_text(SERIAL_PATH, str(v))

def load_or_create_ca() -> CertificateAuthority:
    priv = read_text(PRIV_PATH)
    pub  = read_text(PUB_PATH)
    crl_list = read_json(CRL_PATH, [])
    serial = read_serial()
    if priv and pub:
        return CertificateAuthority.from_private_pem(name=CA_NAME, priv_pem=priv, serial=serial, crl=set(crl_list))
    ca = CertificateAuthority.create(name=CA_NAME, bits=CA_BITS)
    write_text(PRIV_PATH, ca.export_private_pem())
    write_text(PUB_PATH,  ca.export_public_pem())
    write_json(CRL_PATH, [])
    write_serial(1)
    return ca

def persist_state(ca: CertificateAuthority):
    write_serial(ca.serial)
    write_json(CRL_PATH, sorted(list(ca.crl)))

# write
