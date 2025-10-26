
from flask import Blueprint, jsonify, request
from capkg import decode_cert_pem
from ca_server.services import load_or_create_ca, persist_state, read_json, _lock
from ..config import CRL_PATH

bp_crl = Blueprint("crl_routes", __name__)
CA = load_or_create_ca()

@bp_crl.post("/cert/revoke")
def revoke():
    data = request.get_json(silent=True) or {}
    cert_pem = data.get("certificate_pem")
    if not cert_pem:
        return jsonify({"ok": False, "error": "certificate_pem required"}), 400
    cert = decode_cert_pem(cert_pem)
    serial = cert["tbs"]["serial"]
    with _lock:
        CA.revoke(serial)
        persist_state(CA)
    return jsonify({"ok": True, "revoked_serial": serial})

@bp_crl.get("/crl")
def crl():
    crl = read_json(CRL_PATH, [])
    return jsonify({"ok": True, "crl": crl})
