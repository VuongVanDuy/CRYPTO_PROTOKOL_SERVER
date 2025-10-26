
from flask import Blueprint, request, jsonify
from capkg import decode_cert_pem, verify_certificate
from ca_server.services import load_or_create_ca, persist_state, _lock

bp_cert = Blueprint("cert_routes", __name__)
CA = load_or_create_ca()

@bp_cert.post("/cert/issue")
def issue():
    data = request.get_json(silent=True) or {}
    subject = data.get("subject")
    subject_public_encrypt_pem = data.get("subject_public_encrypt_pem")
    subject_public_sign_pem = data.get("subject_public_sign_pem")
    days = int(data.get("days") or 365)
    if not subject or not subject_public_encrypt_pem or not subject_public_sign_pem:
        return jsonify({"ok": False, "error": "subject, subject_public_encrypt_pem and subject_public_sign_pem require"}), 400

    with _lock:
        cert_pem = CA.issue_certificate(subject, subject_public_encrypt_pem, subject_public_sign_pem, days)
        cert = decode_cert_pem(cert_pem)
        persist_state(CA)
    return jsonify({
        "ok": True,
        "certificate_pem": cert_pem,
        "serial": cert["tbs"]["serial"],
        "subject": cert["tbs"]["subject"],
        "issuer": cert["tbs"]["issuer"]
    })

@bp_cert.post("/cert/verify")
def verify():
    data = request.get_json(silent=True) or {}
    cert_pem = data.get("certificate_pem")
    if not cert_pem:
        return jsonify({"ok": False, "error": "certificate_pem required"}), 400
    try:
        cert = decode_cert_pem(cert_pem)
    except Exception as e:
        return jsonify({"ok": False, "error": str(e)}), 400
    ca_pub = open("ca_state/ca_pub.pem", "r", encoding="utf-8").read()
    ok = verify_certificate(cert, ca_pub)
    return jsonify({"ok": bool(ok)})

@bp_cert.post("/cert/decode")
def decode():
    data = request.get_json(silent=True) or {}
    pem = data.get("certificate_pem")
    if not pem:
        return jsonify({"ok": False, "error": "certificate_pem required"}), 400
    try:
        cert_json = decode_cert_pem(pem)
        return jsonify({"ok": True, "certificate_json": cert_json})
    except Exception as e:
        return jsonify({"ok": False, "error": f"invalid PEM: {e}"}), 400
