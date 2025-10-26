
from flask import Blueprint, jsonify, Response
from ca_server.services import load_or_create_ca, read_text
from ..config import PUB_PATH

bp_ca = Blueprint("ca_routes", __name__)
CA = load_or_create_ca()

@bp_ca.get("/health")
def health():
    return jsonify({"status": "ok", "name": CA.name})

@bp_ca.get("/ca/public")
def get_ca_public():
    pem = read_text(PUB_PATH)
    if not pem:
        return jsonify({"ok": False, "error": "CA public key not found"}), 404
    return Response(pem, mimetype="text/plain")
