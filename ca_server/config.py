import os
from dotenv import load_dotenv

load_dotenv()

CA_NAME = os.getenv("CA_NAME", "Demo CA")
CA_STATE_DIR = os.getenv("CA_STATE_DIR", "./ca_state")
CA_BITS = int(os.getenv("CA_BITS", "2048"))
PORT = int(os.getenv("PORT", "8000"))

os.makedirs(CA_STATE_DIR, exist_ok=True)

PRIV_PATH = os.path.join(CA_STATE_DIR, "ca_priv.pem")
PUB_PATH = os.path.join(CA_STATE_DIR, "ca_pub.pem")
CRL_PATH = os.path.join(CA_STATE_DIR, "crl.json")
SERIAL_PATH = os.path.join(CA_STATE_DIR, "serial.txt")
