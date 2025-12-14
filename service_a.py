import requests
import json
import time
import base64

from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives import serialization, hashes

# load private key
with open("service_a_private.pem", "rb") as f:
    private_key = serialization.load_pem_private_key(f.read(), password=None)


def send_request():
    payload = {
        "timestamp": int(time.time())
    }

    body = json.dumps(payload).encode()

    # sign
    signature = private_key.sign(
        body,
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH
        ),
        hashes.SHA256()
    )

    signature_b64 = base64.b64encode(signature).decode()

    headers = {
        "x-public-key-fingerprint": "E7:6C:DB:15:1A:96:E4:77:7E:12:FB:5B:D2:58:C8:FE:CF:B4:C1:AE:B2:CC:DD:94:7E:45:46:17:FA:C4:B0:FA",
        "x-signature": signature_b64
    }
    print(signature_b64)
    r = requests.get("http://127.0.0.1:7000/product/getAll", data=body, headers=headers)
    print(r.status_code, r.text)


send_request()
