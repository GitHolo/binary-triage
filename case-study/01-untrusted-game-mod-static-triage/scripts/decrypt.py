import base64
from Crypto.Cipher import AES
from Crypto.Util.Padding import unpad

key = b"1f96139a02e47ac5"
iv  = b"gfdertfghjkuyrtg"

samples = [
    "gFPEpdfSOe4Q6RQdthIjzWxlXd+PC0oVVPRTWTiBO/g=",
    "g3olZ6vFFSY0fRm6FaNV7oWzAEVvthquLMS7ZC7aGII=",
]

for s in samples:
    raw = base64.b64decode(s)
    pt = unpad(AES.new(key, AES.MODE_CBC, iv).decrypt(raw), 16)
    print(pt.decode("utf-8"))