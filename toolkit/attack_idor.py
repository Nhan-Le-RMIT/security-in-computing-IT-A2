import base64
import datetime
import json

token = (
    "eyJyb2xlIjoiYWRtaW4iLCJ1c2VyX2lkIjoxMH0.ayzGmg.gp_rDxBKb0gN0KVrWx4cC7sp_r4"
)
payload_b64, timestamp_b64, signature_b64 = token.split(".")


def b64url_decode(data: str) -> bytes:
    data += "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode(data)


# 1. Decode the JSON payload
payload = json.loads(b64url_decode(payload_b64).decode("utf-8"))

# 2. Decode the 4-byte big-endian timestamp
ts_bytes = b64url_decode(timestamp_b64)
unix_ts = int.from_bytes(ts_bytes, "big")
created_at = datetime.datetime.fromtimestamp(unix_ts, tz=datetime.UTC)
print(payload.get("role"))
