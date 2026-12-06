# An API that wants every call signed: the query holds a timestamp and a
# signature, which is the hex HMAC-SHA256 of the other query parameters, and a
# header holds the ID of the key. This is an example to copy to
# policy.d/adapters/hmac-query.star, not a feature of vakhter.
#
# policy.d/exchange.yaml:
#
#   tools:
#     exchange:
#       hosts: [api.exchange.example]
#       adapter: hmac-query
#       secrets:
#         you:
#           reference: op://Gateway/exchange/secret
#           with: {key_id: op://Gateway/exchange/key-id}
#
# The caller sends its gateway token in the query parameter "gw":
#   https://api.exchange.example/v1/orders?gw=vkt_...%23you&symbol=BTC

def find_token(req):
    return req.query.get("gw")

def apply(req, secret):
    req.query.delete("gw")
    req.query.set("timestamp", str(now() * 1000), public=True)  # not a secret: answers may echo it
    signature = hex(hmac_sha256(secret.value, req.query.encode()))
    req.query.set("signature", signature)
    req.headers["X-Api-Key"] = secret.values["key_id"]
