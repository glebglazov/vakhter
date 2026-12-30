# An App Store Connect API key: the .p8 key signs a JWT for each call, and the
# JWT goes in the Authorization header. Apple takes one that is good for at
# most 20 minutes. This one is good for 2, so a copy of it is worth little.
# This is an example to copy to policy.d/adapters/app-store-connect.star, not a
# feature of vakhter.
#
# policy.d/app-store-connect.yaml:
#
#   tools:
#     app-store-connect:
#       hosts: [api.appstoreconnect.apple.com]
#       adapter: app-store-connect
#       secrets:
#         team:
#           reference: op://Gateway/app-store-connect/private-key
#           with:
#             key_id: op://Gateway/app-store-connect/key-id
#             issuer_id: op://Gateway/app-store-connect/issuer-id
#
# It needs a team key, because a key of one person has no issuer ID. Give the
# grant the mark "command", so that each upload asks.
#
# The caller sends its gateway token in one of two forms. A program that takes
# any token sends "Authorization: Bearer vkt_...". The asc command takes only a
# text that looks like a JWT, so its caller makes one that nobody signed, with
# the gateway token in the claim "gateway_token":
#
#   {"alg": "ES256", "typ": "JWT", "kid": "vakhter"}
#   {"exp": <a time that has not come>, "gateway_token": "vkt_..."}
#
# Set it in ASC_BEARER_TOKEN, with any text as its signature.

def find_token(req):
    auth = req.headers.get("authorization")
    if not auth or not auth.startswith("Bearer "):
        return None
    word = auth[len("Bearer "):]
    parts = word.split(".")
    if len(parts) != 3:
        return word
    return json.decode(str(base64.url_decode(parts[1]))).get("gateway_token")

def apply(req, secret):
    t = now()
    jwt = sign_jwt("ES256", secret.value, {
        "iss": secret.values["issuer_id"],
        "iat": t,
        "exp": t + 120,
        "aud": "appstoreconnect-v1",
    }, headers={"kid": secret.values["key_id"]})
    # vakhter takes each value that a script writes out of the answer. The first
    # line is for the JWT alone, so that no answer brings it to the caller.
    req.headers["Authorization"] = jwt
    req.headers["Authorization"] = "Bearer " + jwt
