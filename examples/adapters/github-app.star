# A GitHub App: the private key signs a JWT, GitHub gives an installation token
# for it, and the token goes in the Authorization header of the call. The
# installation token ends after one hour, and the gateway keeps it until 5
# minutes before. This is an example to copy to
# policy.d/adapters/github-app.star, not a feature of vakhter.
#
# policy.d/github-app.yaml:
#
#   tools:
#     github-app:
#       hosts: [api.github.com]
#       adapter: github-app
#       secrets:
#         you:
#           reference: op://Gateway/github-app/private-key
#           with:
#             app_id: op://Gateway/github-app/app-id
#             installation_id: op://Gateway/github-app/installation-id
#
# The caller sends its gateway token as it does for any tool with header:
# Authorization, for example "Authorization: Bearer vkt_...".

def find_token(req):
    auth = req.headers.get("authorization")
    if not auth:
        return None
    for prefix in ["Bearer ", "token "]:
        if auth.startswith(prefix):
            return auth[len(prefix):]
    return None

def exchange(secret):
    now_s = now()
    jwt = sign_jwt("RS256", secret.value, {
        "iss": secret.values["app_id"],
        "iat": now_s - 60,  # GitHub allows for clocks that run fast
        "exp": now_s + 9 * 60,
    })
    return {
        "method": "POST",
        "url": "https://api.github.com/app/installations/" + secret.values["installation_id"] + "/access_tokens",
        "headers": {
            "Authorization": "Bearer " + jwt,
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        },
        "json": {},
        "token": "token",
        "expires_at": "expires_at",
    }

def apply(req, secret):
    req.headers["Authorization"] = "Bearer " + secret.token
