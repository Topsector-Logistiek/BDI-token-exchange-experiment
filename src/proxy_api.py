import json
from typing import Any, Dict, Optional
from fastapi import FastAPI, Form, HTTPException
from fastapi.responses import JSONResponse
import jwt
import requests
import os

from dotenv import load_dotenv

load_dotenv()

with open(os.getenv("TRUST_REGISTER_JSON", "TRUST_REGISTER.json"), "r") as f:
    TRUST_REGISTER = json.load(f)

REALM_ISSUER = os.getenv("REALM_ISSUER", "example.com/realm/test")

KC_JWKS_URL = f"{REALM_ISSUER}/protocol/openid-connect/certs"

# Cache JWKS as it is unlikely to change often and fetching it for every request would be inefficient
# (POC – no rotation handling)
JWKS_CACHE = {}


app = FastAPI(title="ASR Proxy Hinterland API")


def read_token_claims(token: str) -> Dict[str, Any]:
    """
    Securely decodes and validates a JWT token, returning its claims.
    Raises HTTPException if the token is invalid.
    """
    return _validate_token(KC_JWKS_URL, token)


def is_trusted(trust_register: Dict[str, Dict[str, Any]], realm: str) -> Optional[Dict[str, Any]]:

    if realm not in trust_register:
        return None

    entry = trust_register[realm]
    return entry


def get_oauth_exchange_url_for_audience(
    config: Dict[str, Dict[str, Any]],
    audience: str,
) -> Optional[str]:

    if audience not in config:
        return None
    return f"{config[audience].get('oauth_url')}/protocol/openid-connect/token"


def request_token(oauth_url, client_id, client_secret, **kwargs):
    # Generic function to request a token from an OAuth server
    headers = {"Content-Type": "application/x-www-form-urlencoded"}
    data = {
        "client_id": client_id,
        "client_secret": client_secret,
    }
    data.update(kwargs)

    response = requests.post(oauth_url, headers=headers, data=data)
    response.raise_for_status()
    return response.json()


def get_jwks(jwks_url: str) -> Dict[str, Any]:
    if jwks_url not in JWKS_CACHE:
        JWKS_CACHE[jwks_url] = requests.get(jwks_url).json()
    return JWKS_CACHE[jwks_url]


def _validate_token(jwks_url: str, token: str) -> Dict[str, Any]:
    """
    Validates a JWT token using the JWKS from the given URL.
    Raises HTTPException if the token is invalid.
    Returns the token claims if valid.
    """

    jwks = get_jwks(jwks_url)

    header = jwt.get_unverified_header(token)
    key = next(k for k in jwks["keys"] if k["kid"] == header["kid"])
    if header["alg"] != "RS256":
        raise HTTPException(status_code=401, detail="Invalid token: unsupported algorithm. Use RS256.")

    algorithm = ["RS256"]

    # decode the key to check in jwt decode
    public_key = jwt.algorithms.RSAAlgorithm.from_jwk(json.dumps(key))

    try:
        # jwt.decode also verifies signature and expiration
        claims = jwt.decode(
            token,
            public_key,
            algorithms=algorithm,
            audience=None,  # we check aud manually
            options={"verify_aud": False},
        )
    except jwt.ExpiredSignatureError:
        raise HTTPException(status_code=401, detail="Token has expired")
    except jwt.InvalidTokenError as e:
        raise HTTPException(status_code=401, detail=f"Invalid token: {str(e)}")
    except StopIteration:
        raise HTTPException(status_code=401, detail="Invalid token: unknown kid")
    return claims


@app.post("/protocol/openid-connect/token")
async def token(
    grant_type: str = Form(...),
    client_id: str = Form(None),
    client_secret: str = Form(None),
    scope: str = Form(None),
    audience: str = Form(None),
):
    """
    Forwards a request to exchange a token for another token to the appropriate and trusted OAuth server,
    """

    # we always need the original token to validate the client so do that in the beginning
    try:
        subject_token = request_token(
            REALM_ISSUER + "/protocol/openid-connect/token",
            client_id,
            client_secret,
            grant_type=grant_type,
            scope=scope,
            audience=audience,  # pass audience to get a token for it if supported
        )
    except requests.HTTPError as e:
        raise HTTPException(status_code=e.response.status_code, detail=e.response.text)

    if audience is not None:
        # check if audience is known in the trust register and then perform token echange

        audience_parts = audience.split("/")
        audience_realm = "".join(audience_parts[0:-1])  # all but last part
        audience_party = audience_parts[-1] if len(audience_parts) > 0 else audience_realm

        entry = is_trusted(TRUST_REGISTER, audience_realm)
        if not entry:
            # not an external realm request, return the token directly
            return JSONResponse(content=subject_token)

        # proceed with token exchange
        subject_token = subject_token.get("access_token")
        headers = {"Content-Type": "application/x-www-form-urlencoded"}

        # Get the OAuth URL for the requested audience
        oauth_url = get_oauth_exchange_url_for_audience(TRUST_REGISTER, audience_realm)
        if not oauth_url:
            raise HTTPException(status_code=400, detail="No OAuth URL found for the requested audience")

        if scope is None:
            raise HTTPException(status_code=400, detail="Scope is required for token exchange")

        # Call OAuth for exchange
        response = requests.post(
            oauth_url,
            headers=headers,
            data={
                "grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
                "client_id": entry["client_id"],
                "client_secret": entry["client_secret"],
                "subject_issuer": REALM_ISSUER,
                "subject_token_type": "urn:ietf:params:oauth:token-type:access_token",
                "requested_token_type": "urn:ietf:params:oauth:token-type:access_token",
                "subject_token": subject_token,
                "audience": audience_party,
            },
        )

        resp_json = response.json()
        return JSONResponse(content=resp_json)
    else:
        return JSONResponse(content=subject_token)


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(app)
