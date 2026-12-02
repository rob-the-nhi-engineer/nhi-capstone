import time
import jwt
import boto3
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

app = FastAPI(title="NHI Ephemeral OIDC-to-STS Token Broker")

MINISTACK_URL = "http://localhost:4566"
ROLE_ARN = "arn:aws:iam::000000000000:role/ai-agent-telemetry-role"
ISSUER = "https://nhi-broker.local"

with open("keys/oidc_private.pem", "r") as f:
    PRIVATE_KEY = f.read()

# Approved agent registry (In Module 2, SPIRE X.509 attestation replaces this dict)
REGISTERED_AGENTS = {
    "agent:telemetry-bot-01": "attestation-secret-9941"
}

class TokenRequest(BaseModel):
    agent_id: str
    attestation_proof: str

@app.post("/v1/sts/exchange")
def exchange_for_ephemeral_aws_creds(req: TokenRequest):
    # 1. Verify Agent Identity Proof
    expected_proof = REGISTERED_AGENTS.get(req.agent_id)
    if not expected_proof or req.attestation_proof != expected_proof:
        raise HTTPException(status_code=401, detail="Workload attestation failed")

    # 2. Mint Short-Lived OIDC JWT (5-minute lifetime)
    now = int(time.time())
    jwt_payload = {
        "iss": ISSUER,
        "sub": req.agent_id,
        "aud": "sts.amazonaws.com",
        "iat": now,
        "exp": now + 300
    }
    oidc_token = jwt.encode(jwt_payload, PRIVATE_KEY, algorithm="RS256")

    # 3. Trade OIDC JWT with AWS STS for Temporary Credentials (15-min session)
    sts_client = boto3.client(
        "sts",
        endpoint_url=MINISTACK_URL,
        region_name="us-east-1",
        aws_access_key_id="test",
        aws_secret_access_key="test"
    )

    try:
        sts_response = sts_client.assume_role_with_web_identity(
            RoleArn=ROLE_ARN,
            RoleSessionName=f"session-{req.agent_id.replace(':', '-')}",
            WebIdentityToken=oidc_token,
            DurationSeconds=900  # 15 minutes
        )
    except Exception as e:
        raise HTTPException(status_code=403, detail=f"AWS STS rejected federation: {str(e)}")

    creds = sts_response["Credentials"]
    return {
        "status": "FEDERATED_OK",
        "assumed_role": sts_response["AssumedRoleUser"]["Arn"],
        "ephemeral_credentials": {
            "AccessKeyId": creds["AccessKeyId"],
            "SecretAccessKey": creds["SecretAccessKey"],
            "SessionToken": creds["SessionToken"],
            "Expiration": creds["Expiration"].isoformat()
        }
    }
