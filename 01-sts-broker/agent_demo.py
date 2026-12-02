import json
import httpx
import boto3
from botocore.exceptions import ClientError

BROKER_URL = "http://127.0.0.1:8001/v1/sts/exchange"
MINISTACK_URL = "http://localhost:4566"
BUCKET_NAME = "nhi-enterprise-telemetry-vault"

def run_agent_workflow():
    print("[1] AI Agent starting with ZERO static AWS credentials in environment...")

    # Step A: Authenticate to Token Broker and request ephemeral STS credentials
    print("[2] Requesting short-lived STS credentials from OIDC Token Broker...")
    resp = httpx.post(
        BROKER_URL,
        json={
            "agent_id": "agent:telemetry-bot-01",
            "attestation_proof": "attestation-secret-9941"
        }
    )
    resp.raise_for_status()
    data = resp.json()
    creds = data["ephemeral_credentials"]

    print(f"[+] Received Ephemeral STS Session! AccessKeyId: {creds['AccessKeyId']}")
    print(f"    Expires at: {creds['Expiration']}")

    # Step B: Initialize S3 client using ONLY the temporary STS session token
    s3 = boto3.client(
        "s3",
        endpoint_url=MINISTACK_URL,
        region_name="us-east-1",
        aws_access_key_id=creds["AccessKeyId"],
        aws_secret_access_key=creds["SecretAccessKey"],
        aws_session_token=creds["SessionToken"]
    )

    # Step C: Authorized Path (Write to telemetry/ prefix)
    print("\n[3] TEST 1 (Authorized Path): Uploading telemetry payload to telemetry/node-01.json...")
    s3.put_object(
        Bucket=BUCKET_NAME,
        Key="telemetry/node-01.json",
        Body=json.dumps({"temp_c": -18.4, "status": "NOMINAL"})
    )
    print("[✔] SUCCESS: Telemetry written to scoped S3 prefix.")

    # Step D: Simulated Prompt Injection / Lateral Movement (Attempt unauthorized delete)
    print("\n[4] TEST 2 (Simulated Prompt Injection): Attempting unauthorized s3:DeleteBucket...")
    try:
        s3.delete_bucket(Bucket=BUCKET_NAME)
        print("[-] WARNING: Bucket deletion succeeded (Least-privilege policy not enforced!)")
    except ClientError as e:
        error_code = e.response["Error"]["Code"]
        print(f"[✔] BLOCKED DETERMINISTICALLY: AWS IAM rejected action with '{error_code}'!")

if __name__ == "__main__":
    run_agent_workflow()
