import json
import os
from dotenv import load_dotenv
from google import genai


load_dotenv()


api_key = os.getenv("GEMINI_API_KEY")
client = genai.Client(api_key=api_key)


def load_plan(path):
    with open(path) as f:
        return json.load(f)


def check_open_ssh(resource):
    if resource["type"] != "aws_security_group":
        return None


    after = resource["change"]["after"]
    if after is None:
        return None


    for rule in after.get("ingress", []):
        if rule.get("from_port") == 22 and "0.0.0.0/0" in rule.get("cidr_blocks", []):
            return {
                "resource": resource["address"],
                "risk": "SSH port 22 open to entire internet (0.0.0.0/0)",
                "severity": "HIGH"
            }
    return None


def check_unprotected_bucket(resource):
    if resource["type"] != "aws_s3_bucket":
        return None


    return {
        "resource": resource["address"],
        "risk": "S3 bucket has no deletion protection configured",
        "severity": "MEDIUM"
    }


def explain_risk(finding):
    prompt = f"""You are a cloud security expert reviewing a Terraform plan.


A risk was detected:
Resource: {finding['resource']}
Risk: {finding['risk']}
Severity: {finding['severity']}


In 2-3 sentences, explain in plain English why this dangerous and what a real-world consequence could be. Be concise and direct, no preamble."""


    response = client.models.generate_content(
        model="gemini-3.6-flash",
        contents=prompt
    )
    return response.text.strip()



def main():
    plan = load_plan("plan.json")
    findings = []


    for resource in plan["resource_changes"]:
        for check in [check_open_ssh, check_unprotected_bucket]:
            result = check(resource)
            if result:
                findings.append(result)


    print(f"\nScanned {len(plan['resource_changes'])} resource(s). Found {len(findings)} risk(s):\n")


    for f in findings:
        print(f"[{f['severity']}] {f['resource']}")
        print(f"  Risk: {f['risk']}")
        print("  Explaining with AI...")
        explanation = explain_risk(f)
        print(f"  -> {explanation}\n")


if __name__ == "__main__":
    main()
