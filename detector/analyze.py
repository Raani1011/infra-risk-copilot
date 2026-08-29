import json
import os
import time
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
                "risk": "SSH port 22 open to the entire internet (0.0.0.0/0)",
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


def check_unprotected_destroy(resource):
    actions = resource["change"]["actions"]
    if "delete" not in actions:
        return None


    return {
        "resource": resource["address"],
        "risk": f"Resource of type '{resource['type']}' is being destroyed with no deletion protection",
        "severity": "HIGH"
    }


def explain_risk(finding):
    prompt = f"""You are a cloud security expert reviewing a Terraform plan.

A risk was detected:
Resource: {finding['resource']}
Risk: {finding['risk']}
Severity: {finding['severity']}


In 2-3 sentences, explain in plain English why this is dangerous and what a real-world consequence could be. Be concise and direct, no preamble."""


    for attempt in range(3):
        try:
            response = client.models.generate_content(
                model="gemini-3.6-flash",
                contents=prompt
            )
            return response.text.strip()
        except Exception as e:
            if attempt < 2:
                time.sleep(3)
            else:
                return f"AI explanation unavailable after 3 attempts ({e})"


def severity_emoji(severity):
    return {"HIGH": "🔴", "MEDIUM": "🟡", "LOW": "🟢"}.get(severity, "⚪")


def main():
    plan = load_plan("plan.json")
    findings = []


    for resource in plan["resource_changes"]:
        for check in [check_open_ssh, check_unprotected_bucket, check_unprotected_destroy]:
            result = check(resource)
            if result:
                findings.append(result)


    if not findings:
        print("## Infra Risk Copilot Report\n")
        print("No risks detected in this Terraform plan.")
        return


    print("## Infra Risk Copilot Report\n")
    print(f"Scanned {len(plan['resource_changes'])} resource(s). Found **{len(findings)}** risk(s).\n")
    print("---\n")


    for f in findings:
        emoji = severity_emoji(f["severity"])
        print(f"### {emoji} [{f['severity']}] `{f['resource']}`\n")
        print(f"**Risk:** {f['risk']}\n")
        explanation = explain_risk(f)
        print(f"**Why it matters:** {explanation}\n")
        print("---\n")


if __name__ == "__main__":
    main()
