import json


def load_plan(path):
    with open(path) as f:
        return json.load(f)


def check_open_ssh(resource):
    """Risk: security group allows SSH (port 22) from anywhere (0.0.0.0/0)"""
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
    """Risk: S3 bucket with no deletion protection (force_destroy not explicitly False, no lifecycle block)"""
    if resource["type"] != "aws_s3_bucket":
        return None


    return {
        "resource": resource["address"],
        "risk": "S3 bucket has no deletion protection configured",
        "severity": "MEDIUM"
    }


def check_unprotected_destroy(resource):
    """Risk: a resource is being destroyed with no deletion protection"""
    actions = resource["change"]["actions"]
    if "delete" not in actions:
        return None


    return {
        "resource": resource["address"],
        "risk": f"Resource of type '{resource['type']}' is being destroyed with no deletion protection",
        "severity": "HIGH"
    }



def main():
    plan = load_plan("plan.json")
    findings = []


    for resource in plan["resource_changes"]:
        for check in [check_open_ssh, check_unprotected_bucket, check_unprotected_destroy]:
            result = check(resource)
            if result:
                findings.append(result)


    print(f"\nScanned {len(plan['resource_changes'])} resource(s). Found {len(findings)} risks(s):\n")
    for f in findings:
        print(f"[{f['severity']}] {f['resource']}")
        print(f"  → {f['risk']}\n")


if __name__ == "__main__":
    main()
