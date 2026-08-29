# Infra Risk Copilot

AI-powered tool that catches dangerous infrastructure changes in your Terraform plan **before** you apply them.

Built for [DevNetwork API + Cloud + AI Hackathon 2026](https://api-cloud-ai-hackathon-2026.devpost.com/).

## What it does

Infra Risk Copilot scans a `terraform plan` and flags dangerous changes — like a security group open to the entire internet, or a resource about to be destroyed with no deletion protection — before you ever run `apply`. Each flagged risk gets a plain-English, AI-generated explanation of why it's dangerous and what could go wrong in the real world.

It runs automatically as a GitHub Action: open a pull request that changes the Terraform config, and the bot comments directly on the PR with its findings.

## Why this exists

Most Terraform mistakes are caught after the fact — after a bad `apply`, after an outage, after the data is already gone. This tool moves that catch earlier, to the point where a human can actually stop it: the pull request.

One of the detection rules (destroying a resource with no deletion protection) is modeled on a real incident: a `terraform destroy` intended to remove a few scratch resources instead wiped an entire live environment, because nothing had deletion protection configured.

## How it works

    Terraform plan (JSON)
           |
    Detection engine (rule-based)
           |
    Risk found? -> Gemini AI explains why it matters
           |
    Markdown report -> posted as a PR comment

## Current detection rules

- Open SSH access — security group allowing port 22 from 0.0.0.0/0 (HIGH)
- Unprotected S3 bucket — bucket created with no deletion protection (MEDIUM)
- Unprotected destroy — any resource being destroyed with no deletion protection configured (HIGH)

## Tech stack

- Terraform — infrastructure definition and plan generation
- Python — detection engine and AI orchestration
- Google Gemini API — plain-English risk explanations
- GitHub Actions — automated CI trigger on pull requests
- AWS (EC2, S3, DynamoDB) — sample infrastructure being scanned
- AWS IAM (OIDC) — least-privilege, read-only, repo-scoped role for the Action

## Project structure

    infra-risk-copilot/
    ├── sample-infra/              Sample Terraform config being scanned
    ├── detector/
    │   ├── detector.py            Rules-only detection (no AI)
    │   ├── explainer.py           Detection + AI explanation (terminal output)
    │   └── analyze.py             Detection + AI explanation (Markdown output, used by the Action)
    ├── .github/workflows/
    │   └── infra-risk-check.yml   Triggers on PR, posts findings as a comment
    └── trust-policy.json          IAM OIDC trust policy for the GitHub Actions role

## Status

In progress — Day 5 of 9 (DevNetwork Hackathon 2026, deadline Sep 3, 2026)

Core pipeline complete: detection -> AI explanation -> automated PR comment. Next: live PR test, then demo video and final polish.
