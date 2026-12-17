# AWS Cloud Security Automation

A DevSecOps project for an S3 encryption application, combining security checks, container release controls, AWS deployment configuration, and an attack simulation dashboard.

```mermaid
flowchart LR
    A[Application source] --> B[Tests and security scans]
    B --> C[Container build and registry checks]
    C --> D[Approved release]
    D --> E[AWS deployment]
    F[Attack simulation and monitoring] --> G[Pipeline dashboard]
    C --> G
    E --> G
```

## Project layout

- `application/` — S3 encryption application and tests.
- `pipeline/` and `pipeline_dashboard/` — release controls, security checks, simulations, and dashboard.
- `aws/` — AWS pipeline, IAM, Lambda, and deployment configuration.
- `harbor/` and `monitoring/` — registry and monitoring configuration templates.
- `attack-fixture/` — attack simulation fixture.

## Getting started

This repository is a source snapshot from an existing Ubuntu deployment. Review `START_HERE.txt` and update installation-specific paths and AWS configuration before use. The dashboard launcher requires Python 3 and sudo; Docker and AWS CLI are needed for live pipeline stages:

```bash
./run_all.sh
```

The launcher starts in dry-run mode. Configure credentials separately; environment files and generated Harbor configuration are not included.
