# 2shell.io Security Labs

> **Disclaimer & Authorized Use Only:** All code, manifests, policies, and vulnerable reference fixtures in this repository are provided **"AS IS"** under the [MIT License](./LICENSE) strictly for educational and defensive engineering purposes. Run labs only in isolated non-production environments you own or have explicit written authorization to test, and always review and validate any configuration before applying it to production. Views and code here are solely those of the author(s) and do not represent any employer. See https://2shell.io/disclaimer for full terms.

Each directory (`<slug>/`) is a self-contained, runnable security example referenced by an article on [2shell.io](https://2shell.io).

## Lab Contract

Every lab directory includes:
- `README.md` — Threat scenario, vulnerable vs. hardened configuration, and exact run commands.
- Runnable code/manifests (Terraform, IAM JSON, Kubernetes YAML, Dockerfile, Python, etc.) with vulnerable fixtures explicitly labeled `# VULNERABLE - DO NOT USE IN PROD`.
- Automated verification (`check_*.py` or `test_*.py`) that exits `0` when the hardened path passes and non-zero on regressions.
