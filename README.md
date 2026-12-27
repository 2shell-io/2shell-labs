# 2shell.io Security Labs

Each directory under `labs/<slug>/` is a self-contained, runnable security example referenced by a blog post in `site/src/content/posts/`.

## Lab Contract

Every lab directory should include:
- `README.md` — Threat scenario, vulnerable vs. hardened configuration, and exact run commands.
- Runnable code/manifests (Terraform, IAM JSON, Dockerfile, Python, etc.).
- Automated verification (`test_*.py`, `check_*.py`, or `Makefile`) that exits `0` when the hardened path passes and non-zero on regressions.

All labs are verified automatically in `.github/workflows/ci-and-review.yml`.
