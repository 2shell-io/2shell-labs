"""
Verification script for seccomp-oci-registry-lab.
Ensures vulnerable and hardened Kubernetes manifests follow v1.38 OCI seccomp specifications.
"""

import json
import re
import subprocess
import sys
from pathlib import Path


def verify_vulnerable_manifest(lab_dir: Path) -> None:
    print("[+] Verifying vulnerable manifest...")
    manifest_path = lab_dir / "manifests" / "vulnerable-pod.yaml"
    if not manifest_path.exists():
        raise AssertionError(f"Vulnerable manifest not found at {manifest_path}")

    content = manifest_path.read_text(encoding="utf-8")
    if "type: OCI" in content:
        raise AssertionError("Vulnerable manifest must not use type: OCI")

    print("  [PASS] Vulnerable manifest correctly verified as unconfined/unrestricted.")


def verify_hardened_manifest(lab_dir: Path) -> None:
    print("[+] Verifying hardened manifest...")
    manifest_path = lab_dir / "manifests" / "hardened-pod.yaml"
    if not manifest_path.exists():
        raise AssertionError(f"Hardened manifest not found at {manifest_path}")

    content = manifest_path.read_text(encoding="utf-8")

    if "type: OCI" not in content:
        raise AssertionError("Hardened manifest must specify 'type: OCI'")

    if "ref:" not in content:
        raise AssertionError("Hardened manifest must specify 'oci.ref'")

    digest_match = re.search(r"ref:\s+['\"]?([^'\"\s]+)['\"]?", content)
    if not digest_match:
        raise AssertionError("Could not parse oci.ref in hardened manifest")

    ref_value = digest_match.group(1)
    if not re.search(r"@sha(256|384|512):[a-fA-F0-9]{64}", ref_value):
        raise AssertionError(
            f"oci.ref '{ref_value}' must be pinned by sha256/sha384/sha512 digest"
        )

    if "/" not in ref_value.split("@")[0]:
        raise AssertionError(
            f"oci.ref '{ref_value}' must specify a registry host prefix (e.g. registry.example.com/...)"
        )

    print("  [PASS] Hardened manifest correctly configures OCI seccompProfile with digest pinning.")


def verify_seccomp_profile(lab_dir: Path) -> None:
    print("[+] Verifying seccomp profile JSON...")
    profile_path = lab_dir / "profiles" / "hardened-seccomp.json"
    if not profile_path.exists():
        raise AssertionError(f"Seccomp profile not found at {profile_path}")

    try:
        profile_data = json.loads(profile_path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError) as err:
        raise AssertionError(f"Invalid JSON in {profile_path}: {err}") from err

    blocked_calls = set()
    for rule in profile_data.get("syscalls", []):
        action = rule.get("action", "")
        if action in ("SCMP_ACT_ERRNO", "SCMP_ACT_KILL", "SCMP_ACT_KILL_PROCESS", "SCMP_ACT_KILL_THREAD"):
            for name in rule.get("names", []):
                blocked_calls.add(name)

    required_blocked = {"chmod", "unshare", "ptrace"}
    missing = required_blocked - blocked_calls
    if missing:
        raise AssertionError(
            f"Seccomp profile must block sensitive syscalls {missing}, found blocked: {sorted(blocked_calls)}"
        )

    print(f"  [PASS] Seccomp profile blocks restricted syscalls: {sorted(blocked_calls)}")


def verify_oras_builder(lab_dir: Path) -> None:
    print("[+] Testing OCI artifact builder script execution...")
    builder_script = lab_dir / "scripts" / "oras_artifact_builder.py"
    if not builder_script.exists():
        raise AssertionError(f"Builder script not found at {builder_script}")

    result = subprocess.run(
        [sys.executable, str(builder_script)],
        check=False,
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        raise AssertionError(f"Artifact builder failed with stderr: {result.stderr}")

    try:
        manifest = json.loads(result.stdout)
    except (json.JSONDecodeError, OSError) as err:
        raise AssertionError(f"Artifact builder produced invalid JSON output: {err}") from err

    config_media_type = manifest.get("config", {}).get("mediaType")
    expected_type = "application/vnd.cncf.seccomp-profile.config.v1+json"
    if config_media_type != expected_type:
        raise AssertionError(
            f"Config mediaType must be '{expected_type}', got '{config_media_type}'"
        )

    print("  [PASS] OCI artifact builder script generates valid OCI manifest with correct mediaType.")


def main() -> None:
    lab_dir = Path(__file__).resolve().parent
    print(f"Starting verification for {lab_dir.name}...")

    try:
        verify_vulnerable_manifest(lab_dir)
        verify_hardened_manifest(lab_dir)
        verify_seccomp_profile(lab_dir)
        verify_oras_builder(lab_dir)
        print("\n[SUCCESS] All checks passed successfully!")
    except AssertionError as err:
        print(f"\n[FAIL] Verification failed: {err}", file=sys.stderr)
        sys.exit(1)
    except (OSError, RuntimeError) as err:
        print(f"\n[ERROR] Unexpected error during verification: {err}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
