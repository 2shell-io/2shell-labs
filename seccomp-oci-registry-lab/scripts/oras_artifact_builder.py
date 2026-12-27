"""
OCI Seccomp Profile Artifact Builder Simulation.
Generates OCI descriptor and manifest structure for seccomp profiles.
"""

import hashlib
import json
from pathlib import Path


def generate_oci_artifact(profile_path: Path) -> dict:
    if not profile_path.exists():
        raise FileNotFoundError(f"Profile file not found: {profile_path}")

    content = profile_path.read_bytes()
    digest = f"sha256:{hashlib.sha256(content).hexdigest()}"
    size = len(content)

    manifest = {
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "config": {
            "mediaType": "application/vnd.cncf.seccomp-profile.config.v1+json",
            "digest": digest,
            "size": size
        },
        "layers": [
            {
                "mediaType": "application/json",
                "digest": digest,
                "size": size,
                "annotations": {
                    "org.opencontainers.image.title": profile_path.name
                }
            }
        ]
    }
    return manifest


def main() -> None:
    lab_dir = Path(__file__).resolve().parent.parent
    profile_path = lab_dir / "profiles" / "hardened-seccomp.json"
    artifact = generate_oci_artifact(profile_path)
    print(json.dumps(artifact, indent=2))


if __name__ == "__main__":
    main()
