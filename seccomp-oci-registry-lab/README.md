# Enforcing Pod Security: Pulling Seccomp Profiles from OCI Registries in Kubernetes v1.38

## Threat & Security Context
In multi-tenant Kubernetes clusters, system call filtering (seccomp) is a critical layer of container security. Historically, `Localhost` seccomp profiles required node administrators to pre-distribute JSON profile files across all nodes (via DaemonSets, node image baking, or specialized operators). This pattern creates configuration drift, missing file errors, and deployment synchronization failures.

Kubernetes v1.38 introduces alpha support (`SecurityProfileOCI` feature gate) to distribute seccomp profiles directly as OCI artifacts stored in standard container registries alongside application images.

## Vulnerable vs. Hardened Configuration

### Vulnerable Pattern (`manifests/vulnerable-pod.yaml`)
The vulnerable workload runs unconfined or without explicit seccomp rules. A compromise inside the container allows unrestricted syscall execution (`chmod`, `ptrace`, `unshare`), escalating container escape risks.

```yaml
securityContext:
  seccompProfile:
    type: Unconfined
```

### Hardened Pattern (`manifests/hardened-pod.yaml`)
The hardened workload pulls its seccomp profile directly from an OCI registry using `type: OCI` and pins the profile by cryptographic digest (`sha256:...`).

```yaml
securityContext:
  seccompProfile:
    type: OCI
    oci:
      ref: registry.example.com/security/profiles/hardened-app@sha256:9b9d6cb98e5c58448c341628db6b20e7c4866abc53fbd5e1f5a938739b26fbe6
```

### Publishing OCI Seccomp Artifacts
Seccomp profiles pushed to OCI registries must use the specific media type config:
`application/vnd.cncf.seccomp-profile.config.v1+json`

ORAS CLI example:
```bash
oras push --image-spec v1.0 registry.example.com/security/profiles/hardened-app:v1 \
  --config /dev/null:application/vnd.cncf.seccomp-profile.config.v1+json \
  profiles/hardened-seccomp.json:application/json
```

## Verification
Run the lab verification script to validate manifests and OCI descriptor packaging:
```bash
python3 labs/seccomp-oci-registry-lab/check_lab.py
```

## Reference Documentation
- [Kubernetes v1.38: Seccomp profiles from OCI registries (alpha)](https://kubernetes.io/blog/2026/12/22/kubernetes-v1-38-seccomp-profiles-from-oci-registries-alpha/)