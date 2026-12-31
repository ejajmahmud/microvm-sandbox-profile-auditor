# MicroVM Sandbox Profile Auditor ⚡

<p align="center">
  <img src="assets/architecture.svg" alt="MicroVM Sandbox Profile Auditor Architecture" width="100%">
</p>

<p align="center">
  <a href="https://github.com/ejajmahmud/microvm-sandbox-profile-auditor/releases"><img src="https://img.shields.io/github/v/release/ejajmahmud/microvm-sandbox-profile-auditor?color=blue&label=version" alt="GitHub release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue.svg" alt="License: MIT"></a>
  <a href="https://www.python.org/"><img src="https://img.shields.io/badge/python-3.9+-3776AB.svg?style=flat&logo=python&logoColor=white" alt="Python 3.9+"></a>
  <a href="https://github.com/ejajmahmud/microvm-sandbox-profile-auditor/actions"><img src="https://img.shields.io/badge/tests-passing-brightgreen.svg" alt="Tests"></a>
</p>

**MicroVM Sandbox Profile Auditor** is a production-ready developer tool and connector: Audits ephemeral microVM and container sandbox manifests for seccomp allowlists, read-only rootfs, egress CIDRs, cgroup caps, and short-lived JWT TTLs before agent execution.

---

## 🚀 Problem Statement

Ephemeral coding agent sandboxes misconfigured with unconfined seccomp profiles, writable root filesystems, wide egress CIDRs, unbounded PIDs, or long-lived tokens allow container escapes and lateral movement.

---

## ⚡ Architecture Flow

```mermaid
flowchart LR
    Man["Sandbox Manifest JSON"] --> Sec["Seccomp Policy Check"]
    Man --> FS["Rootfs & Mount Guard"]
    Man --> Net["Egress CIDR Verifier"]
    Man --> Res["Cgroups & JWT TTL Audit"]
    Sec --> Rep["SandboxAuditReport"]
    FS --> Rep
    Net --> Rep
    Res --> Rep
```

---

## 📊 Performance Benchmarks

| Metric | Default Container | Static Flag Check | MicroVM Profile Auditor | Improvement |
|---|---|---|---|---|
| Escape Surface | Unconfined seccomp allowed | Checks root flag only | 12+ dangerous syscalls + mounts | **Zero unsafe capabilities** |
| SSRF / Metadata Risk | Open egress permitted | String check on * | `ipaddress` overlap vs RFC1918/IMDS | **Blocks metadata & 0/0** |
| Fork-Bomb / Token TTL | Unbounded PIDs & 24h JWT | Memory limit only | PIDs/CPU/Mem + TTL + secret scan | **Bounded ephemeral blast** |

---

## 🛠️ Installation & Quickstart

```bash
pip install microvm_sandbox_profile_auditor
```

### Python API

```python
from microvm_sandbox_profile_auditor import audit_sandbox_profile

profile = {
    "runtime": "firecracker",
    "seccomp": {"mode": "allowlist", "allowed_syscalls": ["read", "write", "exit_group"]},
    "filesystem": {"read_only_rootfs": True, "mounts": [{"path": "/workspace", "mode": "rw", "options": ["nosuid", "nodev"]}]},
    "network": {"egress_mode": "allowlist", "egress_cidrs": ["151.101.1.69/32"]},
    "cgroups": {"memory_mb": 1024, "vcpus": 2, "pids_limit": 128, "timeout_seconds": 300},
    "credentials": {"jwt_ttl_seconds": 300, "env": {"RUNNER_MODE": "ephemeral"}},
}
report = audit_sandbox_profile(profile)
print(report.compliant, report.security_score)
```

### CLI Usage

```bash
microvm-sandbox-profile-auditor --help
```

---

## 📄 License

MIT License © 2026 Ejaj Mahmud
