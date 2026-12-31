"""Core auditors for microVM/container seccomp, rootfs, egress, cgroups, and JWT TTL."""
import ipaddress
import re
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple


DANGEROUS_SYSCALLS = frozenset({
    "ptrace",
    "kexec_load",
    "kexec_file_load",
    "init_module",
    "finit_module",
    "delete_module",
    "bpf",
    "mount",
    "umount2",
    "pivot_root",
    "setns",
    "unshare",
    "reboot",
    "perf_event_open",
    "open_by_handle_at",
    "keyctl",
})

FORBIDDEN_MOUNT_PATHS = frozenset({
    "/",
    "/etc",
    "/proc",
    "/proc/sys",
    "/sys",
    "/dev",
    "/var/run/docker.sock",
    "/run/containerd/containerd.sock",
})

RESTRICTED_NETWORKS = (
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fe80::/10"),
)

SECRET_ENV_KEY_RE = re.compile(r"(?:SECRET|TOKEN|PASSWORD|PRIVATE_KEY|API_KEY|AWS_ACCESS)", re.IGNORECASE)
STATIC_TOKEN_VAL_RE = re.compile(r"^(?:ghp_|sk-|AKIA[0-9A-Z]{16}|xox[baprs]-)")


class SandboxAuditError(ValueError):
    """Raised when a sandbox manifest payload is structurally invalid."""


@dataclass(frozen=True)
class SandboxFinding:
    """Single security finding from a sandbox profile audit."""

    code: str
    severity: str
    section: str
    message: str

    def to_dict(self) -> Dict[str, str]:
        return {
            "code": self.code,
            "severity": self.severity,
            "section": self.section,
            "message": self.message,
        }


@dataclass(frozen=True)
class SandboxAuditReport:
    """Complete audit report for an ephemeral agent sandbox profile."""

    compliant: bool
    runtime: str
    security_score: int
    findings: Tuple[SandboxFinding, ...]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "compliant": self.compliant,
            "runtime": self.runtime,
            "security_score": self.security_score,
            "finding_count": len(self.findings),
            "findings": [f.to_dict() for f in self.findings],
        }


def audit_seccomp(seccomp: Any) -> List[SandboxFinding]:
    """Validate seccomp mode and check for dangerous permitted syscalls."""
    findings: List[SandboxFinding] = []
    if not isinstance(seccomp, dict):
        findings.append(
            SandboxFinding("SECCOMP_MISSING", "critical", "seccomp", "seccomp configuration object is required")
        )
        return findings

    mode = str(seccomp.get("mode", "")).strip().lower()
    if mode in ("disabled", "unconfined", "none", ""):
        findings.append(
            SandboxFinding(
                "SECCOMP_UNCONFINED",
                "critical",
                "seccomp.mode",
                f"seccomp mode '{mode or 'unset'}' leaves kernel syscall surface exposed",
            )
        )
    elif mode != "allowlist":
        findings.append(
            SandboxFinding(
                "SECCOMP_NOT_ALLOWLIST",
                "warning",
                "seccomp.mode",
                f"seccomp mode '{mode}' is weaker than explicit 'allowlist'",
            )
        )

    allowed = {str(s).strip() for s in seccomp.get("allowed_syscalls", []) if str(s).strip()}
    blocked = {str(s).strip() for s in seccomp.get("blocked_syscalls", []) if str(s).strip()}

    dangerous_allowed = sorted(allowed & DANGEROUS_SYSCALLS)
    if dangerous_allowed:
        findings.append(
            SandboxFinding(
                "SECCOMP_DANGEROUS_SYSCALL_ALLOWED",
                "critical",
                "seccomp.allowed_syscalls",
                f"Dangerous syscalls permitted: {dangerous_allowed}",
            )
        )
    if mode == "allowlist" and not allowed:
        findings.append(
            SandboxFinding(
                "SECCOMP_EMPTY_ALLOWLIST",
                "error",
                "seccomp.allowed_syscalls",
                "allowlist mode requires explicit allowed_syscalls entries",
            )
        )
    if mode == "denylist" and not ({"ptrace", "bpf", "mount"} <= blocked):
        findings.append(
            SandboxFinding(
                "SECCOMP_DENYLIST_INCOMPLETE",
                "error",
                "seccomp.blocked_syscalls",
                "denylist mode must explicitly block ptrace, bpf, and mount",
            )
        )
    return findings


def audit_filesystem(fs_cfg: Any) -> List[SandboxFinding]:
    """Ensure read-only rootfs and safe mount options."""
    findings: List[SandboxFinding] = []
    if not isinstance(fs_cfg, dict):
        findings.append(
            SandboxFinding("FILESYSTEM_MISSING", "error", "filesystem", "filesystem configuration object is required")
        )
        return findings

    if fs_cfg.get("read_only_rootfs") is not True:
        findings.append(
            SandboxFinding(
                "ROOTFS_WRITABLE",
                "critical",
                "filesystem.read_only_rootfs",
                "read_only_rootfs must be true to prevent persistent root tampering",
            )
        )

    if fs_cfg.get("privileged") is True:
        findings.append(
            SandboxFinding("CONTAINER_PRIVILEGED", "critical", "filesystem.privileged", "privileged mode is forbidden")
        )

    mounts = fs_cfg.get("mounts", [])
    if not isinstance(mounts, list):
        findings.append(SandboxFinding("MOUNTS_INVALID", "error", "filesystem.mounts", "mounts must be a list"))
        return findings

    for idx, mount in enumerate(mounts):
        if not isinstance(mount, dict):
            continue
        path = str(mount.get("path", "")).strip()
        mode = str(mount.get("mode", "ro")).lower()
        options = {str(o).lower() for o in mount.get("options", [])}
        norm_path = path.rstrip("/") or "/"
        if norm_path in FORBIDDEN_MOUNT_PATHS or norm_path.endswith("docker.sock"):
            findings.append(
                SandboxFinding(
                    "FORBIDDEN_HOST_MOUNT",
                    "critical",
                    f"filesystem.mounts[{idx}]",
                    f"Mount path '{path}' exposes host or container runtime control",
                )
            )
        if mode == "rw" and not ({"nosuid", "nodev"} <= options):
            findings.append(
                SandboxFinding(
                    "WRITABLE_MOUNT_UNHARDENED",
                    "error",
                    f"filesystem.mounts[{idx}]",
                    f"Writable mount '{path}' must specify nosuid and nodev options",
                )
            )
    return findings


def audit_network_egress(net_cfg: Any) -> List[SandboxFinding]:
    """Validate egress mode, CIDR allowlists, and cloud metadata / RFC1918 isolation."""
    findings: List[SandboxFinding] = []
    if not isinstance(net_cfg, dict):
        findings.append(
            SandboxFinding("NETWORK_MISSING", "error", "network", "network configuration object is required")
        )
        return findings

    mode = str(net_cfg.get("egress_mode", "")).strip().lower()
    if mode not in ("deny_all", "allowlist"):
        findings.append(
            SandboxFinding(
                "EGRESS_MODE_OPEN",
                "critical",
                "network.egress_mode",
                f"egress_mode '{mode or 'unset'}' must be 'deny_all' or 'allowlist'",
            )
        )

    cidrs = net_cfg.get("egress_cidrs", [])
    domains = net_cfg.get("allowed_domains", [])
    if mode == "allowlist" and not cidrs and not domains:
        findings.append(
            SandboxFinding(
                "EGRESS_ALLOWLIST_EMPTY",
                "error",
                "network.egress_cidrs",
                "allowlist egress_mode requires explicit egress_cidrs or allowed_domains",
            )
        )

    for cidr in cidrs:
        cidr_str = str(cidr).strip()
        if cidr_str in ("*", "0.0.0.0/0", "::/0"):
            findings.append(
                SandboxFinding(
                    "EGRESS_WILDCARD_CIDR",
                    "critical",
                    "network.egress_cidrs",
                    f"Wildcard egress CIDR '{cidr_str}' bypasses network isolation",
                )
            )
            continue
        try:
            net = ipaddress.ip_network(cidr_str, strict=False)
        except ValueError:
            findings.append(
                SandboxFinding(
                    "EGRESS_INVALID_CIDR",
                    "error",
                    "network.egress_cidrs",
                    f"Invalid CIDR '{cidr_str}'",
                )
            )
            continue
        for restricted in RESTRICTED_NETWORKS:
            if net.version == restricted.version and net.overlaps(restricted):
                findings.append(
                    SandboxFinding(
                        "EGRESS_PRIVATE_OR_METADATA_CIDR",
                        "critical",
                        "network.egress_cidrs",
                        f"CIDR '{cidr_str}' overlaps restricted internal/metadata range '{restricted}'",
                    )
                )
                break

    for domain in domains:
        dom = str(domain).strip()
        if dom == "*" or dom.startswith("*."):
            findings.append(
                SandboxFinding(
                    "EGRESS_WILDCARD_DOMAIN",
                    "error",
                    "network.allowed_domains",
                    f"Wildcard domain '{dom}' allows arbitrary subdomain exfiltration",
                )
            )
    return findings


def audit_cgroups_and_credentials(
    cgroups: Any,
    credentials: Any,
    max_memory_mb: int = 4096,
    max_pids: int = 256,
    max_jwt_ttl_seconds: int = 900,
) -> List[SandboxFinding]:
    """Check cgroup resource caps, execution timeout, JWT TTL, and static secret leaks."""
    findings: List[SandboxFinding] = []
    if not isinstance(cgroups, dict):
        findings.append(SandboxFinding("CGROUPS_MISSING", "error", "cgroups", "cgroups configuration is required"))
    else:
        mem = cgroups.get("memory_mb")
        pids = cgroups.get("pids_limit")
        vcpus = cgroups.get("vcpus")
        timeout = cgroups.get("timeout_seconds")

        if not isinstance(mem, int) or mem <= 0 or mem > max_memory_mb:
            findings.append(
                SandboxFinding(
                    "CGROUP_MEMORY_UNBOUNDED",
                    "error",
                    "cgroups.memory_mb",
                    f"memory_mb={mem!r} must be an integer in 1..{max_memory_mb}",
                )
            )
        if not isinstance(pids, int) or pids <= 0 or pids > max_pids:
            findings.append(
                SandboxFinding(
                    "CGROUP_PIDS_UNBOUNDED",
                    "critical",
                    "cgroups.pids_limit",
                    f"pids_limit={pids!r} must be an integer in 1..{max_pids} to block fork bombs",
                )
            )
        if not isinstance(vcpus, (int, float)) or vcpus <= 0 or vcpus > 8:
            findings.append(
                SandboxFinding(
                    "CGROUP_VCPUS_INVALID",
                    "warning",
                    "cgroups.vcpus",
                    f"vcpus={vcpus!r} should be in (0, 8]",
                )
            )
        if not isinstance(timeout, int) or timeout <= 0 or timeout > 1800:
            findings.append(
                SandboxFinding(
                    "SANDBOX_TIMEOUT_EXCEEDED",
                    "error",
                    "cgroups.timeout_seconds",
                    f"timeout_seconds={timeout!r} must be in 1..1800",
                )
            )

    if not isinstance(credentials, dict):
        findings.append(
            SandboxFinding("CREDENTIALS_MISSING", "error", "credentials", "credentials section is required")
        )
    else:
        ttl = credentials.get("jwt_ttl_seconds")
        if not isinstance(ttl, int) or ttl <= 0 or ttl > max_jwt_ttl_seconds:
            findings.append(
                SandboxFinding(
                    "JWT_TTL_TOO_LONG",
                    "critical",
                    "credentials.jwt_ttl_seconds",
                    f"jwt_ttl_seconds={ttl!r} must be in 1..{max_jwt_ttl_seconds}",
                )
            )
        env = credentials.get("env", {})
        if isinstance(env, dict):
            for key, val in env.items():
                val_str = str(val)
                if SECRET_ENV_KEY_RE.search(str(key)) or STATIC_TOKEN_VAL_RE.match(val_str):
                    findings.append(
                        SandboxFinding(
                            "STATIC_SECRET_IN_ENV",
                            "critical",
                            f"credentials.env.{key}",
                            f"Static secret-like env variable '{key}' must not be baked into sandbox",
                        )
                    )
    return findings


def audit_sandbox_profile(
    profile: Dict[str, Any],
    max_memory_mb: int = 4096,
    max_pids: int = 256,
    max_jwt_ttl_seconds: int = 900,
) -> SandboxAuditReport:
    """Audit a complete microVM/container sandbox manifest before agent launch."""
    if not isinstance(profile, dict):
        raise SandboxAuditError("sandbox profile must be a JSON object")

    runtime = str(profile.get("runtime", "")).strip()
    if not runtime:
        raise SandboxAuditError("runtime field is required")

    findings: List[SandboxFinding] = []
    findings.extend(audit_seccomp(profile.get("seccomp")))
    findings.extend(audit_filesystem(profile.get("filesystem")))
    findings.extend(audit_network_egress(profile.get("network")))
    findings.extend(
        audit_cgroups_and_credentials(
            profile.get("cgroups"),
            profile.get("credentials"),
            max_memory_mb=max_memory_mb,
            max_pids=max_pids,
            max_jwt_ttl_seconds=max_jwt_ttl_seconds,
        )
    )

    penalties = {"critical": 30, "error": 15, "warning": 5}
    total_penalty = sum(penalties.get(f.severity, 5) for f in findings)
    score = max(0, 100 - total_penalty)
    has_blocking = any(f.severity in ("critical", "error") for f in findings)

    return SandboxAuditReport(
        compliant=not has_blocking,
        runtime=runtime,
        security_score=score,
        findings=tuple(findings),
    )
