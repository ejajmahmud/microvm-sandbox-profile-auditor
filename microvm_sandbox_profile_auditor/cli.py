"""CLI entrypoint for microvm-sandbox-profile-auditor."""
import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

from .core import SandboxAuditError, audit_sandbox_profile


def _demo_profiles() -> List[Dict[str, Any]]:
    return [
        {
            "runtime": "firecracker",
            "seccomp": {"mode": "allowlist", "allowed_syscalls": ["read", "write", "futex", "exit_group"]},
            "filesystem": {
                "read_only_rootfs": True,
                "mounts": [{"path": "/workspace", "mode": "rw", "options": ["nosuid", "nodev"]}],
            },
            "network": {"egress_mode": "allowlist", "egress_cidrs": ["151.101.1.69/32"]},
            "cgroups": {"memory_mb": 1024, "vcpus": 2, "pids_limit": 128, "timeout_seconds": 300},
            "credentials": {"jwt_ttl_seconds": 300, "env": {"SANDBOX_MODE": "ci"}},
        },
        {
            "runtime": "docker",
            "seccomp": {"mode": "unconfined", "allowed_syscalls": ["ptrace"]},
            "filesystem": {
                "read_only_rootfs": False,
                "mounts": [{"path": "/var/run/docker.sock", "mode": "rw", "options": []}],
            },
            "network": {"egress_mode": "allowlist", "egress_cidrs": ["169.254.169.254/32"]},
            "cgroups": {"memory_mb": 16384, "vcpus": 2, "pids_limit": 0, "timeout_seconds": 7200},
            "credentials": {"jwt_ttl_seconds": 86400, "env": {"GITHUB_API_KEY": "ghp_secret123"}},
        },
    ]


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="microvm-sandbox-profile-auditor",
        description="Audit microVM and container sandbox manifests prior to agent execution.",
    )
    parser.add_argument("--demo", action="store_true", help="Run hardened and vulnerable sandbox profile demos")
    parser.add_argument("--input", type=str, help="Path to sandbox profile JSON file")
    parser.add_argument("--json", action="store_true", help="Emit JSON output")
    args = parser.parse_args(argv)

    if args.demo:
        reports = [audit_sandbox_profile(item).to_dict() for item in _demo_profiles()]
        if args.json:
            print(json.dumps({"demo": True, "reports": reports}, indent=2))
        else:
            for idx, rep in enumerate(reports, start=1):
                print(
                    f"demo[{idx}] compliant={rep['compliant']} score={rep['security_score']} "
                    f"findings={rep['finding_count']}"
                )
        return 0

    if not args.input:
        parser.error("Provide --input <path> or --demo")

    try:
        payload = json.loads(Path(args.input).read_text(encoding="utf-8"))
        report = audit_sandbox_profile(payload)
    except (OSError, json.JSONDecodeError, SandboxAuditError) as exc:
        print(json.dumps({"error": str(exc)}), file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        print(f"compliant={report.compliant} score={report.security_score} findings={len(report.findings)}")
    return 0 if report.compliant else 1


if __name__ == "__main__":
    raise SystemExit(main())
