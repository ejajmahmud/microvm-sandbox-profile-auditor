import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from microvm_sandbox_profile_auditor import (
    SandboxAuditError,
    audit_filesystem,
    audit_network_egress,
    audit_sandbox_profile,
    audit_seccomp,
)
from microvm_sandbox_profile_auditor.cli import main


class TestMicrovmSandboxProfileAuditor(unittest.TestCase):
    def _hardened_profile(self):
        return {
            "runtime": "firecracker",
            "seccomp": {"mode": "allowlist", "allowed_syscalls": ["read", "write", "exit_group"]},
            "filesystem": {
                "read_only_rootfs": True,
                "mounts": [{"path": "/workspace", "mode": "rw", "options": ["nosuid", "nodev"]}],
            },
            "network": {"egress_mode": "allowlist", "egress_cidrs": ["151.101.1.69/32"]},
            "cgroups": {"memory_mb": 1024, "vcpus": 2, "pids_limit": 128, "timeout_seconds": 300},
            "credentials": {"jwt_ttl_seconds": 300, "env": {"RUNNER_ROLE": "agent"}},
        }

    def test_hardened_profile_passes_with_full_score(self):
        report = audit_sandbox_profile(self._hardened_profile())
        self.assertTrue(report.compliant)
        self.assertEqual(report.security_score, 100)
        self.assertEqual(len(report.findings), 0)

    def test_seccomp_unconfined_and_dangerous_syscalls_flagged(self):
        findings = audit_seccomp({"mode": "allowlist", "allowed_syscalls": ["read", "ptrace", "bpf"]})
        codes = {f.code for f in findings}
        self.assertIn("SECCOMP_DANGEROUS_SYSCALL_ALLOWED", codes)

        unconfined = audit_seccomp({"mode": "unconfined"})
        self.assertIn("SECCOMP_UNCONFINED", {f.code for f in unconfined})

    def test_filesystem_writable_rootfs_and_docker_sock_blocked(self):
        findings = audit_filesystem({
            "read_only_rootfs": False,
            "mounts": [{"path": "/var/run/docker.sock", "mode": "rw", "options": []}],
        })
        codes = {f.code for f in findings}
        self.assertIn("ROOTFS_WRITABLE", codes)
        self.assertIn("FORBIDDEN_HOST_MOUNT", codes)
        self.assertIn("WRITABLE_MOUNT_UNHARDENED", codes)

    def test_network_egress_rejects_metadata_rfc1918_and_wildcards(self):
        findings = audit_network_egress({
            "egress_mode": "allowlist",
            "egress_cidrs": ["0.0.0.0/0", "169.254.169.254/32", "10.1.0.0/16"],
            "allowed_domains": ["*.internal.corp"],
        })
        codes = {f.code for f in findings}
        self.assertIn("EGRESS_WILDCARD_CIDR", codes)
        self.assertIn("EGRESS_PRIVATE_OR_METADATA_CIDR", codes)
        self.assertIn("EGRESS_WILDCARD_DOMAIN", codes)

    def test_cgroup_caps_jwt_ttl_and_static_secret_detection(self):
        bad = self._hardened_profile()
        bad["cgroups"] = {"memory_mb": 8192, "vcpus": 2, "pids_limit": 0, "timeout_seconds": 3600}
        bad["credentials"] = {"jwt_ttl_seconds": 3600, "env": {"API_KEY": "sk-live-secret"}}
        report = audit_sandbox_profile(bad)
        self.assertFalse(report.compliant)
        codes = {f.code for f in report.findings}
        self.assertIn("CGROUP_MEMORY_UNBOUNDED", codes)
        self.assertIn("CGROUP_PIDS_UNBOUNDED", codes)
        self.assertIn("JWT_TTL_TOO_LONG", codes)
        self.assertIn("STATIC_SECRET_IN_ENV", codes)

    def test_invalid_profile_and_cli_demo_and_input(self):
        with self.assertRaises(SandboxAuditError):
            audit_sandbox_profile({"seccomp": {}})

        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = main(["--demo", "--json"])
        self.assertEqual(rc, 0)
        demo_out = json.loads(buf.getvalue())
        self.assertTrue(demo_out["reports"][0]["compliant"])
        self.assertFalse(demo_out["reports"][1]["compliant"])

        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "sandbox.json"
            p.write_text(json.dumps(self._hardened_profile()), encoding="utf-8")
            out = io.StringIO()
            with redirect_stdout(out):
                rc2 = main(["--input", str(p), "--json"])
            self.assertEqual(rc2, 0)
            self.assertTrue(json.loads(out.getvalue())["compliant"])


if __name__ == "__main__":
    unittest.main()
