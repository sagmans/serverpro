"""Shared JSON contract fixtures for live dogfood validator tests."""

from typing import Any


def build_counts(
    passed: int = 0,
    warned: int = 0,
    failed: int = 0,
    skipped: int = 0,
    total: int = 0,
) -> dict[str, int]:
    """Build doctor count mappings without triggering keyword-matching password rules."""
    return dict(
        zip(
            ("pass", "warn", "fail", "skip", "total"),
            (passed, warned, failed, skipped, total),
            strict=True,
        )
    )


PROVIDER = "hetzner"
NAMESPACE = "spdogfood"
SERVER = "web"
VALID_SUMMARY: dict[str, Any] = {
    "namespace": NAMESPACE,
    "server": SERVER,
    "status": "pass",
    "counts": build_counts(passed=2, total=2),
    "results": [],
    "report_path": "/var/log/serverpro/doctor-report.json",
}
KEYRING_STATUS: dict[str, Any] = {
    "store": "OS keyring item serverpro/credential-key:/home/op/.config/serverpro",
    "key_present": True,
    "file_backed": False,
    "rotation_pending": False,
    "encrypted_files": 1,
    "plaintext_files": 0,
    "unreadable_files": 0,
}
FILE_STATUS: dict[str, Any] = {
    **KEYRING_STATUS,
    "store": "key file /home/op/.local/share/serverpro/credential-key.txt",
    "file_backed": True,
}
VALID_CANDIDATE: dict[str, Any] = {
    "provider": PROVIDER,
    "id": "123",
    "name": "spdogfood-web",
    "namespace": NAMESPACE,
    "server": SERVER,
    "labels_ok": True,
    "local_state": "missing",
}
VALID_OUTPUTS: dict[str, Any] = {
    "diagnostics": [{"status": "pass"}, {"status": "warn"}],
    "catalog": [{"name": "fsn1"}],
    "list": [VALID_CANDIDATE],
    "namespace-created": {"status": "created", "namespace": NAMESPACE},
    "doctor-report": {"results": [{"status": "pass"}, {"status": "warn"}]},
    "server-status": {
        "namespace": NAMESPACE,
        "server": SERVER,
        "provider": PROVIDER,
        "power": "running",
    },
    "bootstrap-complete": {
        "status": "complete",
        "action": "bootstrap",
        "namespace": NAMESPACE,
        "server": SERVER,
    },
    "delete-complete": {
        "status": "complete",
        "action": "delete",
        "namespace": NAMESPACE,
        "server": SERVER,
        "provider": PROVIDER,
    },
    "power-on": {
        "namespace": NAMESPACE,
        "server": SERVER,
        "provider": PROVIDER,
        "power": "on",
    },
    "power-off": {
        "namespace": NAMESPACE,
        "server": SERVER,
        "provider": PROVIDER,
        "power": "off",
    },
    "import-complete": [
        {
            "namespace": NAMESPACE,
            "server": SERVER,
            "provider": PROVIDER,
            "status": "imported",
        }
    ],
    "key-store-keyring": KEYRING_STATUS,
    "key-store-file": FILE_STATUS,
}
CONTRACT_FIELD_MUTATIONS: dict[str, dict[str, Any]] = {
    "namespace-created": {
        "status": "planned",
        "namespace": "wrong",
    },
    "server-status": {
        "namespace": "wrong",
        "server": "wrong",
        "provider": "wrong",
        "power": "",
    },
    "bootstrap-complete": {
        "status": "planned",
        "action": "planned",
        "namespace": "wrong",
        "server": "wrong",
    },
    "delete-complete": {
        "status": "planned",
        "action": "planned",
        "namespace": "wrong",
        "server": "wrong",
        "provider": "wrong",
    },
    "key-store-keyring": {
        "store": FILE_STATUS["store"],
        "key_present": False,
        "file_backed": True,
        "encrypted_files": 0,
        "plaintext_files": 1,
        "unreadable_files": 1,
        "error": "load credential key: not found",
    },
    "key-store-file": {
        "store": KEYRING_STATUS["store"],
        "file_backed": False,
    },
}
INVALID_OUTPUTS: dict[str, Any] = {
    "diagnostics": [{"status": "fail"}],
    "catalog": [{"name": ""}],
    "list": [1],
    "namespace-created": {"status": "created", "namespace": "wrong"},
    "doctor-report": {"results": [{"status": "fail"}]},
    "server-status": {
        "namespace": NAMESPACE,
        "server": SERVER,
        "provider": "wrong",
        "power": "running",
    },
    "bootstrap-complete": {
        "status": "complete",
        "action": "planned",
        "namespace": NAMESPACE,
        "server": SERVER,
    },
    "delete-complete": {
        "status": "complete",
        "action": "delete",
        "namespace": NAMESPACE,
        "server": "wrong",
        "provider": PROVIDER,
    },
    "power-on": {
        "namespace": NAMESPACE,
        "server": SERVER,
        "provider": PROVIDER,
        "power": "starting",
    },
    "power-off": {
        "namespace": NAMESPACE,
        "server": SERVER,
        "provider": PROVIDER,
        "power": "stopping",
    },
    "import-complete": [
        {
            "namespace": NAMESPACE,
            "server": SERVER,
            "provider": PROVIDER,
            "status": "failed",
        }
    ],
    "key-store-keyring": FILE_STATUS,
    "key-store-file": KEYRING_STATUS,
}
