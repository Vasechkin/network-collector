from __future__ import annotations

import sys
import unittest
from pathlib import Path
from unittest.mock import patch


sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import collect_network as collector


class ConnectionFailureClassificationTests(unittest.TestCase):
    def test_timeout_is_retryable(self) -> None:
        self.assertEqual(
            collector.classify_connection_failure(
                "Connection timed out", returncode=255, timed_out=True
            ),
            ("connect_timeout", True),
        )

    def test_access_denied_is_not_retryable(self) -> None:
        self.assertEqual(
            collector.classify_connection_failure(
                "ERROR: access denied", returncode=255, timed_out=False
            ),
            ("teleport_access_denied", False),
        )

    def test_transport_failure_is_retryable(self) -> None:
        self.assertEqual(
            collector.classify_connection_failure(
                "connection reset by peer", returncode=255, timed_out=False
            ),
            ("transport_unavailable", True),
        )

    def test_missing_tsh_key_is_not_misclassified_as_tls_failure(self) -> None:
        self.assertEqual(
            collector.classify_connection_failure(
                "failed to fetch TLS key for $TELEPORT_USER: no credentials; key is empty",
                returncode=1,
                timed_out=False,
            ),
            ("teleport_credentials_missing", False),
        )


class DiscoveryTests(unittest.TestCase):
    def setUp(self) -> None:
        self.site = collector.Site("SITE-A", "proxy.example", "user", "network")
        self.devices = [
            collector.Device("SITE-A", "switch-a", "eltex_mes", True),
            collector.Device("SITE-A", "switch-b", "eltex_mes", True),
        ]

    @patch.object(collector, "run_process")
    def test_discovery_returns_targets_and_per_device_errors(self, run_process) -> None:
        run_process.return_value = (
            0,
            '[{"metadata": {"name": "switch-a"}}]',
            "",
            0.1,
            False,
        )

        targets, errors = collector.discover_targets(self.site, self.devices)

        self.assertEqual(targets, {"switch-a": "switch-a"})
        self.assertEqual(errors["switch-b"].kind, "teleport_resource_not_found")

    @patch.object(collector, "run_process")
    def test_discovery_transport_failure_is_recorded_for_each_device(self, run_process) -> None:
        run_process.return_value = (255, "", "connection refused", 0.1, False)

        targets, errors = collector.discover_targets(self.site, self.devices)

        self.assertEqual(targets, {})
        self.assertEqual(set(errors), {"switch-a", "switch-b"})
        self.assertTrue(all(error.retryable for error in errors.values()))
        self.assertTrue(all(error.kind == "transport_unavailable" for error in errors.values()))


class PtyReadTests(unittest.TestCase):
    class ExitedProcess:
        def poll(self) -> int:
            return 255

    @patch.object(collector.select, "select", return_value=([], [], []))
    def test_early_process_exit_is_not_reported_as_timeout(self, _select) -> None:
        result = collector.read_pty(123, self.ExitedProcess(), timeout=1)

        self.assertTrue(result.process_exited)
        self.assertFalse(result.timed_out)
        self.assertEqual(result.returncode, 255)


class RetryTests(unittest.TestCase):
    def setUp(self) -> None:
        self.site = collector.Site("SITE-A", "proxy.example", "user", "network")

    @patch.object(collector.time, "sleep")
    @patch.object(collector, "open_cli")
    def test_retryable_failure_is_retried_then_succeeds(self, open_cli, sleep) -> None:
        open_cli.side_effect = [
            collector.ConnectionError(
                "temporary failure",
                kind="transport_unavailable",
                retryable=True,
            ),
            ("process", 42, "switch#", "startup"),
        ]

        result = collector.open_cli_with_retries(
            self.site, "switch-a", timeout=10, retries=2, backoff=0.5
        )

        self.assertEqual(result, ("process", 42, "switch#", "startup", 2))
        self.assertEqual(open_cli.call_count, 2)
        sleep.assert_called_once_with(0.5)

    @patch.object(collector.time, "sleep")
    @patch.object(collector, "open_cli")
    def test_non_retryable_failure_is_returned_immediately(self, open_cli, sleep) -> None:
        failure = collector.ConnectionError(
            "access denied",
            kind="teleport_access_denied",
            retryable=False,
        )
        open_cli.side_effect = failure

        with self.assertRaises(collector.ConnectionError) as raised:
            collector.open_cli_with_retries(
                self.site, "switch-a", timeout=10, retries=2, backoff=0.5
            )

        self.assertEqual(raised.exception.attempts, 1)
        self.assertEqual(open_cli.call_count, 1)
        sleep.assert_not_called()

    @patch.object(collector.time, "sleep")
    @patch.object(collector, "open_cli")
    def test_retryable_failure_stops_after_configured_retries(self, open_cli, sleep) -> None:
        open_cli.side_effect = collector.ConnectionError(
            "temporary failure",
            kind="transport_unavailable",
            retryable=True,
        )

        with self.assertRaises(collector.ConnectionError) as raised:
            collector.open_cli_with_retries(
                self.site, "switch-a", timeout=10, retries=2, backoff=0.5
            )

        self.assertEqual(raised.exception.attempts, 3)
        self.assertEqual(open_cli.call_count, 3)
        self.assertEqual(sleep.call_args_list[0].args, (0.5,))
        self.assertEqual(sleep.call_args_list[1].args, (1.0,))


if __name__ == "__main__":
    unittest.main()
