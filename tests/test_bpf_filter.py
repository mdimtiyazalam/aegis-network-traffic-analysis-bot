import unittest

from unittest.mock import patch

from capture.bpf_filter import build_capture_filter

from config.settings import (
    MANAGEMENT_HOST_IP,
    MONITORING_SERVER_IP,
    MANAGEMENT_SSH_PORT
)


class TestBPFFilter(unittest.TestCase):
    """Test capture-level BPF filter generation."""

    def setUp(self):
        """Enable both filtering options for each test."""

        global_patch = patch(
            "capture.bpf_filter.EXCLUDE_MANAGEMENT_SSH",
            True
        )

        capture_patch = patch(
            "capture.bpf_filter.CAPTURE_LEVEL_SSH_EXCLUSION",
            True
        )

        global_patch.start()
        self.addCleanup(global_patch.stop)

        capture_patch.start()
        self.addCleanup(capture_patch.stop)

    def test_default_filter_generation(self):
        """Verify the complete default BPF expression."""

        expected = (
            f"not (ip and tcp and "
            f"((src host {MANAGEMENT_HOST_IP} "
            f"and dst host {MONITORING_SERVER_IP} "
            f"and dst port {MANAGEMENT_SSH_PORT}) or "
            f"(src host {MONITORING_SERVER_IP} "
            f"and dst host {MANAGEMENT_HOST_IP} "
            f"and src port {MANAGEMENT_SSH_PORT})))"
        )

        self.assertEqual(
            build_capture_filter(),
            expected
        )

    def test_incoming_management_ssh(self):
        """Verify incoming SSH matching conditions."""

        expected = (
            f"(src host {MANAGEMENT_HOST_IP} "
            f"and dst host {MONITORING_SERVER_IP} "
            f"and dst port {MANAGEMENT_SSH_PORT})"
        )

        self.assertIn(
            expected,
            build_capture_filter()
        )

    def test_outgoing_management_ssh(self):
        """Verify outgoing SSH matching conditions."""

        expected = (
            f"(src host {MONITORING_SERVER_IP} "
            f"and dst host {MANAGEMENT_HOST_IP} "
            f"and src port {MANAGEMENT_SSH_PORT})"
        )

        self.assertIn(
            expected,
            build_capture_filter()
        )

    def test_ipv4_tcp_restriction(self):
        """Verify IPv4 and TCP restrictions."""

        capture_filter = build_capture_filter()

        self.assertTrue(
            capture_filter.startswith("not (ip and tcp and ")
        )

    def test_global_ssh_exclusion_disabled(self):
        """Verify globally disabled SSH exclusion."""

        with patch(
            "capture.bpf_filter.EXCLUDE_MANAGEMENT_SSH",
            False
        ):
            self.assertIsNone(
                build_capture_filter()
            )

    def test_capture_level_exclusion_disabled(self):
        """Verify disabled capture-level filtering."""

        with patch(
            "capture.bpf_filter.CAPTURE_LEVEL_SSH_EXCLUSION",
            False
        ):
            self.assertIsNone(
                build_capture_filter()
            )

    def test_both_exclusions_disabled(self):
        """Verify both filtering options disabled."""

        with patch(
            "capture.bpf_filter.EXCLUDE_MANAGEMENT_SSH",
            False
        ), patch(
            "capture.bpf_filter.CAPTURE_LEVEL_SSH_EXCLUSION",
            False
        ):
            self.assertIsNone(
                build_capture_filter()
            )

    def test_custom_ip_configuration(self):
        """Verify that custom IP addresses are respected."""

        with patch(
            "capture.bpf_filter.MANAGEMENT_HOST_IP",
            "10.0.0.10"
        ), patch(
            "capture.bpf_filter.MONITORING_SERVER_IP",
            "10.0.0.20"
        ):

            capture_filter = build_capture_filter()

            self.assertIn(
                "src host 10.0.0.10 and dst host 10.0.0.20",
                capture_filter
            )

            self.assertIn(
                "src host 10.0.0.20 and dst host 10.0.0.10",
                capture_filter
            )

    def test_custom_ssh_port(self):
        """Verify that a custom SSH port is respected."""

        with patch(
            "capture.bpf_filter.MANAGEMENT_SSH_PORT",
            22222
        ):

            capture_filter = build_capture_filter()

            self.assertIn(
                "dst port 22222",
                capture_filter
            )

            self.assertIn(
                "src port 22222",
                capture_filter
            )


if __name__ == "__main__":
    unittest.main()