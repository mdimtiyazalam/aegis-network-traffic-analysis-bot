import subprocess
import unittest

from unittest.mock import MagicMock, patch

from capture.dumpcap_manager import (
    build_dumpcap_command,
    start_dumpcap,
    stop_dumpcap
)


class TestDumpcapManager(unittest.TestCase):
    """Test Dumpcap command and process management."""

    def setUp(self):
        """Prepare a controlled configuration for each test."""

        settings = {
            "DUMPCAP_PATH": "/usr/bin/dumpcap",
            "CAPTURE_INTERFACE": "ens37",
            "CAPTURE_TIMEOUT": 30,
            "CAPTURE_PROMISCUOUS_MODE": False,
            "DUMPCAP_SHUTDOWN_TIMEOUT": 5
        }

        for name, value in settings.items():

            patcher = patch(
                f"capture.dumpcap_manager.{name}",
                value
            )

            patcher.start()
            self.addCleanup(patcher.stop)

        file_patch = patch(
            "capture.dumpcap_manager.os.path.isfile",
            return_value=True
        )

        self.mock_isfile = file_patch.start()
        self.addCleanup(file_patch.stop)

        access_patch = patch(
            "capture.dumpcap_manager.os.access",
            return_value=True
        )

        self.mock_access = access_patch.start()
        self.addCleanup(access_patch.stop)

        filter_patch = patch(
            "capture.dumpcap_manager.build_capture_filter",
            return_value="not tcp port 22"
        )

        self.mock_filter = filter_patch.start()
        self.addCleanup(filter_patch.stop)

    def test_default_command_generation(self):
        """Verify all default command arguments."""

        expected = [
            "/usr/bin/dumpcap",
            "-i",
            "ens37",
            "-p",
            "-a",
            "duration:30",
            "-f",
            "not tcp port 22",
            "-P",
            "-q",
            "-w",
            "-"
        ]

        self.assertEqual(
            build_dumpcap_command(),
            expected
        )

    def test_missing_executable(self):
        """Verify missing executable handling."""

        self.mock_isfile.return_value = False

        with self.assertRaises(FileNotFoundError):
            build_dumpcap_command()

    def test_missing_execution_permission(self):
        """Verify executable permission handling."""

        self.mock_access.return_value = False

        with self.assertRaises(PermissionError):
            build_dumpcap_command()

    def test_promiscuous_mode_enabled(self):
        """Verify promiscuous mode configuration."""

        with patch(
            "capture.dumpcap_manager.CAPTURE_PROMISCUOUS_MODE",
            True
        ):

            command = build_dumpcap_command()

            self.assertNotIn("-p", command)

    def test_unlimited_timeout(self):
        """Verify unlimited capture duration."""

        with patch(
            "capture.dumpcap_manager.CAPTURE_TIMEOUT",
            0
        ):

            command = build_dumpcap_command()

            self.assertNotIn("-a", command)

    def test_custom_capture_interface(self):
        """Verify custom interface configuration."""

        with patch(
            "capture.dumpcap_manager.CAPTURE_INTERFACE",
            "ens33"
        ):

            command = build_dumpcap_command()

            interface_index = command.index("-i")

            self.assertEqual(
                command[interface_index + 1],
                "ens33"
            )

    def test_bpf_filter_disabled(self):
        """Verify command generation without BPF filtering."""

        self.mock_filter.return_value = None

        command = build_dumpcap_command()

        self.assertNotIn("-f", command)

    def test_process_startup(self):
        """Verify correct subprocess creation."""

        with patch(
            "capture.dumpcap_manager.subprocess.Popen"
        ) as mock_popen:

            process = start_dumpcap()

            mock_popen.assert_called_once_with(
                build_dumpcap_command(),
                stdout=subprocess.PIPE,
                stderr=None,
                stdin=subprocess.DEVNULL,
                shell=False,
                start_new_session=True
            )

            self.assertIs(
                process,
                mock_popen.return_value
            )

    def test_normal_process_termination(self):
        """Verify normal process termination and cleanup."""

        process = MagicMock()

        process.poll.return_value = None
        process.returncode = 0

        exit_code = stop_dumpcap(process)

        process.terminate.assert_called_once()
        process.wait.assert_called_once_with(timeout=5)
        process.kill.assert_not_called()
        process.stdout.close.assert_called_once()

        self.assertEqual(exit_code, 0)

    def test_already_stopped_process(self):
        """Verify cleanup of an already stopped process."""

        process = MagicMock()

        process.poll.return_value = 0
        process.returncode = 0

        exit_code = stop_dumpcap(process)

        process.terminate.assert_not_called()
        process.wait.assert_not_called()
        process.kill.assert_not_called()
        process.stdout.close.assert_called_once()

        self.assertEqual(exit_code, 0)

    def test_forced_process_termination(self):
        """Verify forced termination after shutdown timeout."""

        process = MagicMock()

        process.poll.return_value = None
        process.returncode = -9

        process.wait.side_effect = [
            subprocess.TimeoutExpired(
                cmd="dumpcap",
                timeout=5
            ),
            -9
        ]

        exit_code = stop_dumpcap(process)

        process.terminate.assert_called_once()
        process.kill.assert_called_once()
        process.stdout.close.assert_called_once()

        self.assertEqual(process.wait.call_count, 2)
        self.assertEqual(exit_code, -9)

    def test_missing_process(self):
        """Verify safe handling of a missing process."""

        self.assertIsNone(
            stop_dumpcap(None)
        )

    def test_missing_output_stream(self):
        """Verify cleanup when no output stream exists."""

        process = MagicMock()

        process.poll.return_value = 0
        process.returncode = 0
        process.stdout = None

        exit_code = stop_dumpcap(process)

        self.assertEqual(exit_code, 0)
        process.terminate.assert_not_called()


if __name__ == "__main__":
    unittest.main()