import io
import sqlite3
import unittest

from contextlib import redirect_stdout
from unittest.mock import MagicMock, patch, call

from scapy.all import IP, ICMP

from capture import packet_capture as engine


class TestPacketCapture(unittest.TestCase):
    """Test packet capture and database integration behaviour."""

    def setUp(self):
        """Prepare an isolated simulated capture environment."""

        settings = {
            "CAPTURE_INTERFACE": "ens37",
            "CAPTURE_PACKET_COUNT": 20,
            "CAPTURE_TIMEOUT": 30,
            "CAPTURE_PROMISCUOUS_MODE": False,
            "EXCLUDE_MANAGEMENT_SSH": True,
            "DUMPCAP_SHUTDOWN_TIMEOUT": 5,
            "DISPLAY_PACKET_DETAILS": True,
            "ENABLE_DATABASE_STORAGE": False
        }

        for name, value in settings.items():

            patcher = patch.object(
                engine,
                name,
                value
            )

            patcher.start()
            self.addCleanup(patcher.stop)

        # Simulated non-root user

        user_patch = patch.object(
            engine.os,
            "getuid",
            return_value=1000
        )

        self.mock_user = user_patch.start()
        self.addCleanup(user_patch.stop)

        # Simulated Dumpcap process

        self.process = MagicMock()

        self.process.pid = 12345
        self.process.wait.return_value = 0
        self.process.returncode = 0

        start_patch = patch.object(
            engine,
            "start_dumpcap",
            return_value=self.process
        )

        self.mock_start = start_patch.start()
        self.addCleanup(start_patch.stop)

        stop_patch = patch.object(
            engine,
            "stop_dumpcap",
            return_value=0
        )

        self.mock_stop = stop_patch.start()
        self.addCleanup(stop_patch.stop)

        # Simulated BPF filter

        bpf_patch = patch.object(
            engine,
            "build_capture_filter",
            return_value="not tcp port 22"
        )

        bpf_patch.start()
        self.addCleanup(bpf_patch.stop)

        # Simulated packet reader

        reader_patch = patch.object(
            engine,
            "PcapReader"
        )

        self.mock_reader = reader_patch.start()
        self.addCleanup(reader_patch.stop)

        self.reader = (
            self.mock_reader.return_value
            .__enter__.return_value
        )

        self.reader.__iter__.return_value = iter([])

        # Simulated application-level filter

        filter_patch = patch.object(
            engine,
            "should_capture_packet",
            return_value=True
        )

        self.mock_filter = filter_patch.start()
        self.addCleanup(filter_patch.stop)

        # Simulated database manager
        # Prevent automated tests from accessing real storage

        database_patch = patch.object(
            engine,
            "db_manager"
        )

        self.mock_database = database_patch.start()
        self.addCleanup(database_patch.stop)

        self.mock_database.DATABASE_PATH = (
            "/mock/database/test.db"
        )

        self.mock_database.insert_packet.return_value = 1

    # ========================================================
    # Test Helpers
    # ========================================================

    def create_packet(self):
        """Create a synthetic ICMP packet."""

        return IP(
            src="192.168.195.20",
            dst="192.168.195.130"
        ) / ICMP(
            type=8,
            code=0
        )

    def provide_packets(self, count):
        """Provide synthetic packets to the capture reader."""

        packets = [
            self.create_packet()
            for _ in range(count)
        ]

        self.reader.__iter__.return_value = iter(packets)

        return packets

    def run_capture(self):
        """Run capture and collect its terminal output."""

        output = io.StringIO()

        with redirect_stdout(output):
            engine.start_capture()

        return output.getvalue()

    # ========================================================
    # Existing Capture Engine Tests
    # ========================================================

    def test_packet_processing(self):
        """Verify structured packet metadata."""

        packet = self.create_packet()

        with redirect_stdout(io.StringIO()):
            packet_data = engine.process_packet(packet)

        self.assertEqual(
            packet_data["source_ip"],
            "192.168.195.20"
        )

        self.assertEqual(
            packet_data["destination_ip"],
            "192.168.195.130"
        )

        self.assertEqual(packet_data["protocol"], "ICMP")
        self.assertEqual(packet_data["icmp_type"], 8)

    def test_natural_capture_completion(self):
        """Verify normal capture stream completion."""

        self.provide_packets(3)

        output = self.run_capture()

        self.assertIn("Packets processed: 3", output)

        self.assertIn(
            "Stop reason: Capture stream completed",
            output
        )

        self.process.wait.assert_called_once_with(
            timeout=5
        )

        self.mock_stop.assert_called_once_with(
            self.process
        )

    def test_empty_capture(self):
        """Verify capture completion without packets."""

        output = self.run_capture()

        self.assertIn("Packets received:  0", output)
        self.assertIn("Packets processed: 0", output)

        self.assertIn(
            "Stop reason: Capture stream completed",
            output
        )

        self.mock_stop.assert_called_once_with(
            self.process
        )

    def test_packet_limit(self):
        """Verify capture stops at the accepted packet limit."""

        self.provide_packets(10)

        with patch.object(
            engine,
            "CAPTURE_PACKET_COUNT",
            3
        ):

            output = self.run_capture()

        self.assertIn("Packets received:  3", output)
        self.assertIn("Packets processed: 3", output)

        self.assertIn(
            "Stop reason: Packet limit reached",
            output
        )

        self.process.wait.assert_not_called()

        self.mock_stop.assert_called_once_with(
            self.process
        )

    def test_packet_exclusion(self):
        """Verify unwanted packets are excluded."""

        self.provide_packets(5)

        self.mock_filter.side_effect = [
            False,
            True,
            False,
            True,
            True
        ]

        output = self.run_capture()

        self.assertIn("Packets received:  5", output)
        self.assertIn("Packets processed: 3", output)
        self.assertIn("Packets excluded:  2", output)

    def test_unlimited_capture(self):
        """Verify capture without a packet limit."""

        self.provide_packets(25)

        with patch.object(
            engine,
            "CAPTURE_PACKET_COUNT",
            0
        ), patch.object(
            engine,
            "CAPTURE_TIMEOUT",
            0
        ):

            output = self.run_capture()

        self.assertIn("Packet limit: Unlimited", output)
        self.assertIn("Timeout: Unlimited", output)
        self.assertIn("Packets processed: 25", output)

    def test_root_execution_rejected(self):
        """Verify unnecessary root execution is rejected."""

        self.mock_user.return_value = 0

        with redirect_stdout(io.StringIO()):

            with self.assertRaises(PermissionError):
                engine.start_capture()

        self.mock_start.assert_not_called()
        self.mock_stop.assert_not_called()

    def test_negative_packet_limit(self):
        """Verify invalid packet count is rejected."""

        with patch.object(
            engine,
            "CAPTURE_PACKET_COUNT",
            -1
        ):

            with redirect_stdout(io.StringIO()):

                with self.assertRaises(ValueError):
                    engine.start_capture()

        self.mock_start.assert_not_called()

    def test_negative_timeout(self):
        """Verify invalid timeout is rejected."""

        with patch.object(
            engine,
            "CAPTURE_TIMEOUT",
            -1
        ):

            with redirect_stdout(io.StringIO()):

                with self.assertRaises(ValueError):
                    engine.start_capture()

        self.mock_start.assert_not_called()

    def test_keyboard_interruption(self):
        """Verify graceful shutdown after Ctrl+C."""

        self.reader.__iter__.side_effect = (
            KeyboardInterrupt
        )

        output = self.run_capture()

        self.assertIn(
            "Keyboard interruption received.",
            output
        )

        self.assertIn(
            "Stop reason: Stopped by user",
            output
        )

        self.mock_stop.assert_called_once_with(
            self.process
        )

    def test_dumpcap_startup_failure(self):
        """Verify Dumpcap startup errors are propagated."""

        self.mock_start.side_effect = FileNotFoundError(
            "Dumpcap executable not found"
        )

        with redirect_stdout(io.StringIO()):

            with self.assertRaises(FileNotFoundError):
                engine.start_capture()

        self.mock_stop.assert_not_called()

    def test_unexpected_process_exit(self):
        """Verify unsuccessful Dumpcap exit is detected."""

        self.process.wait.return_value = 1
        self.process.returncode = 1

        self.mock_stop.return_value = 1

        with redirect_stdout(io.StringIO()):

            with self.assertRaises(RuntimeError):
                engine.start_capture()

        self.mock_stop.assert_called_once_with(
            self.process
        )

    def test_packet_processing_failure(self):
        """Verify cleanup after packet processing failure."""

        self.provide_packets(1)

        with patch.object(
            engine,
            "process_packet",
            side_effect=RuntimeError(
                "Simulated packet processing failure"
            )
        ):

            with redirect_stdout(io.StringIO()):

                with self.assertRaises(RuntimeError):
                    engine.start_capture()

        self.mock_stop.assert_called_once_with(
            self.process
        )

    # ========================================================
    # Database Integration Tests
    # ========================================================

    def test_database_storage_disabled(self):
        """Verify disabled storage performs no database operations."""

        self.provide_packets(3)

        output = self.run_capture()

        self.mock_database.initialize_database.assert_not_called()
        self.mock_database.insert_packet.assert_not_called()

        self.assertIn("Database storage: Disabled", output)
        self.assertIn("Packets stored:    0", output)
        self.assertIn("Storage failures:  0", output)

    def test_database_storage_enabled(self):
        """Verify enabled storage inserts accepted packet metadata."""

        self.provide_packets(1)

        with patch.object(
            engine,
            "ENABLE_DATABASE_STORAGE",
            True
        ):

            output = self.run_capture()

        self.mock_database.initialize_database.assert_called_once()

        self.mock_database.insert_packet.assert_called_once()

        packet_data = (
            self.mock_database.insert_packet.call_args.args[0]
        )

        self.assertEqual(packet_data["protocol"], "ICMP")

        self.assertEqual(
            packet_data["source_ip"],
            "192.168.195.20"
        )

        self.assertIn("Database storage: Enabled", output)
        self.assertIn("Packets stored:    1", output)
        self.assertIn("Storage failures:  0", output)

    def test_database_initialization_order(self):
        """Verify database initialization occurs before capture."""

        operations = MagicMock()

        operations.attach_mock(
            self.mock_database.initialize_database,
            "initialize_database"
        )

        operations.attach_mock(
            self.mock_start,
            "start_dumpcap"
        )

        with patch.object(
            engine,
            "ENABLE_DATABASE_STORAGE",
            True
        ):

            self.run_capture()

        self.assertEqual(
            operations.mock_calls,
            [
                call.initialize_database(),
                call.start_dumpcap()
            ]
        )

    def test_database_initialization_failure(self):
        """Verify capture does not start if initialization fails."""

        self.mock_database.initialize_database.side_effect = (
            sqlite3.OperationalError(
                "Database initialization failed"
            )
        )

        with patch.object(
            engine,
            "ENABLE_DATABASE_STORAGE",
            True
        ):

            with redirect_stdout(io.StringIO()):

                with self.assertRaises(
                    sqlite3.OperationalError
                ):

                    engine.start_capture()

        self.mock_start.assert_not_called()
        self.mock_stop.assert_not_called()

        self.mock_database.insert_packet.assert_not_called()

    def test_stored_packet_id(self):
        """Verify storage returns the assigned packet ID."""

        packet = self.create_packet()

        self.mock_database.insert_packet.return_value = 42

        with redirect_stdout(io.StringIO()):

            packet_data = engine.process_packet(packet)

        output = io.StringIO()

        with redirect_stdout(output):

            packet_id = engine.store_packet(packet_data)

        self.assertEqual(packet_id, 42)

        self.mock_database.insert_packet.assert_called_once_with(
            packet_data
        )

        self.assertIn(
            "Stored packet ID: 42",
            output.getvalue()
        )

    def test_multiple_packet_storage(self):
        """Verify every accepted packet is stored."""

        self.provide_packets(3)

        self.mock_database.insert_packet.side_effect = [
            1,
            2,
            3
        ]

        with patch.object(
            engine,
            "ENABLE_DATABASE_STORAGE",
            True
        ):

            output = self.run_capture()

        self.assertEqual(
            self.mock_database.insert_packet.call_count,
            3
        )

        self.assertIn("Packets processed: 3", output)
        self.assertIn("Packets stored:    3", output)
        self.assertIn("Storage failures:  0", output)

    def test_excluded_packets_not_stored(self):
        """Verify excluded packets never reach storage."""

        self.provide_packets(5)

        self.mock_filter.side_effect = [
            False,
            True,
            False,
            True,
            True
        ]

        with patch.object(
            engine,
            "ENABLE_DATABASE_STORAGE",
            True
        ):

            output = self.run_capture()

        self.assertEqual(
            self.mock_database.insert_packet.call_count,
            3
        )

        self.assertIn("Packets excluded:  2", output)
        self.assertIn("Packets stored:    3", output)

    def test_database_storage_failure(self):
        """Verify storage errors stop capture and update counters."""

        self.provide_packets(3)

        self.mock_database.insert_packet.side_effect = (
            sqlite3.OperationalError(
                "Simulated database lock"
            )
        )

        output = io.StringIO()

        with patch.object(
            engine,
            "ENABLE_DATABASE_STORAGE",
            True
        ):

            with redirect_stdout(output):

                with self.assertRaises(RuntimeError):

                    engine.start_capture()

        result = output.getvalue()

        self.assertIn("Packets processed: 1", result)
        self.assertIn("Packets stored:    0", result)
        self.assertIn("Storage failures:  1", result)
        self.assertIn("Stop reason: Capture error", result)

        self.mock_database.insert_packet.assert_called_once()

        self.mock_stop.assert_called_once_with(
            self.process
        )

    def test_database_exception_chaining(self):
        """Verify the original SQLite exception is preserved."""

        self.provide_packets(1)

        original_error = sqlite3.OperationalError(
            "Simulated database lock"
        )

        self.mock_database.insert_packet.side_effect = (
            original_error
        )

        with patch.object(
            engine,
            "ENABLE_DATABASE_STORAGE",
            True
        ):

            with redirect_stdout(io.StringIO()):

                with self.assertRaises(RuntimeError) as context:

                    engine.start_capture()

        self.assertIs(
            context.exception.__cause__,
            original_error
        )

        self.assertIn(
            "Simulated database lock",
            str(context.exception)
        )

    def test_packet_display_disabled(self):
        """Verify packet details are hidden without disabling storage."""

        self.provide_packets(1)

        with patch.object(
            engine,
            "DISPLAY_PACKET_DETAILS",
            False
        ), patch.object(
            engine,
            "ENABLE_DATABASE_STORAGE",
            True
        ):

            output = self.run_capture()

        self.assertIn("Packet details: Disabled", output)

        self.assertNotIn('"source_ip"', output)
        self.assertNotIn("Stored packet ID:", output)

        self.mock_database.insert_packet.assert_called_once()

        self.assertIn("Packets stored:    1", output)

    def test_empty_capture_with_storage(self):
        """Verify storage handles an empty capture correctly."""

        with patch.object(
            engine,
            "ENABLE_DATABASE_STORAGE",
            True
        ):

            output = self.run_capture()

        self.mock_database.initialize_database.assert_called_once()

        self.mock_database.insert_packet.assert_not_called()

        self.assertIn("Packets processed: 0", output)
        self.assertIn("Packets stored:    0", output)
        self.assertIn("Storage failures:  0", output)

    def test_packet_limit_with_filtering(self):
        """Verify excluded packets do not count toward the limit."""

        self.provide_packets(6)

        self.mock_filter.side_effect = [
            False,
            True,
            False,
            True,
            True,
            True
        ]

        with patch.object(
            engine,
            "CAPTURE_PACKET_COUNT",
            3
        ), patch.object(
            engine,
            "ENABLE_DATABASE_STORAGE",
            True
        ):

            output = self.run_capture()

        self.assertIn("Packets received:  5", output)
        self.assertIn("Packets processed: 3", output)
        self.assertIn("Packets excluded:  2", output)
        self.assertIn("Packets stored:    3", output)

        self.assertIn(
            "Stop reason: Packet limit reached",
            output
        )

        self.assertEqual(
            self.mock_database.insert_packet.call_count,
            3
        )

        self.mock_stop.assert_called_once_with(
            self.process
        )


if __name__ == "__main__":
    unittest.main()