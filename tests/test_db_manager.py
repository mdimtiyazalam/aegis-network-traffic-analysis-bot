import io
import sqlite3
import unittest

from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
from contextlib import closing, redirect_stdout

from scapy.all import IP, TCP, UDP, ICMP

from analysis.packet_parser import parse_packet
from database import db_manager


class TestDatabaseManager(unittest.TestCase):

    # 1. Isolated test environment

    def setUp(self):
        """Create an isolated database before each test."""

        self.temp_directory = TemporaryDirectory()

        self.addCleanup(
            self.temp_directory.cleanup
        )

        self.database_directory = Path(
            self.temp_directory.name
        )

        self.database_path = (
            self.database_directory / "test_packets.db"
        )

        self.directory_patch = patch.object(
            db_manager,
            "DATABASE_DIRECTORY",
            self.database_directory
        )

        self.directory_patch.start()

        self.addCleanup(
            self.directory_patch.stop
        )

        self.path_patch = patch.object(
            db_manager,
            "DATABASE_PATH",
            self.database_path
        )

        self.path_patch.start()

        self.addCleanup(
            self.path_patch.stop
        )

        with redirect_stdout(io.StringIO()):

            db_manager.initialize_database()


    # 2. Synthetic packet creation

    def create_tcp_packet(self):
        """Create structured TCP packet metadata."""

        packet = IP(
            src="192.168.195.20",
            dst="192.168.195.130"
        ) / TCP(
            sport=45000,
            dport=2222,
            flags="S"
        )

        return parse_packet(packet)


    def create_udp_packet(self):
        """Create structured UDP packet metadata."""

        packet = IP(
            src="192.168.195.20",
            dst="192.168.195.130"
        ) / UDP(
            sport=53000,
            dport=53
        )

        return parse_packet(packet)


    def create_icmp_packet(self):
        """Create structured ICMP packet metadata."""

        packet = IP(
            src="192.168.195.20",
            dst="192.168.195.130"
        ) / ICMP(
            type=8,
            code=0
        )

        return parse_packet(packet)


    # 3. Database initialization tests

    def test_database_initialization(self):

        self.assertTrue(
            self.database_path.exists()
        )

        with closing(
            db_manager.get_connection()
        ) as connection:

            row = connection.execute(
                """
                SELECT name
                FROM sqlite_master
                WHERE type = 'table'
                AND name = 'packets'
                """
            ).fetchone()

        self.assertIsNotNone(row)
        self.assertEqual(row["name"], "packets")


    def test_repeated_initialization(self):

        packet_id = db_manager.insert_packet(
            self.create_tcp_packet()
        )

        with redirect_stdout(io.StringIO()):

            db_manager.initialize_database()

        self.assertEqual(
            db_manager.get_packet_count(),
            1
        )

        self.assertIsNotNone(
            db_manager.get_packet_by_id(packet_id)
        )


    def test_database_indexes(self):

        expected_indexes = {
            "idx_packets_timestamp",
            "idx_packets_source_ip",
            "idx_packets_destination_ip",
            "idx_packets_protocol",
            "idx_packets_destination_port"
        }

        with closing(
            db_manager.get_connection()
        ) as connection:

            rows = connection.execute(
                "PRAGMA index_list(packets)"
            ).fetchall()

        actual_indexes = {
            row["name"] for row in rows
        }

        self.assertTrue(
            expected_indexes.issubset(actual_indexes)
        )


    # 4. Packet insertion tests

    def test_tcp_packet_insertion(self):

        packet_data = self.create_tcp_packet()

        packet_id = db_manager.insert_packet(
            packet_data
        )

        stored_packet = db_manager.get_packet_by_id(
            packet_id
        )

        self.assertEqual(packet_id, 1)

        self.assertEqual(
            stored_packet,
            {"id": packet_id, **packet_data}
        )


    def test_udp_packet_insertion(self):

        packet_data = self.create_udp_packet()

        packet_id = db_manager.insert_packet(
            packet_data
        )

        stored_packet = db_manager.get_packet_by_id(
            packet_id
        )

        self.assertEqual(
            stored_packet,
            {"id": packet_id, **packet_data}
        )

        self.assertIsNone(
            stored_packet["tcp_flags"]
        )


    def test_icmp_packet_insertion(self):

        packet_data = self.create_icmp_packet()

        packet_id = db_manager.insert_packet(
            packet_data
        )

        stored_packet = db_manager.get_packet_by_id(
            packet_id
        )

        self.assertEqual(
            stored_packet,
            {"id": packet_id, **packet_data}
        )

        self.assertIsNone(
            stored_packet["source_port"]
        )

        self.assertIsNone(
            stored_packet["destination_port"]
        )


    # 5. Packet retrieval tests

    def test_packet_retrieval_by_id(self):

        packet_id = db_manager.insert_packet(
            self.create_tcp_packet()
        )

        result = db_manager.get_packet_by_id(
            packet_id
        )

        self.assertIsNotNone(result)
        self.assertEqual(result["id"], packet_id)
        self.assertEqual(result["protocol"], "TCP")


    def test_missing_packet_retrieval(self):

        result = db_manager.get_packet_by_id(999)

        self.assertIsNone(result)


    def test_recent_packet_ordering(self):

        db_manager.insert_packet(
            self.create_tcp_packet()
        )

        db_manager.insert_packet(
            self.create_udp_packet()
        )

        db_manager.insert_packet(
            self.create_icmp_packet()
        )

        results = db_manager.get_recent_packets(2)

        packet_ids = [
            packet["id"] for packet in results
        ]

        self.assertEqual(packet_ids, [3, 2])
        self.assertEqual(len(results), 2)


    def test_empty_database_retrieval(self):

        self.assertEqual(
            db_manager.get_recent_packets(),
            []
        )

        self.assertEqual(
            db_manager.get_packet_count(),
            0
        )


    def test_packet_count(self):

        db_manager.insert_packet(
            self.create_tcp_packet()
        )

        db_manager.insert_packet(
            self.create_udp_packet()
        )

        db_manager.insert_packet(
            self.create_icmp_packet()
        )

        self.assertEqual(
            db_manager.get_packet_count(),
            3
        )


    # 6. Input validation tests

    def test_invalid_retrieval_limit(self):

        invalid_limits = [
            0,
            -1,
            1001,
            "10",
            1.5,
            None,
            True
        ]

        for limit in invalid_limits:

            with self.subTest(limit=limit):

                with self.assertRaises(ValueError):

                    db_manager.get_recent_packets(limit)


    def test_valid_retrieval_limit(self):

        for limit in [1, 50, 1000]:

            with self.subTest(limit=limit):

                self.assertEqual(
                    db_manager.get_recent_packets(limit),
                    []
                )


    # 7. Database constraint tests

    def test_invalid_port_number(self):

        for field in [
            "source_port",
            "destination_port"
        ]:

            for value in [-1, 65536]:

                with self.subTest(
                    field=field,
                    value=value
                ):

                    packet_data = self.create_tcp_packet()

                    packet_data[field] = value

                    with self.assertRaises(
                        sqlite3.IntegrityError
                    ):

                        db_manager.insert_packet(
                            packet_data
                        )

        self.assertEqual(
            db_manager.get_packet_count(),
            0
        )


    def test_negative_packet_size(self):

        packet_data = self.create_tcp_packet()

        packet_data["packet_size"] = -100

        with self.assertRaises(
            sqlite3.IntegrityError
        ):

            db_manager.insert_packet(packet_data)

        self.assertEqual(
            db_manager.get_packet_count(),
            0
        )


    def test_missing_required_values(self):

        required_fields = [
            "timestamp",
            "protocol",
            "packet_size"
        ]

        for field in required_fields:

            with self.subTest(field=field):

                packet_data = self.create_tcp_packet()

                packet_data[field] = None

                with self.assertRaises(
                    sqlite3.IntegrityError
                ):

                    db_manager.insert_packet(
                        packet_data
                    )

        self.assertEqual(
            db_manager.get_packet_count(),
            0
        )


    def test_invalid_icmp_values(self):

        for field in ["icmp_type", "icmp_code"]:

            for value in [-1, 256]:

                with self.subTest(
                    field=field,
                    value=value
                ):

                    packet_data = self.create_icmp_packet()

                    packet_data[field] = value

                    with self.assertRaises(
                        sqlite3.IntegrityError
                    ):

                        db_manager.insert_packet(
                            packet_data
                        )

        self.assertEqual(
            db_manager.get_packet_count(),
            0
        )


    # 8. Security and integrity tests

    def test_parameterized_query_security(self):

        packet_data = self.create_tcp_packet()

        test_value = "test' OR '1'='1"

        packet_data["source_ip"] = test_value

        packet_id = db_manager.insert_packet(
            packet_data
        )

        stored_packet = db_manager.get_packet_by_id(
            packet_id
        )

        self.assertEqual(
            stored_packet["source_ip"],
            test_value
        )

        self.assertIsNone(
            db_manager.get_packet_by_id("1 OR 1=1")
        )

        self.assertEqual(
            db_manager.get_packet_count(),
            1
        )


    def test_database_integrity(self):

        db_manager.insert_packet(
            self.create_tcp_packet()
        )

        with closing(
            db_manager.get_connection()
        ) as connection:

            result = connection.execute(
                "PRAGMA integrity_check"
            ).fetchone()

        self.assertEqual(result[0], "ok")


if __name__ == "__main__":
    unittest.main(verbosity=2)