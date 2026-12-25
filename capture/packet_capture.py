import json
import os
import sqlite3

from scapy.all import PcapReader

from analysis.packet_parser import parse_packet
from capture.packet_filter import should_capture_packet
from capture.bpf_filter import build_capture_filter

from capture.dumpcap_manager import (
    start_dumpcap,
    stop_dumpcap
)

from database import db_manager

from config.settings import (
    CAPTURE_INTERFACE,
    CAPTURE_PACKET_COUNT,
    CAPTURE_TIMEOUT,
    CAPTURE_PROMISCUOUS_MODE,
    EXCLUDE_MANAGEMENT_SSH,
    DUMPCAP_SHUTDOWN_TIMEOUT,
    DISPLAY_PACKET_DETAILS,
    ENABLE_DATABASE_STORAGE
)


def process_packet(packet):
    """Extract and optionally display packet metadata."""

    packet_data = parse_packet(packet)

    if DISPLAY_PACKET_DETAILS:

        print(json.dumps(packet_data, indent=4))
        print("-" * 60)

    return packet_data


def store_packet(packet_data):
    """Store structured packet metadata in SQLite."""

    packet_id = db_manager.insert_packet(packet_data)

    if DISPLAY_PACKET_DETAILS:

        print(f"Stored packet ID: {packet_id}")
        print("-" * 60)

    return packet_id


def start_capture():
    """Capture, process and optionally store live packets."""

    process = None

    received = 0
    processed = 0
    excluded = 0

    stored = 0
    storage_failed = 0

    stop_reason = "Capture stream ended"
    exit_code = None

    print("=" * 60)
    print("Network Traffic Analysis Bot")
    print("Live Packet Capture Engine")
    print("=" * 60)

    print("Capture backend: Dumpcap")
    print("Packet decoder: Scapy")
    print(f"Python user ID: {os.getuid()}")
    print(f"Interface: {CAPTURE_INTERFACE}")

    print(
        f"Packet limit: "
        f"{CAPTURE_PACKET_COUNT or 'Unlimited'}"
    )

    print(
        f"Timeout: "
        f"{CAPTURE_TIMEOUT or 'Unlimited'}"
        f"{' seconds' if CAPTURE_TIMEOUT else ''}"
    )

    print(
        f"Promiscuous mode: "
        f"{'Enabled' if CAPTURE_PROMISCUOUS_MODE else 'Disabled'}"
    )

    print(
        f"Management SSH exclusion: "
        f"{'Enabled' if EXCLUDE_MANAGEMENT_SSH else 'Disabled'}"
    )

    capture_filter = build_capture_filter()

    print(
        f"Capture-level BPF filtering: "
        f"{'Enabled' if capture_filter else 'Disabled'}"
    )

    print(
        f"Packet details: "
        f"{'Enabled' if DISPLAY_PACKET_DETAILS else 'Disabled'}"
    )

    print(
        f"Database storage: "
        f"{'Enabled' if ENABLE_DATABASE_STORAGE else 'Disabled'}"
    )

    if ENABLE_DATABASE_STORAGE:

        print(f"Database path: {db_manager.DATABASE_PATH}")

    print("-" * 60)

    try:

        # Prevent unnecessary root execution
        if os.getuid() == 0:
            raise PermissionError(
                "Run the capture engine as a normal user."
            )

        # Validate capture configuration
        if CAPTURE_PACKET_COUNT < 0:
            raise ValueError(
                "Packet count cannot be negative."
            )

        if CAPTURE_TIMEOUT < 0:
            raise ValueError(
                "Capture timeout cannot be negative."
            )

        # Initialize database before starting capture
        if ENABLE_DATABASE_STORAGE:

            db_manager.initialize_database()

            print("Packet storage is ready.")
            print("-" * 60)

        # Launch the Dumpcap child process
        process = start_dumpcap()

        print(f"Dumpcap process ID: {process.pid}")
        print("Live packet capture started.")
        print("-" * 60)

        # Decode packets directly from the binary stream
        with PcapReader(process.stdout) as reader:

            for packet in reader:

                received += 1

                # Apply secondary application-level filtering
                if not should_capture_packet(packet):

                    excluded += 1
                    continue

                # Extract structured packet metadata
                packet_data = process_packet(packet)

                processed += 1

                # Store accepted packets when enabled
                if ENABLE_DATABASE_STORAGE:

                    try:

                        store_packet(packet_data)

                        stored += 1

                    except sqlite3.Error as error:

                        storage_failed += 1

                        raise RuntimeError(
                            f"Packet storage failed: {error}"
                        ) from error

                # Stop when the accepted packet limit is reached
                if (
                    CAPTURE_PACKET_COUNT > 0
                    and processed >= CAPTURE_PACKET_COUNT
                ):

                    stop_reason = "Packet limit reached"
                    break

        # Verify natural process completion
        if stop_reason == "Capture stream ended":

            exit_code = process.wait(
                timeout=DUMPCAP_SHUTDOWN_TIMEOUT
            )

            if exit_code != 0:

                raise RuntimeError(
                    f"Dumpcap exited with code {exit_code}."
                )

            stop_reason = "Capture stream completed"

    except KeyboardInterrupt:

        stop_reason = "Stopped by user"

        print("\nKeyboard interruption received.")

    except Exception as error:

        stop_reason = "Capture error"

        print(f"\nCapture error: {error}")

        raise

    finally:

        # Ensure Dumpcap does not remain running
        if process is not None:

            exit_code = stop_dumpcap(process)

        # Display final capture statistics
        print("=" * 60)
        print("Capture Statistics")
        print("=" * 60)

        print(f"Packets received:  {received}")
        print(f"Packets processed: {processed}")
        print(f"Packets excluded:  {excluded}")

        print("-" * 60)

        print(f"Packets stored:    {stored}")
        print(f"Storage failures:  {storage_failed}")

        print("-" * 60)

        print(f"Stop reason: {stop_reason}")
        print(f"Dumpcap exit code: {exit_code}")

        print("=" * 60)


    # Return completed capture statistics

    return {
        "packets_received": received,
        "packets_processed": processed,
        "packets_excluded": excluded,
        "packets_stored": stored,
        "storage_failures": storage_failed,
        "stop_reason": stop_reason,
        "exit_code": exit_code
    }


if __name__ == "__main__":
    start_capture()