import os
import subprocess

from capture.bpf_filter import build_capture_filter

from config.settings import (
    DUMPCAP_PATH,
    CAPTURE_INTERFACE,
    CAPTURE_TIMEOUT,
    CAPTURE_PROMISCUOUS_MODE,
    DUMPCAP_SHUTDOWN_TIMEOUT
)


def build_dumpcap_command():
    """Build the command used to launch Dumpcap."""

    # Verify Dumpcap availability
    if not os.path.isfile(DUMPCAP_PATH):
        raise FileNotFoundError(
            f"Dumpcap executable not found: {DUMPCAP_PATH}"
        )

    # Verify executable permissions
    if not os.access(DUMPCAP_PATH, os.X_OK):
        raise PermissionError(
            f"Dumpcap is not executable: {DUMPCAP_PATH}"
        )

    # Base capture command
    command = [
        DUMPCAP_PATH,
        "-i",
        CAPTURE_INTERFACE
    ]

    # Disable promiscuous mode when configured
    if not CAPTURE_PROMISCUOUS_MODE:
        command.append("-p")

    # Configure capture duration
    if CAPTURE_TIMEOUT > 0:
        command.extend([
            "-a",
            f"duration:{CAPTURE_TIMEOUT}"
        ])

    # Apply capture-level BPF filtering
    capture_filter = build_capture_filter()

    if capture_filter:
        command.extend([
            "-f",
            capture_filter
        ])

    # Configure binary PCAP streaming
    command.extend([
        "-P",
        "-q",
        "-w",
        "-"
    ])

    return command


def start_dumpcap():
    """Launch Dumpcap and return its process object."""

    command = build_dumpcap_command()

    process = subprocess.Popen(
        command,
        stdout=subprocess.PIPE,
        stderr=None,
        stdin=subprocess.DEVNULL,
        shell=False,
        start_new_session=True
    )

    return process


def stop_dumpcap(process):
    """Stop Dumpcap and release its resources."""

    if process is None:
        return None

    try:

        # Check whether Dumpcap is still running
        if process.poll() is None:

            # Request process termination
            process.terminate()

            try:
                process.wait(
                    timeout=DUMPCAP_SHUTDOWN_TIMEOUT
                )

            except subprocess.TimeoutExpired:

                # Force termination if necessary
                process.kill()
                process.wait()

        return process.returncode

    finally:

        # Release the binary output stream
        if process.stdout is not None:
            process.stdout.close()