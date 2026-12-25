from config.settings import (
    MANAGEMENT_HOST_IP,
    MONITORING_SERVER_IP,
    MANAGEMENT_SSH_PORT,
    EXCLUDE_MANAGEMENT_SSH,
    CAPTURE_LEVEL_SSH_EXCLUSION
)


def build_capture_filter():
    """Build a BPF expression for capture-level traffic filtering."""

    # Respect the management SSH exclusion settings
    if not EXCLUDE_MANAGEMENT_SSH:
        return None

    if not CAPTURE_LEVEL_SSH_EXCLUSION:
        return None

    # Identify incoming management SSH traffic
    incoming_ssh = (
        f"(src host {MANAGEMENT_HOST_IP} "
        f"and dst host {MONITORING_SERVER_IP} "
        f"and dst port {MANAGEMENT_SSH_PORT})"
    )

    # Identify outgoing management SSH traffic
    outgoing_ssh = (
        f"(src host {MONITORING_SERVER_IP} "
        f"and dst host {MANAGEMENT_HOST_IP} "
        f"and src port {MANAGEMENT_SSH_PORT})"
    )

    # Exclude management SSH in both directions
    capture_filter = (
        f"not (ip and tcp and "
        f"({incoming_ssh} or {outgoing_ssh}))"
    )

    return capture_filter