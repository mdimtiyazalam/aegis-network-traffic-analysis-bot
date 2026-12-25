import sqlite3

from contextlib import closing

from config.settings import (
    DATABASE_DIRECTORY,
    DATABASE_PATH,
    SCHEMA_PATH,
    DATABASE_TIMEOUT
)


def get_connection():
    """Create and return a SQLite database connection."""

    connection = sqlite3.connect(
        DATABASE_PATH,
        timeout=DATABASE_TIMEOUT
    )

    connection.row_factory = sqlite3.Row

    return connection


def initialize_database():
    """Initialize the database using the SQL schema."""

    DATABASE_DIRECTORY.mkdir(
        parents=True,
        exist_ok=True
    )

    schema = SCHEMA_PATH.read_text(
        encoding="utf-8"
    )

    with closing(get_connection()) as connection:

        connection.executescript(schema)

        connection.commit()

    print("=" * 60)
    print("Network Traffic Analysis Bot")
    print("Database Initialization")
    print("=" * 60)

    print(f"Database path: {DATABASE_PATH}")
    print(f"Schema path: {SCHEMA_PATH}")
    print("Database initialized successfully.")

    print("=" * 60)


def insert_packet(packet_data):
    """Store structured packet metadata in the database."""

    query = """
        INSERT INTO packets (
            timestamp,
            source_ip,
            destination_ip,
            protocol,
            source_port,
            destination_port,
            packet_size,
            tcp_flags,
            icmp_type,
            icmp_code
        )
        VALUES (
            :timestamp,
            :source_ip,
            :destination_ip,
            :protocol,
            :source_port,
            :destination_port,
            :packet_size,
            :tcp_flags,
            :icmp_type,
            :icmp_code
        )
    """

    with closing(get_connection()) as connection:

        cursor = connection.execute(
            query,
            packet_data
        )

        connection.commit()

        return cursor.lastrowid


def get_packet_by_id(packet_id):
    """Retrieve a single packet using its unique ID."""

    query = """
        SELECT *
        FROM packets
        WHERE id = ?
    """

    with closing(get_connection()) as connection:

        row = connection.execute(
            query,
            (packet_id,)
        ).fetchone()

        if row is None:
            return None

        return dict(row)


def get_recent_packets(limit=50):
    """Retrieve recently stored packets."""

    if (
        type(limit) is not int
        or limit < 1
        or limit > 1000
    ):
        raise ValueError(
            "Limit must be an integer between 1 and 1000."
        )

    query = """
        SELECT *
        FROM packets
        ORDER BY id DESC
        LIMIT ?
    """

    with closing(get_connection()) as connection:

        rows = connection.execute(
            query,
            (limit,)
        ).fetchall()

        return [dict(row) for row in rows]


def get_packet_count():
    """Return the total number of stored packets."""

    query = """
        SELECT COUNT(*) AS total
        FROM packets
    """

    with closing(get_connection()) as connection:

        row = connection.execute(
            query
        ).fetchone()

        return row["total"]


if __name__ == "__main__":
    initialize_database()