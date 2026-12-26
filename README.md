<img src="dashboard/static/aegis-red.svg" width="80" alt="AEGIS">

# AEGIS — Network traffic analysis bot

I built AEGIS to follow network activity from the moment a packet reaches my Ubuntu lab server to the moment I can investigate it on a dashboard. I used a second VM running Kali Linux to generate controlled traffic.

## What I built

- A persistent dumpcap process feeds a Python reader. Scapy extracts metadata such as addresses, ports, protocol, packet length and ICMP type.
- SQLite stores packet metadata, detection runs and alerts. The dashboard lets me inspect hosts, peers and traffic history, then export an HTML report.
- NOESIS answers questions locally using dashboard data and networking lessons. It can explain a protocol or report counts for a selected host and time range.
- A separate operator workflow records investigation notes and status changes. I used synthetic alerts to practise reviewing and resolving findings.

## Architecture

```mermaid
flowchart TD
    NIC[Lab interface] --> DC[dumpcap]
    DC --> Reader[Scapy reader and filters]
    Reader --> DB[(SQLite)]
    DB --> Worker[30-second analysis]
    Worker -->|Runs and alerts| DB
    DB --> Spike[Five-minute host review]
    Spike -->|Findings| DB
    DB --> UI[Local dashboard]
    UI --> Bot[NOESIS]
    DB --> Reports[HTML reports]
```

## The capture gap I investigated

Kali received all ten replies in my first ping test, but the database held only eight requests and eight replies. I compared packet timestamps with the service journal. The missing pairs occurred around a dumpcap restart. The logs showed a gap between analysis windows, although I couldn't establish exactly where each packet was lost.

I changed the monitor to keep dumpcap running while Python analysed consecutive windows. In the follow-up test, I checked the process ID before and after sending 40 pings over about 40 seconds.

| Lab test | Expected ICMP | Stored ICMP | Stored share |
|---|---:|---:|---:|
| Original capture loop | 20 | 16 | 80% |
| Persistent capture | 80 | 80 | 100% |

The second test also recorded eight ARP packets. The 88-packet dashboard total matched the protocol breakdown. These two small tests don't establish performance under high traffic. The database doesn't store ICMP sequence numbers, so I compared counts by host, direction and type.

## Environment and checks

I used Python 3.12.3, Scapy 2.8.0, SQLite, dumpcap and systemd on Ubuntu. My VM passed 497 Python tests. I checked the selected-range answers in the browser.

Start with the [synthetic demo and setup guide](docs/SETUP.md). It covers the example configuration, optional live capture and service templates. On my configured lab copy I use the following checks.

```bash
python -m unittest discover -s tests
python -m agent.heartbeat
python -m analysis.aegis_history --minutes 15
```

## Limits

The monitor can only analyse traffic visible on the selected interface after filtering. A quiet chart can reflect a monitoring gap. The experimental baseline needs at least 20 active five-minute intervals across three UTC dates in seven days, with at least 240 seconds analysed per qualifying interval. An unusual count is a reason to investigate. It cannot establish an attack on its own.
