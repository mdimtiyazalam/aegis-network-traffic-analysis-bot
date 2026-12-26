<img src="dashboard/static/aegis-red.svg" width="80" alt="AEGIS">

# AEGIS — Network Traffic Analysis Bot

When I was working on my Wireshark lab, I used to capture packets and go through them myself. That got me thinking. What if I could leave a bot running on my Ubuntu Server and come back later to see what happened on my network?

That’s how I started AEGIS. I also wanted to ask simple questions like “How many ICMP packets did Kali send and receive?” or “What should I investigate first?” So I built NOESIS into the dashboard.

![AEGIS showing a burst of traffic from my ping test](docs/screenshots/03-aegis-dashboard-dark.png)

[How to run AEGIS](docs/SETUP.md) · [Screenshots from my lab](docs/GALLERY.md)

## The first thing I had to figure out

I sent 10 pings from Kali Linux to Ubuntu. Kali showed 10 replies and 0% packet loss. When I checked my database, I found only 8 requests and 8 replies.

So where did the other 4 packets go?

I compared the packet timestamps with the Ubuntu service logs. There was a gap around the time my bot restarted dumpcap between analysis windows. I couldn’t tell exactly where each packet was missed, but I had a way to test my theory.

I changed the bot to keep dumpcap running while Python analysed the traffic in 30-second windows. Then I sent 40 pings and checked that dumpcap still had the same process ID afterwards.

| Test | ICMP packets I expected | ICMP packets AEGIS stored |
|---|---:|---:|
| First attempt, 10 pings | 20 | 16 |
| After the change, 40 pings | 80 | 80 |

The dashboard actually showed **88 packets** the second time. The other 8 were ARP. That’s why I checked the protocol, direction and ICMP type before comparing the numbers. I didn’t store ICMP sequence numbers, so I could compare the counts but couldn’t match every reply individually.

## How it works

I used two VMs on a host-only network. Kali generated the test traffic. Ubuntu ran AEGIS on the `ens37` interface. I was also using SSH through VS Code, so I filtered out that management connection.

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
    DB --> Baseline[Seven-day host baseline]
    Baseline --> UI
    UI --> Bot[NOESIS]
    DB --> Reports[HTML reports]
    DB --> Operator[Operator review]
    Operator -->|Status and notes| DB
```

Scapy reads the packets from dumpcap. I store details like the IP addresses, ports, protocol, packet size and TCP flags in SQLite. I can open a detection run later and see what the bot analysed and which thresholds it used.

I use the dashboard to review findings. I kept it read-only and added a separate operator tool for investigation notes and status changes. NOESIS answers questions locally using the dashboard data and a built-in networking guide.

## What I tested between Kali and Ubuntu

**ICMP.** In another test I sent 20 pings. NOESIS showed 44 packets for Kali in the selected range. When I asked for ICMP specifically, it returned 40. The other 4 were ARP.

**TCP.** My first connection to port 9090 timed out even though I could ping Ubuntu. I checked the listener, the firewall rules and the packets AEGIS recorded. I could see seven SYN packets from Kali and no reply in that capture. After I temporarily allowed the test connection, I could follow the handshake, the messages in both directions and the connection closing. AEGIS stored 10 packets for that exchange. I removed the temporary rule afterwards.

**UDP.** I switched the roles and ran the server on Kali. Ubuntu sent a message to port 9091 and Kali replied. AEGIS stored two packets, 65 bytes and 82 bytes. The reply came from my Python program. UDP didn’t need a handshake.

## How I tested the alerts

I wanted to see how AEGIS would explain an alert without mixing test records into my live traffic history. I used a temporary database with 100 synthetic TCP SYN records covering 10 seconds.

![NOESIS explaining why the SYN rule triggered in the demo](docs/screenshots/10-noesis-protocol-guide.png)

The rule needed at least 100 initial SYN packets and an average of 10 per second. My sample matched both limits exactly. AEGIS raised one Medium alert in the demo. The live database still had zero alerts.

One detail I wanted NOESIS to explain was that 100 SYN packets don’t mean 100 successful connections. I’d already seen how one connection attempt could produce several SYN packets when it timed out.

## What does “Learning” mean on my dashboard?

I wanted AEGIS to compare a device’s traffic with its own past activity. For that, I count packets in five-minute intervals over the previous seven days. An interval counts towards the baseline if it has at least one packet involving that host and at least 240 seconds of analysis coverage.

In [this screenshot](docs/screenshots/06-host-baseline.png), Kali had activity on all three required UTC dates but only 9 of the 20 active intervals it needed. The latest five minutes had 130 packets. I kept those five minutes separate so the bot wouldn’t use the activity it was checking to decide what was usual.

## What I can tell from a report

My [24-hour report for Kali](docs/screenshots/11-traffic-report.png) shows 271 packets and 24,144 bytes. The number I’d check before drawing any conclusions is **18 of 24 hours without a recorded detection run**. I can’t say the network was quiet during those hours.

AEGIS can only analyse traffic visible on the selected interface after filtering. My ping tests were small. I haven’t established how much traffic the bot can handle before it starts missing packets.

## Running it yourself

I used Ubuntu Server, Python 3.12.3, Scapy 2.8.0, SQLite, dumpcap and systemd. The [setup guide](docs/SETUP.md) starts with a demo you can run without capturing traffic.

I ran the full Python test suite on Ubuntu after the final dashboard changes. All 497 tests passed.

```bash
python -m unittest discover -s tests
```
