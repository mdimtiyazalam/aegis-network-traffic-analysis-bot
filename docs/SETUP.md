# How I run AEGIS

I used Ubuntu Server with Python 3.12.3 and Scapy 2.8.0. If you just want to see what the dashboard does, I’d start with the demo. You can try it without setting up a second VM or installing any services.

## Try the demo

I run these commands from the project folder with a regular user account. You’ll need Python 3 and its venv module.

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
cp -n config/settings.example.py config/settings.py
python aegis_alert_lab.py --port 8081
```

Open http://127.0.0.1:8081/ and look for **Synthetic demo**. I use VS Code over SSH, so I forward the port to my computer when I’m working on the VM.

Go to **Security alerts**, click **Inspect** and compare the observed values with the thresholds. Then open NOESIS and ask “Explain the alert.” This is the SYN example from my README.

Press Ctrl+C in the terminal to close the demo and remove its temporary data. To try a different example, run this next.

```bash
python aegis_spike_lab.py --port 8083
```

Open http://127.0.0.1:8083/ and inspect the unusual packet count. I check the host’s usual count and how much of that five-minute interval AEGIS analysed. Keep the session key private. Press Ctrl+C when you’re done.

## Run the tests

I’d run these before changing the example addresses. Some tests use the original lab subnet.

```bash
python -m unittest discover -s tests
```

If you have Node.js installed, you can also check the JavaScript that handles NOESIS replies.

```bash
for test in tests/noesis_*.test.cjs; do node "$test" || break; done
```

## Monitor your own lab

Only capture traffic you have permission to monitor. I configured dumpcap so my regular Ubuntu account could capture packets. I used `dumpcap -D` to find the interface connected to Kali.

In `config/settings.py`, check the interface, dumpcap path, subnet, server address, test host and SSH management address and port. My interface was `ens37`. Yours may be different. The SSH exclusion only covers the endpoints you configure.

If systemd already runs your monitor and dashboard, skip the manual startup below. Running a second monitor can interfere with your test.

**Terminal 1** — Start the monitor from the project folder.

```bash
source .venv/bin/activate
umask 077
python -m agent.aegis_stream
```

**Terminal 2** — Check the heartbeat and start the dashboard.

```bash
source .venv/bin/activate
python -m agent.heartbeat
python -m dashboard.server --port 8080
```

Open http://127.0.0.1:8080/. After sending a few pings from your test VM, give AEGIS a full 30-second window plus processing time. Check **Captured packets** and **Detection runs**. If the latest run shows zero, look at the timestamps. Your packets may be in the previous run.

## How I keep it running

I included six templates in [deployment/examples](../deployment/examples/). To adapt them, copy them outside the project, drop the final `.in` and replace `@USER@` and `@GROUP@` with your non-root account and group. Use an absolute path without spaces for `@PROJECT@`.

Check the wireshark group, file permissions, Python path and schedules. Run `systemd-analyze verify` on the finished unit files before installing them. The monitor template already uses persistent capture, so leave out the old override.

Traffic history uses UTC. I scheduled my daily report in Indian local time. The daily timer generates private reports and the spike timer runs a service that can write alerts.

## A detail about timing

The reader saves accepted packets as they arrive. Each analysis window includes its start time and excludes its end time. AEGIS waits two seconds for writes before analysing the window. A late packet can appear in history after that run is complete, and the finished result won’t change.

Buffering, busy links and restarts can affect coverage. I kept the original bounded capture command available separately. Keep your local settings, raw captures, database and generated reports out of public commits.
