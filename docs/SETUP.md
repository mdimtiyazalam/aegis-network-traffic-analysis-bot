# AEGIS lab setup

I tested on Ubuntu with Python 3.12.3 and Scapy 2.8.0. Use a fresh checkout and an ordinary user account. The demo uses synthetic data in temporary storage. The steps below do not install system services.

## Run a synthetic investigation

From the project root on Linux, with Python and venv available, run:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
cp -n config/settings.example.py config/settings.py
python aegis_spike_lab.py --port 8083
```

Open http://127.0.0.1:8083/ in a local browser or through a local SSH port forward. Select Security alerts and inspect the unusual host packet count. Compare the count with the median and check how much of the interval was analysed. Ask NOESIS to explain the alert. Keep the session key private. Ctrl+C closes the demo and removes its temporary history.

## Reproduce the checks

Run the tests with the example addresses before customising settings. Some tests use the original lab subnet as a fixture.

```bash
python -m unittest discover -s tests
```

With Node.js available, also run the browser logic tests in a terminal:

```bash
for test in tests/noesis_*.test.cjs; do node "$test" || break; done
```

## Optional live lab

Use only a network you are authorised to monitor. Configure dumpcap for non-root capture on the lab machine. Verify the intended interface with `dumpcap -D`. Edit the ignored `config/settings.py` to select the interface, executable path, lab subnet, server, test host, SSH management host and port. The example values must be checked against your network. The SSH filter covers the configured endpoints only.

Run one monitor at a time. Skip the following commands if systemd already manages the monitor and dashboard. Otherwise use separate terminals in the project with the virtual environment activated:

```bash
umask 077
python -m agent.aegis_stream
```

```bash
python -m agent.heartbeat
python -m dashboard.server --port 8080
```

Open http://127.0.0.1:8080/ and compare the heartbeat, detection runs and stored packets. After generating permitted lab traffic, allow one 30-second window plus processing time. Traffic history uses UTC. The daily report timer uses Indian local time.

## Optional service examples

The six files in `deployment/examples/` are templates. Copy them outside this checkout, remove the final .in extension and substitute @USER@ and @GROUP@ with the non-root account and group and @PROJECT@ with an absolute project path without spaces. Check the wireshark group, permissions, Python path and schedules on your machine. Review the rendered units with systemd-analyze verify before installing. The monitor template already uses persistent capture. Do not add the old override on top. The spike timer runs a service that can write alerts. The daily timer writes private reports.

## Capture limits

The reader stores accepted packets as they arrive. Analysis uses adjacent half-open windows with a two-second delay for writes. A late packet can remain in history without changing a completed detection. Busy links, buffering or restarts can affect coverage. The original bounded capture command remains available separately. No raw captures, database copies or generated reports belong in a public commit.
