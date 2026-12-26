# AEGIS lab screenshots

I took these screenshots while testing AEGIS between Kali Linux and Ubuntu Server. The times are in UTC. I’ve grouped the synthetic examples separately so you can see which results came from the two VMs.

## Dashboard themes

### Soft theme

I use the overview to check how many packets I’ve stored and what happened in the last 30 runs.

![Soft theme](screenshots/01-aegis-dashboard-soft.png)

### Glass theme

I kept the same layout in Glass so I could switch themes without having to look for the controls again.

![Glass theme](screenshots/02-aegis-dashboard-glass.png)

### Soft theme in dark mode

The spike came from my ping test. The latest run shows zero because the test had already finished.

![Soft theme in dark mode](screenshots/03-aegis-dashboard-dark.png)

## Live lab observations

### ICMP and ARP between the two VMs

Look at packets 1055 and 1056. Those are ARP packets mixed in with the ICMP traffic from my ping test.

![ICMP and ARP between the two VMs](screenshots/04-captured-packets.png)

### Kali traffic over 24 hours

I filtered the last 24 hours by Kali’s IP. The 227 packets matched that host. The 540 detection runs covered all hosts.

![Kali traffic over 24 hours](screenshots/05-traffic-history.png)

### Baseline learning progress

Kali had enough active days. It still needed 11 more qualifying five-minute intervals.

![Baseline learning progress](screenshots/06-host-baseline.png)

### Hourly packet counts and monitoring gaps

I added the stripes under the bars to show where AEGIS had no recorded run. An empty bar on its own didn’t tell me that.

![Hourly packet counts and monitoring gaps](screenshots/05a-packet-activity.png)

### Four packets in one 30-second analysis window

I opened this run to check the packet count, hosts, flows and the exact settings AEGIS used.

![Four packets in one 30-second analysis window](screenshots/07-detection-run.png)

## Synthetic alert investigation

### Synthetic SYN alert and rule thresholds

I put 100 SYN records into a temporary database. Both measurements landed exactly on the rule’s minimums.

![Synthetic SYN alert and rule thresholds](screenshots/08-security-alert-demo.png)

### NOESIS investigating a synthetic finding

I asked NOESIS where to start. It pointed me to the host and the ten seconds I needed to review.

![NOESIS investigating a synthetic finding](screenshots/09-noesis-investigation.png)

### NOESIS explaining the demo and TCP SYN

I followed up with “What is a SYN packet?” so I could read the explanation alongside the finding.

![NOESIS explaining the demo and TCP SYN](screenshots/10-noesis-protocol-guide.png)

## Exported report

### HTML report for the Kali host

I exported this report about 14 minutes after loading the history view above. The 24-hour window had moved forward. This time it included 271 packets.

![HTML report for the Kali host](screenshots/11-traffic-report.png)
