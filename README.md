# TCP Flow Analyzer (analysis_pcap_tcp.py)

A Python program that analyzes a PCAP file and characterizes the TCP flows 
contained within it. The script parses Ethernet, IP, and TCP headers manually 
(using `dpkt` only to read raw packets from the capture file) and reports 
flow-level statistics: sequence/ack/window info, sender throughput, estimated 
congestion window growth, and retransmission counts.

## Requirements

- Python 3
- [`dpkt`](https://pypi.org/project/dpkt/)

Install dpkt with:

```
pip install dpkt
```

## Usage

```
python analysis_pcap_tcp.py <pcap_file> [--sender SENDER_IP] [--receiver RECEIVER_IP]
```

Examples:

```
# Auto-detect sender/receiver from the first SYN packet
python analysis_pcap_tcp.py assignment2.pcap

# Explicitly specify endpoints
python analysis_pcap_tcp.py assignment2.pcap --sender 130.245.145.12 --receiver 128.208.2.198

# Specify only one endpoint; the other is auto-detected
python analysis_pcap_tcp.py assignment2.pcap --sender 130.245.145.12
```

## Endpoint Configuration

The sender and receiver IP addresses are **not hardcoded**. They can be 
provided in two ways:

1. **Explicit flags** — pass `--sender` and/or `--receiver` on the command 
   line to specify either or both addresses directly.
2. **Auto-detection** — if either flag is omitted, the script scans the pcap 
   for the first packet with the `SYN` flag set (and `ACK` not set), and uses 
   its source IP as the sender and its destination IP as the receiver. This 
   matches the assumption that the sender is the connection initiator and the 
   trace was captured at the sender.

If neither explicit values nor auto-detection succeed (e.g., no SYN-only 
packet is found in the file), the script exits with an error and prompts you 
to specify `--sender`/`--receiver` manually.

The resolved sender and receiver IPs are printed at the start of the output 
so you can confirm what was used for the analysis.

## How It Works

### Packet parsing

Each packet is read via `dpkt.pcap.Reader`, then manually parsed using custom 
header classes:

- `EthernetHeader` — extracts MAC addresses and EtherType, identifies IPv4.
- `IPHeader` — extracts protocol, header length, source/destination IPs.
- `TCPHeader` — extracts ports, sequence/ack numbers, flags, window size, and 
  payload.

Only IPv4/TCP traffic between the resolved sender and receiver IPs is 
considered; all other traffic is skipped.

### Flow identification

A TCP flow is uniquely identified by the 4-tuple:

```
(source port, source IP, destination port, destination IP)
```

A flow begins with a `SYN` and ends with a `FIN`. Multiple concurrent flows 
between the same two hosts (on different ports) are tracked independently.

Packets sent **from** the sender are stored as *data packets*; packets sent 
**from** the receiver (acks) are stored as *ack packets*.

## Output

For each TCP flow initiated by the sender (i.e., the flow's `SYN` originated 
from the sender IP), the script prints:

**(a) Flow identification**
The `(source port, source IP, destination port, destination IP)` tuple.

**(b) First two data transactions**
For the first two sender→receiver packets carrying payload after connection 
setup: sequence number, ack number, and receive window size.

**(c) Sender throughput**
Total TCP-level bytes (header + payload) sent, divided by the time between 
sending the first byte and receiving the corresponding final ACK. Reported in 
bytes/second.

**(d) Estimated congestion window growth**
The script estimates RTT from the first few data/ack pairs, then buckets 
bytes sent into successive RTT-length windows (up to 3). It reports the 
estimated bytes/packets per window and comments on whether growth looks 
exponential (slow start), linear (congestion avoidance), or flat.

> Note: Congestion window size is not directly observable in a packet trace; 
> this is an empirical approximation based on bytes sent per RTT interval.

**(e) Retransmissions**
Counts retransmitted segments and classifies the cause:
- **Triple duplicate ACK** — 3+ duplicate ACKs (ack number equal to the 
  retransmitted segment's starting sequence number) observed before the 
  retransmission.
- **Timeout** — the gap between the original transmission and retransmission 
  exceeds an estimated timeout threshold (`2 × estimated RTT`, bounded between 
  1 and 60 seconds).
- **Other** — retransmissions that don't fit either category above are counted 
  separately and flagged with a note, per the assignment requirements.

## Limitations

- Only IPv4/TCP traffic between the two specified/detected endpoints is 
  analyzed.
- Auto-detection assumes the first SYN-only packet in the trace belongs to 
  the connection of interest; for traces with multiple unrelated connections, 
  use `--sender`/`--receiver` to specify endpoints explicitly.
- RTT and congestion window estimates are heuristic approximations derived 
  from the trace, not exact values reported by the OS/TCP stack.
- Assumes packets within the pcap are in chronological order (standard for 
  pcap captures).
