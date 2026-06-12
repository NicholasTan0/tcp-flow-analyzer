import dpkt
import socket
import sys
import struct
import argparse
from collections import defaultdict

TH_FIN = 0x01
TH_SYN = 0x02
TH_ACK = 0x10

class EthernetHeader:
    def __init__(self, data):
        self.dst_mac = data[0:6]
        self.src_mac = data[6:12]
        self.type = struct.unpack("!H", data[12:14])[0]
        self.payload = data[14:]

class IPHeader:
    def __init__(self, data):
        self.version = data[0] >> 4
        self.header_length = (data[0] & 0x0F) * 4
        self.type_of_service = data[1]
        self.total_length = struct.unpack("!H", data[2:4])[0]
        self.id = struct.unpack("!H", data[4:6])[0]
        self.flags_offset = struct.unpack("!H", data[6:8])[0]
        self.ttl = data[8]
        self.protocol = data[9]
        self.header_checksum = struct.unpack("!H", data[10:12])[0]
        self.src_ip = data[12:16]
        self.dst_ip = data[16:20]
        self.payload = data[self.header_length:]

class TCPHeader:
    def __init__(self, data):
        self.src_port = struct.unpack("!H", data[0:2])[0]
        self.dst_port = struct.unpack("!H", data[2:4])[0]
        self.sequence = struct.unpack("!I", data[4:8])[0]
        self.acknowledgement = struct.unpack("!I", data[8:12])[0]
        self.data_offset = (data[12] >> 4) * 4
        self.flags = data[13]
        self.window_size = struct.unpack("!H", data[14:16])[0]
        self.checksum = struct.unpack("!H", data[16:18])[0]
        self.urgent_pointer = struct.unpack("!H", data[18:20])[0]
        self.payload = data[self.data_offset:]
        self.total_length = len(data)

class TCPFlow:
    def __init__(self, src_port, src_ip, dst_port, dst_ip):
        self.src_port = src_port
        self.src_ip = src_ip
        self.dst_port = dst_port
        self.dst_ip = dst_ip
        self.syn = False
        self.fin = False
        self.syn_ack = False
        self.data_packets = []
        self.ack_packets = []
        self.first_byte_time = None
        self.last_ack_time = None
        self.total_bytes_sent = 0
        self.sent_segments = {}
        self.ack_counts = defaultdict(int)
        self.retransmission_triple_duplicate = 0
        self.retransmission_timeout = 0
        self.retransmission_other = 0
        self.rtt_samples = []
        self.estimated_rtt = None

    def add_data_packet(self, timestamp, seq, ack, win, payload_length, tcp_length):
        self.data_packets.append((timestamp, seq, ack, win, payload_length, tcp_length))
        self.total_bytes_sent += tcp_length

        if self.first_byte_time is None and payload_length > 0:
            self.first_byte_time = timestamp

    def add_ack_packet(self, timestamp, seq, ack, win):
        self.ack_packets.append((timestamp, seq, ack, win))
        self.last_ack_time = timestamp
        self.ack_counts[ack] += 1

    def sender_throughput(self):
        if not self.data_packets or not self.ack_packets:
            return 0

        first_data_time = None
        total_payload_bytes = 0
        last_seq_end = 0

        for ts, seq, _, _, payload_length, _ in self.data_packets:
            if payload_length > 0:
                if first_data_time is None:
                    first_data_time = ts
                total_payload_bytes += payload_length
                end_seq = seq + payload_length
                if end_seq > last_seq_end:
                    last_seq_end = end_seq

        if first_data_time is None:
            return 0

        last_ack_time = None
        for ack_ts, _, ack_num, _ in self.ack_packets:
            if ack_num >= last_seq_end:
                last_ack_time = ack_ts
                break

        if last_ack_time is None and self.ack_packets:
            last_ack_time = self.ack_packets[-1][0]

        if last_ack_time is None or last_ack_time <= first_data_time:
            return 0

        duration = last_ack_time - first_data_time
        return total_payload_bytes / duration

    def estimate_rtt(self):
        if not self.data_packets or not self.ack_packets:
            self.estimated_rtt = 0
            return self.estimated_rtt

        for data_ts, data_seq, _, _, data_payload, _ in self.data_packets[:10]:
            if data_payload == 0:
                continue
            expected_ack = data_seq + data_payload

            for ack_ts, _, ack_num, _ in self.ack_packets:
                if ack_num >= expected_ack and ack_ts > data_ts:
                    rtt = ack_ts - data_ts
                    self.rtt_samples.append(rtt)
                    break

            if len(self.rtt_samples) >= 3:
                break

        if self.rtt_samples:
            self.estimated_rtt = sum(self.rtt_samples) / len(self.rtt_samples)
        else:
            self.estimated_rtt = 0  # ensure this is never left as None

        return self.estimated_rtt

    def estimate_cwnd(self):
        if not self.data_packets:
            return []

        rtt = self.estimate_rtt()
        if rtt is None or rtt <= 0:
            rtt = 0.1

        data_pkts = []
        for ts, seq, _, _, payload_len, _ in self.data_packets:
            if payload_len > 0:
                data_pkts.append((ts, seq, payload_len))

        if len(data_pkts) < 3:
            return []

        start_time = data_pkts[0][0]
        windows = []

        for window_index in range(3):
            window_start = start_time + (window_index * rtt)
            window_end = window_start + rtt

            pkts_in_window = []
            for p in data_pkts:
                if window_start <= p[0] and p[0] < window_end:
                    pkts_in_window.append(p)

            if not pkts_in_window:
                break

            total_bytes = sum(p[2] for p in pkts_in_window)

            windows.append({
                'time': window_start,
                'bytes': total_bytes,
                'packets': len(pkts_in_window),
                'rtt_interval': window_index + 1
            })

        return windows

    def retransmissions(self):
        if not self.data_packets:
            return

        sent_seqs = {}

        for ts, seq, _, _, payload_len, _ in self.data_packets:
            if payload_len == 0:
                continue

            if seq not in sent_seqs:
                sent_seqs[seq] = []
            sent_seqs[seq].append((ts, payload_len))

        rtt = 0.1
        if self.estimated_rtt is not None and self.estimated_rtt > 0:
            rtt = self.estimated_rtt
        timeout_threshold = min(max(2 * rtt, 1), 60)

        for seq, transmissions in sent_seqs.items():
            if len(transmissions) <= 1:
                continue

            for i in range(1, len(transmissions)):
                prev_ts, prev_len = transmissions[i-1]
                curr_ts, curr_len = transmissions[i]
                time_diff = curr_ts - prev_ts

                duplicate_ack_count = 0
                # A duplicate ACK in response to this segment being lost
                # will re-acknowledge the byte just before this segment's
                # sequence number (i.e. ack_num == seq), not seq + len.
                expected_dup_ack = seq

                for ack_ts, _, ack_num, _ in self.ack_packets:
                    if prev_ts < ack_ts < curr_ts:
                        if ack_num == expected_dup_ack:
                            duplicate_ack_count += 1

                if duplicate_ack_count >= 3:
                    self.retransmission_triple_duplicate += 1
                elif time_diff >= timeout_threshold:
                    self.retransmission_timeout += 1
                else:
                    self.retransmission_other += 1


def parse_packet(data):
    try:
        if len(data) < 14:
            return (None, None, None)

        eth = EthernetHeader(data)

        # IPv4
        if eth.type != 0x0800:
            return (eth, None, None)

        # IP header
        if len(eth.payload) < 20:
            return (eth, None, None)

        ip = IPHeader(eth.payload)

        # TCP
        if ip.protocol != 6:
            return (eth, ip, None)

        if len(ip.payload) < 20:
            return (eth, ip, None)

        tcp = TCPHeader(ip.payload)

        return (eth, ip, tcp)

    except Exception:
        return (None, None, None)


def detect_endpoints(pcap_file):
    """
    Scan the pcap for the first pure SYN packet (SYN set, ACK not set)
    and use its source as the sender and its destination as the receiver.
    """
    try:
        with open(pcap_file, "rb") as f:
            pcap = dpkt.pcap.Reader(f)
            for timestamp, buf in pcap:
                eth, ip, tcp = parse_packet(buf)
                if tcp is None:
                    continue
                if (tcp.flags & TH_SYN) and not (tcp.flags & TH_ACK):
                    sender_ip = socket.inet_ntop(socket.AF_INET, ip.src_ip)
                    receiver_ip = socket.inet_ntop(socket.AF_INET, ip.dst_ip)
                    return sender_ip, receiver_ip
    except Exception as e:
        print(f"[ERROR] Cannot open file for endpoint detection: {e}")

    return None, None


def analyze_pcap(pcap_file, sender_ip, receiver_ip):
    flows = {}

    try:
        with open(pcap_file, "rb") as file:
            pcap = dpkt.pcap.Reader(file)

            for timestamp, buf in pcap:
                eth, ip, tcp = parse_packet(buf)

                if tcp is None:
                    continue

                src_ip = socket.inet_ntop(socket.AF_INET, ip.src_ip)
                dst_ip = socket.inet_ntop(socket.AF_INET, ip.dst_ip)

                src_port = tcp.src_port
                dst_port = tcp.dst_port

                from_sender = (src_ip == sender_ip and dst_ip == receiver_ip)
                from_receiver = (src_ip == receiver_ip and dst_ip == sender_ip)

                if (not from_sender) and (not from_receiver):
                    continue

                if from_sender:
                    flow_id = (src_port, src_ip, dst_port, dst_ip)
                else:
                    flow_id = (dst_port, dst_ip, src_port, src_ip)

                if flow_id not in flows:
                    flows[flow_id] = TCPFlow(*flow_id)

                flow = flows[flow_id]

                if tcp.flags & TH_SYN:
                    flow.syn = True

                if tcp.flags & TH_FIN:
                    flow.fin = True

                if (tcp.flags & TH_SYN) and (tcp.flags & TH_ACK):
                    flow.syn_ack = True
                elif tcp.flags & TH_ACK and flow.syn:
                    flow.syn_ack = True

                if from_sender:
                    flow.add_data_packet(timestamp, tcp.sequence, tcp.acknowledgement, tcp.window_size, len(tcp.payload), tcp.total_length)
                else:
                    flow.add_ack_packet(timestamp, tcp.sequence, tcp.acknowledgement, tcp.window_size)
    except Exception as e:
        print(f"[ERROR] Cannot open file: {e}")
        return {}

    return flows


def print_analysis(flows, sender_ip):
    sender_flows = []
    for flow in flows.values():
        if flow.syn and (flow.src_ip == sender_ip):
            sender_flows.append(flow)

    if len(sender_flows) > 0:
        print(f"Number of TCP flows initiated from sender: {len(sender_flows)}")

    for idx, flow in enumerate(sender_flows, 1):
        print("\n============")
        print(f"TCP Flow #{idx}")
        print("============")
        print("(a)")
        print(f"{(flow.src_port, flow.src_ip, flow.dst_port, flow.dst_ip)}")
        print(f"Source Port: {flow.src_port}")
        print(f"Source IP Address: {flow.src_ip}")
        print(f"Destination Port: {flow.dst_port}")
        print(f"Destination IP Address: {flow.dst_ip}")
        print()

        print("(b)")
        transaction_count = 0
        for _, seq, ack, win, payload_length, _ in flow.data_packets:
            if payload_length > 0:
                transaction_count += 1
                print(f"Transaction #{transaction_count}:")
                print(f"Sequence Number: {seq}")
                print(f"Ack Number: {ack}")
                print(f"Receive Window Size: {win}")
                print()
                if transaction_count >= 2:
                    break

        print("(c)")
        throughput = flow.sender_throughput()
        print(f"Sender Throughput: {throughput:.2f} bytes/second")
        if flow.first_byte_time and flow.last_ack_time:
            period = flow.last_ack_time - flow.first_byte_time
            print(f"Total Bytes Sent: {flow.total_bytes_sent} bytes")
            print(f"Period: {period:.2f} seconds")
        print()

        print("(d)")
        windows = flow.estimate_cwnd()
        if windows:
            for i, window in enumerate(windows, 1):
                print(f"Window #{i} Estimated Congestion Size")
                print(f"Number of bytes: {window['bytes']} bytes")
                print(f"Number of packets: {window['packets']}")
                print()

            print("Comment:")
            if len(windows) >= 2:
                growth = 0
                if windows[0]['bytes'] > 0:
                    growth = windows[1]['bytes'] / windows[0]['bytes']
                if growth > 1.75:
                    print("The congestion window shows exponential growth (Slow Start)")
                    print(f"{windows[0]['bytes']} -> {windows[1]['bytes']} bytes (x{growth:.2f})")
                elif windows[1]['bytes'] > windows[0]['bytes']:
                    print("The congestion window shows linear growth (Congestion Avoidance),")
                    print(f"{windows[0]['bytes']} -> {windows[1]['bytes']} bytes.")
                else:
                    print("The congestion window shows no growth.")
        else:
            print("Not enough windows to analyze growth.")
        print()

        print("(e)")
        flow.retransmissions()
        print(f"Retransmissions due to Triple Duplicate ACK: {flow.retransmission_triple_duplicate}")
        print(f"Retransmissions due to timeout: {flow.retransmission_timeout}")
        print(f"Retransmissions due to other reasons: {flow.retransmission_other}")
        if flow.retransmission_other > 0:
            print(f"Note: {flow.retransmission_other} retransmission(s) occurred without "
                  f"triple-duplicate ACK or timeout (classified as 'other').")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Analyze TCP flows in a PCAP file."
    )
    parser.add_argument("pcap_file", help="Path to the pcap file to analyze")
    parser.add_argument(
        "--sender", help="IP address of the sender (connection initiator)"
    )
    parser.add_argument(
        "--receiver", help="IP address of the receiver"
    )
    args = parser.parse_args()

    sender_ip = args.sender
    receiver_ip = args.receiver

    if not sender_ip or not receiver_ip:
        detected_sender, detected_receiver = detect_endpoints(args.pcap_file)
        sender_ip = sender_ip or detected_sender
        receiver_ip = receiver_ip or detected_receiver

    if not sender_ip or not receiver_ip:
        print("[ERROR] Could not determine sender/receiver IPs. "
              "Specify them with --sender and --receiver.")
        sys.exit(1)

    print(f"Sender:   {sender_ip}")
    print(f"Receiver: {receiver_ip}\n")

    flows = analyze_pcap(args.pcap_file, sender_ip, receiver_ip)
    print_analysis(flows, sender_ip)