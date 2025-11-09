import scapy.all as scapy
from collections import defaultdict
import time
import matplotlib

# Force a non-interactive backend for matplotlib
matplotlib.use('Agg')

import matplotlib.pyplot as plt

# --- Configuration for Threat Detection ---
TIME_WINDOW = 10
PACKET_THRESHOLD = 100
MIN_PACKET_SIZE = 20
MAX_PACKET_SIZE = 1500
PORT_SCAN_THRESHOLD = 15

# --- Data Storage ---
protocol_counts = defaultdict(int)
log_file_name = "alerts.log"

def log_alert(message):
    """Writes a security alert to the console and a log file."""
    print(message)
    with open(log_file_name, "a") as log_file:
        log_file.write(f"[{time.ctime()}] {message}\n")

def process_all_packets(packet_list):
    """
    Processes a list of captured packets to find threats and count data.
    Returns the ip_counts dictionary for visualization.
    """
    if not packet_list:
        print("[INFO] No packets were captured.")
        return None

    print(f"\n[INFO] Processing {len(packet_list)} captured packets...")
    
    ip_counts = defaultdict(int)
    port_scan_tracker = defaultdict(set)

    for packet in packet_list:
        if packet.haslayer(scapy.IP):
            src_ip = packet[scapy.IP].src
            ip_counts[src_ip] += 1
            
            protocol_name = "Other IP"
            if packet.haslayer(scapy.TCP):
                protocol_name = "TCP"
                protocol_counts[protocol_name] += 1
                port_scan_tracker[src_ip].add(packet[scapy.TCP].dport)
            elif packet.haslayer(scapy.UDP):
                protocol_name = "UDP"
                protocol_counts[protocol_name] += 1
            elif packet.haslayer(scapy.ICMP):
                protocol_name = "ICMP"
                protocol_counts[protocol_name] += 1
            
            packet_size = len(packet)
            if packet_size < MIN_PACKET_SIZE or packet_size > MAX_PACKET_SIZE:
                log_alert(f"!!! ALERT: Unusual packet size {packet_size} from {src_ip} !!!")

        elif packet.haslayer(scapy.ARP):
            protocol_counts["ARP"] += 1

    for ip, count in ip_counts.items():
        if count > PACKET_THRESHOLD:
            log_alert(f"!!! ALERT: High traffic volume from {ip} ({count} packets), possible DDoS. !!!")
    
    for ip, ports in port_scan_tracker.items():
        if len(ports) > PORT_SCAN_THRESHOLD:
            log_alert(f"!!! ALERT: Potential Port Scan from {ip} (scanned {len(ports)} unique ports) !!!")

    print("[INFO] Packet processing complete.")
    return ip_counts

def generate_protocol_visualization():
    """Generates and saves a bar chart of captured protocol counts."""
    print("[INFO] Attempting to generate protocol distribution report...")
    try:
        if not protocol_counts:
            print("[INFO] No protocol data available for visualization.")
            return

        protocols = list(protocol_counts.keys())
        counts = list(protocol_counts.values())
        
        plt.figure(figsize=(10, 6))
        plt.bar(protocols, counts, color=['#007ACC', '#5cb85c', '#d9534f', '#f0ad4e', '#5bc0de'])
        plt.title('Network Protocol Distribution')
        plt.xlabel('Protocol')
        plt.ylabel('Packet Count')
        
        image_filename = 'protocol_distribution.png'
        plt.savefig(image_filename)
        print(f"[SUCCESS] Protocol report saved successfully as '{image_filename}'")
    except Exception as e:
        print(f"\n[ERROR] Failed to generate protocol image. Reason: {e}")

# --- NEW FUNCTION TO VISUALIZE SOURCE IPs ---
def generate_ip_visualization(ip_counts):
    """Generates and saves a bar chart of the top 10 source IPs."""
    print("[INFO] Attempting to generate Top 10 Source IP report...")
    try:
        if not ip_counts:
            print("[INFO] No IP data available for visualization.")
            return

        # Sort IPs by packet count and get the top 10
        sorted_ips = sorted(ip_counts.items(), key=lambda item: item[1], reverse=True)
        top_10_ips = sorted_ips[:10]

        # Unpack the top 10 into IPs and their counts
        ips, counts = zip(*top_10_ips)

        plt.figure(figsize=(12, 7))
        plt.bar(ips, counts, color='teal')
        plt.title('Top 10 Source IPs by Packet Count')
        plt.xlabel('Source IP Address')
        plt.ylabel('Packet Count')
        plt.xticks(rotation=45, ha="right") # Rotate IP labels for better readability
        plt.tight_layout() # Adjust plot to ensure everything fits without overlapping
        
        image_filename = 'top_source_ips.png'
        plt.savefig(image_filename)
        
        print(f"[SUCCESS] Top IP report saved successfully as '{image_filename}'")
    except Exception as e:
        print(f"\n[ERROR] Failed to generate IP image. Reason: {e}")


def main():
    """Main function to start the sniffer and handle analysis."""
    print("Starting packet capture... Press Ctrl+C to stop and analyze.")
    try:
        captured_packets = scapy.sniff(store=True)
        # --- Analysis happens here, AFTER capture is complete ---
        ip_data = process_all_packets(captured_packets)
        generate_protocol_visualization()
        generate_ip_visualization(ip_data) # Call the new function
    except PermissionError:
        print("[ERROR] Permission denied. Please run the script with root/administrator privileges.")
        return
    except KeyboardInterrupt:
        print("\n[INFO] KeyboardInterrupt is not used to stop this script version.")


if __name__ == "__main__":
    main()