from flask import Flask, render_template, request, jsonify
from flask_socketio import SocketIO, emit
import scapy.all as scapy
from collections import defaultdict, Counter
import time
import matplotlib
import os
import threading

matplotlib.use('Agg')
import matplotlib.pyplot as plt

app = Flask(__name__)
app.config['SECRET_KEY'] = 'secret_key_for_socketio'
socketio = SocketIO(app)

capture_thread = None
stop_capturing_event = threading.Event()
live_captured_packets = []

def process_all_packets(packet_list):
    # This function remains the same
    results = {'ddos_alerts': [], 'access_alerts': [], 'malformed_alerts': [], 'protocol_counts': defaultdict(int), 'ip_counts': defaultdict(int)}
    if not packet_list: return results
    port_scan_tracker = defaultdict(set)
    alert_summary = defaultdict(lambda: defaultdict(int))
    ip_mac_map = {}
    for packet in packet_list:
        if packet.haslayer(scapy.ARP) and packet[scapy.ARP].op == 2:
            results['protocol_counts']["ARP"] += 1
            src_ip, src_mac = packet[scapy.ARP].psrc, packet[scapy.ARP].hwsrc
            if src_ip in ip_mac_map and ip_mac_map[src_ip] != src_mac: alert_summary['ARP Spoof'][src_ip] = f"MAC changed to {src_mac}"
            else: ip_mac_map[src_ip] = src_mac
        if not packet.haslayer(scapy.IP): continue
        src_ip = packet[scapy.IP].src
        results['ip_counts'][src_ip] += 1
        if packet.haslayer(scapy.TCP):
            dport, sport, flags = packet[scapy.TCP].dport, packet[scapy.TCP].sport, packet[scapy.TCP].flags
            if dport in [80, 8080] or sport in [80, 8080]: results['protocol_counts']['HTTP'] += 1
            elif dport == 443 or sport == 443: results['protocol_counts']['HTTPS'] += 1
            else: results['protocol_counts']['TCP'] += 1
            port_scan_tracker[src_ip].add(dport)
            if flags == 0x02: alert_summary['SYN Flood'][src_ip] += 1
            if flags & 0x29 == 0x29: alert_summary['Xmas Scan'][src_ip] += 1
            if flags == 0: alert_summary['NULL Scan'][src_ip] += 1
        elif packet.haslayer(scapy.UDP):
            if packet.haslayer(scapy.DNS) and packet[scapy.DNS].qr == 0:
                results['protocol_counts']['DNS'] += 1; alert_summary['DNS Flood'][src_ip] += 1
            else: results['protocol_counts']['UDP'] += 1
        elif packet.haslayer(scapy.ICMP): results['protocol_counts']['ICMP'] += 1
        if len(packet) > 1518: alert_summary['Oversized Packet'][src_ip] += 1
    for alert_type, sources in alert_summary.items():
        for source, detail in sources.items():
            count = detail if isinstance(detail, int) else 1
            description = f"Detected {count} times." if count > 1 else detail if isinstance(detail, str) else ""
            alert_entry = {'type': alert_type, 'source': source, 'details': description}
            if 'Flood' in alert_type:
                if count > 100: results['ddos_alerts'].append(alert_entry)
            elif 'Scan' in alert_type or 'Spoof' in alert_type: results['access_alerts'].append(alert_entry)
            else: results['malformed_alerts'].append(alert_entry)
    for ip, count in results['ip_counts'].items():
        if count > 300: results['ddos_alerts'].append({'type': 'High-Frequency Traffic', 'source': ip, 'details': f'{count} total packets captured.'})
    for ip, ports in port_scan_tracker.items():
        if len(ports) > 25: results['access_alerts'].append({'type': 'Port Scan', 'source': ip, 'details': f'Scanned {len(ports)} unique ports.'})
    return results

def generate_visualizations(results): # Removed packet_list argument
    image_paths = {}
    if not os.path.exists('static/images'): os.makedirs('static/images')
    
    # Protocol Distribution Chart
    if results['protocol_counts']:
        plt.figure(figsize=(10, 6)); plt.bar(list(results['protocol_counts'].keys()), list(results['protocol_counts'].values()), color="#4a90e2"); plt.title('Protocol Distribution'); plt.ylabel('Packet Count'); plt.xticks(rotation=45, ha="right"); plt.tight_layout()
        proto_path = f"static/images/proto_dist_{int(time.time())}.png"; plt.savefig(proto_path); plt.close(); image_paths['protocol_chart'] = proto_path
    
    # Top Source IPs Chart
    if results['ip_counts']:
        sorted_ips = sorted(results['ip_counts'].items(), key=lambda item: item[1], reverse=True)[:10]; ips, counts = zip(*sorted_ips)
        plt.figure(figsize=(10, 6)); plt.bar(ips, counts, color='teal'); plt.title('Top 10 Source IPs'); plt.ylabel('Packet Count'); plt.xticks(rotation=45, ha="right"); plt.tight_layout()
        ip_path = f"static/images/top_ips_{int(time.time())}.png"; plt.savefig(ip_path); plt.close(); image_paths['ip_chart'] = ip_path

    # Alerts Breakdown Pie Chart
    all_alerts = results['ddos_alerts'] + results['access_alerts'] + results['malformed_alerts']
    if all_alerts:
        alert_types = [alert['type'] for alert in all_alerts]
        alert_counts = Counter(alert_types)
        plt.figure(figsize=(8, 8)); plt.pie(alert_counts.values(), labels=alert_counts.keys(), autopct='%1.1f%%', startangle=140)
        plt.title('Breakdown of Detected Alerts'); plt.axis('equal')
        alert_pie_path = f"static/images/alert_pie_{int(time.time())}.png"; plt.savefig(alert_pie_path); plt.close(); image_paths['alert_pie_chart'] = alert_pie_path

    # TIMELINE CHART CODE HAS BEEN REMOVED

    return image_paths

# --- Flask & SocketIO Routes ---
@app.route('/')
def index(): return render_template('index.html')

@app.route('/upload', methods=['POST'])
def upload_pcap():
    file = request.files.get('pcap_file')
    if not file or file.filename == '': return jsonify({'error': 'No selected file'}), 400
    try:
        packets = scapy.rdpcap(file)
        results = process_all_packets(packets)
        image_paths = generate_visualizations(results) # Removed packets argument
        return jsonify({'ddos_alerts': results['ddos_alerts'], 'access_alerts': results['access_alerts'], 'malformed_alerts': results['malformed_alerts'], 'images': image_paths})
    except Exception as e: return jsonify({'error': f'Failed to process PCAP file: {e}'}), 500

def live_capture_worker():
    def p(pkt): live_captured_packets.append(pkt); socketio.emit('packet_data', pkt.summary())
    try: scapy.sniff(prn=p, stop_filter=lambda x: stop_capturing_event.is_set())
    except Exception as e: socketio.emit('capture_error', {'error': str(e)})

@socketio.on('start_capture')
def start_capture():
    global capture_thread
    if capture_thread and capture_thread.is_alive(): return
    stop_capturing_event.clear(); live_captured_packets.clear()
    capture_thread = threading.Thread(target=live_capture_worker); capture_thread.start()
    emit('capture_status', {'status': 'Live capture started...'})

@socketio.on('stop_capture')
def stop_capture():
    stop_capturing_event.set(); emit('capture_status', {'status': 'Stopping... Analyzing packets...'})
    if capture_thread: capture_thread.join(timeout=3.0)
    results = process_all_packets(list(live_captured_packets))
    image_paths = generate_visualizations(results) # Removed packets argument
    emit('analysis_result', {'ddos_alerts': results['ddos_alerts'], 'access_alerts': results['access_alerts'], 'malformed_alerts': results['malformed_alerts'], 'images': image_paths}); 
    emit('capture_status', {'status': 'Analysis complete.'})

if __name__ == '__main__':
    socketio.run(app, debug=True, allow_unsafe_werkzeug=True)



1