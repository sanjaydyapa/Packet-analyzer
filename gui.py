import tkinter as tk
from tkinter import ttk, messagebox
import scapy.all as scapy
from collections import defaultdict
import time
import matplotlib
import threading

# Force a non-interactive backend for matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt

# --- Main Application Class ---
class PacketAnalyzerApp:
    def __init__(self, root):
        self.root = root
        self.root.title("Secure Network Packet Analyzer")
        self.root.geometry("450x300")

        # --- State Variables ---
        self.captured_packets = []
        self.is_capturing = False
        self.stop_event = threading.Event()

        # --- GUI Widgets ---
        self.main_frame = ttk.Frame(self.root, padding="10")
        self.main_frame.pack(fill=tk.BOTH, expand=True)

        # Status Label
        self.status_var = tk.StringVar(value="Status: Idle")
        self.status_label = ttk.Label(self.main_frame, textvariable=self.status_var, font=("Helvetica", 12))
        self.status_label.pack(pady=10)

        # Timer Controls Frame
        timer_frame = ttk.LabelFrame(self.main_frame, text="Capture Duration")
        timer_frame.pack(pady=10, fill=tk.X, padx=5)

        self.time_10s_btn = ttk.Button(timer_frame, text="10s", command=lambda: self.start_capture(10))
        self.time_10s_btn.pack(side=tk.LEFT, expand=True, fill=tk.X, padx=5)
        
        self.time_15s_btn = ttk.Button(timer_frame, text="15s", command=lambda: self.start_capture(15))
        self.time_15s_btn.pack(side=tk.LEFT, expand=True, fill=tk.X, padx=5)

        self.time_30s_btn = ttk.Button(timer_frame, text="30s", command=lambda: self.start_capture(30))
        self.time_30s_btn.pack(side=tk.LEFT, expand=True, fill=tk.X, padx=5)

        # Custom Time Entry
        self.custom_time_var = tk.StringVar(value="60")
        self.custom_time_entry = ttk.Entry(timer_frame, textvariable=self.custom_time_var, width=5)
        self.custom_time_entry.pack(side=tk.LEFT, expand=True, fill=tk.X, padx=5)
        
        # Main Control Buttons Frame
        control_frame = ttk.Frame(self.main_frame)
        control_frame.pack(pady=20, fill=tk.X)

        self.start_btn = ttk.Button(control_frame, text="Start Custom Capture", command=self.start_capture)
        self.start_btn.pack(side=tk.LEFT, expand=True, fill=tk.X, padx=5)

        self.stop_btn = ttk.Button(control_frame, text="Stop", state=tk.DISABLED, command=self.stop_capture)
        self.stop_btn.pack(side=tk.LEFT, expand=True, fill=tk.X, padx=5)

    def start_capture(self, duration=None):
        if self.is_capturing:
            return

        self.is_capturing = True
        self.stop_event.clear()
        self.captured_packets = []
        self.toggle_controls(capturing=True)
        
        if duration is None: # Use custom time
            try:
                duration = int(self.custom_time_var.get())
                self.status_var.set(f"Status: Capturing for {duration} seconds...")
            except ValueError:
                messagebox.showerror("Error", "Please enter a valid number for the custom duration.")
                self.toggle_controls(capturing=False)
                return
        else:
             self.status_var.set(f"Status: Capturing for {duration} seconds...")

        # Run sniffing in a separate thread to not freeze the GUI
        self.capture_thread = threading.Thread(target=self.sniff_packets, args=(duration,))
        self.capture_thread.start()

    def sniff_packets(self, duration):
        """ The function that runs in the background thread """
        try:
            self.captured_packets = scapy.sniff(timeout=duration, stop_filter=lambda p: self.stop_event.is_set())
            # Once sniffing is done (either by timeout or stop button), run analysis
            self.root.after(0, self.run_analysis)
        except PermissionError:
             messagebox.showerror("Permission Error", "Capture failed. Please run the script with administrator/root privileges.")
             self.root.after(0, self.reset_gui)
        except Exception as e:
            messagebox.showerror("Error", f"An unexpected error occurred: {e}")
            self.root.after(0, self.reset_gui)

    def stop_capture(self):
        if not self.is_capturing:
            return
        self.status_var.set("Status: Stopping...")
        self.stop_event.set() # Signal the sniffing thread to stop

    def run_analysis(self):
        """ Processes packets and generates reports """
        self.status_var.set("Status: Analyzing packets...")
        self.root.update() # Refresh the GUI to show the new status
        
        # --- Run all the analysis functions from the previous script ---
        log_file_name = "alerts.log"
        protocol_counts = defaultdict(int)
        
        ip_data = self.process_all_packets(self.captured_packets, log_file_name, protocol_counts)
        self.generate_protocol_visualization(protocol_counts)
        self.generate_ip_visualization(ip_data)
        
        messagebox.showinfo("Success", "Analysis complete! Reports 'protocol_distribution.png' and 'top_source_ips.png' have been generated.")
        self.reset_gui()

    def reset_gui(self):
        self.is_capturing = False
        self.status_var.set("Status: Idle")
        self.toggle_controls(capturing=False)
    
    def toggle_controls(self, capturing):
        """ Helper to enable/disable buttons """
        state = tk.DISABLED if capturing else tk.NORMAL
        self.start_btn.config(state=state)
        self.time_10s_btn.config(state=state)
        self.time_15s_btn.config(state=state)
        self.time_30s_btn.config(state=state)
        self.custom_time_entry.config(state=state)
        
        stop_state = tk.NORMAL if capturing else tk.DISABLED
        self.stop_btn.config(state=stop_state)
        
    # --- Analysis & Visualization Functions (copied from previous script) ---
    def process_all_packets(self, packet_list, log_file_name, protocol_counts):
        if not packet_list: return None
        ip_counts = defaultdict(int)
        port_scan_tracker = defaultdict(set)
        for packet in packet_list:
            if packet.haslayer(scapy.IP):
                src_ip = packet[scapy.IP].src; ip_counts[src_ip] += 1
                if packet.haslayer(scapy.TCP): protocol_counts["TCP"] += 1; port_scan_tracker[src_ip].add(packet[scapy.TCP].dport)
                elif packet.haslayer(scapy.UDP): protocol_counts["UDP"] += 1
                elif packet.haslayer(scapy.ICMP): protocol_counts["ICMP"] += 1
                if len(packet) < 20 or len(packet) > 1500: self.log_alert(f"!!! ALERT: Unusual packet size {len(packet)} from {src_ip} !!!", log_file_name)
            elif packet.haslayer(scapy.ARP): protocol_counts["ARP"] += 1
        for ip, count in ip_counts.items():
            if count > 100: self.log_alert(f"!!! ALERT: High traffic from {ip} ({count} packets), possible DDoS. !!!", log_file_name)
        for ip, ports in port_scan_tracker.items():
            if len(ports) > 15: self.log_alert(f"!!! ALERT: Potential Port Scan from {ip} (scanned {len(ports)} ports) !!!", log_file_name)
        return ip_counts

    def log_alert(self, message, log_file_name):
        with open(log_file_name, "a") as log_file: log_file.write(f"[{time.ctime()}] {message}\n")

    def generate_protocol_visualization(self, protocol_counts):
        if not protocol_counts: return
        plt.figure(figsize=(10, 6)); plt.bar(list(protocol_counts.keys()), list(protocol_counts.values()), color='#007ACC'); plt.title('Network Protocol Distribution'); plt.xlabel('Protocol'); plt.ylabel('Packet Count'); plt.savefig('protocol_distribution.png')

    def generate_ip_visualization(self, ip_counts):
        if not ip_counts: return
        sorted_ips = sorted(ip_counts.items(), key=lambda item: item[1], reverse=True)[:10]
        ips, counts = zip(*sorted_ips)
        plt.figure(figsize=(12, 7)); plt.bar(ips, counts, color='teal'); plt.title('Top 10 Source IPs by Packet Count'); plt.xlabel('Source IP Address'); plt.ylabel('Packet Count'); plt.xticks(rotation=45, ha="right"); plt.tight_layout(); plt.savefig('top_source_ips.png')

# --- Main execution block ---
if __name__ == "__main__":
    try:
        root = tk.Tk()
        app = PacketAnalyzerApp(root)
        root.mainloop()
    except Exception as e:
        print(f"Failed to start GUI: {e}")