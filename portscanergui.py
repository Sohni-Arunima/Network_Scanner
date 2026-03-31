import socket
import threading
import time
import queue
import tkinter as tk
from tkinter import ttk, messagebox, filedialog

# ---------------------------
# Service Map
# ---------------------------
COMMON_PORTS = {
    21: 'FTP', 22: 'SSH', 23: 'Telnet', 25: 'SMTP', 53: 'DNS',
    80: 'HTTP', 110: 'POP3', 143: 'IMAP', 443: 'HTTPS',
    3306: 'MySQL', 3389: 'RDP', 5900: 'VNC', 8080: 'HTTP-Alt',
    135: 'RPC', 139: 'NetBIOS', 445: 'SMB'
}

history = []

# ---------------------------
# FAST SCANNER (THREADING)
# ---------------------------
class PortScanner:
    def __init__(self, target, start_port, end_port):
        self.target = target
        self.start_port = start_port
        self.end_port = end_port
        self.result_queue = queue.Queue()
        self._stop = False
        self.total = end_port - start_port + 1
        self.scanned = 0
        self.lock = threading.Lock()

    def scan_port(self, port):
        if self._stop:
            return
        try:
            s = socket.socket()
            s.settimeout(0.3)  # ⚡ faster timeout
            if s.connect_ex((self.target, port)) == 0:
                service = COMMON_PORTS.get(port, "Unknown")
                self.result_queue.put(("open", port, service))
            s.close()
        except:
            pass

        with self.lock:
            self.scanned += 1
            self.result_queue.put(("progress", self.scanned, self.total))

    def run(self):
        threads = []
        for port in range(self.start_port, self.end_port + 1):
            if self._stop:
                break
            t = threading.Thread(target=self.scan_port, args=(port,))
            threads.append(t)
            t.start()

        for t in threads:
            t.join()

        self.result_queue.put(("done", None, None))

    def stop(self):
        self._stop = True


# ---------------------------
# GUI
# ---------------------------
class ScannerGUI(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("💜 Aru Advanced Port Scanner")
        self.geometry("820x600")
        self.configure(bg="#121212")

        self.scanner = None
        self.thread = None

        self.build_ui()

    def build_ui(self):
        tk.Label(self, text="PORT SCANNER", font=("Arial", 18, "bold"),
                 bg="#121212", fg="#bb86fc").pack(pady=10)

        frame = tk.Frame(self, bg="#121212")
        frame.pack()

        tk.Label(frame, text="Target:", bg="#121212", fg="white").grid(row=0, column=0)
        self.target = tk.Entry(frame)
        self.target.grid(row=0, column=1)

        tk.Label(frame, text="Start:", bg="#121212", fg="white").grid(row=1, column=0)
        self.start = tk.Entry(frame)
        self.start.insert(0, "1")
        self.start.grid(row=1, column=1)

        tk.Label(frame, text="End:", bg="#121212", fg="white").grid(row=2, column=0)
        self.end = tk.Entry(frame)
        self.end.insert(0, "1024")
        self.end.grid(row=2, column=1)

        btn_frame = tk.Frame(self, bg="#121212")
        btn_frame.pack(pady=10)

        tk.Button(btn_frame, text="Start", command=self.start_scan, bg="#03dac6").grid(row=0, column=0)
        tk.Button(btn_frame, text="Stop", command=self.stop_scan, bg="#cf6679").grid(row=0, column=1)
        tk.Button(btn_frame, text="Save", command=self.save).grid(row=0, column=2)
        tk.Button(btn_frame, text="History", command=self.show_history).grid(row=0, column=3)

        self.progress = ttk.Progressbar(self, length=650)
        self.progress.pack(pady=10)

        self.output = tk.Text(self, bg="black", fg="#00ffcc")
        self.output.pack(fill="both", expand=True)

    def start_scan(self):
        ip = self.target.get()

        try:
            socket.inet_aton(ip)
        except:
            messagebox.showerror("Error", "Invalid IP Address")
            return

        start = int(self.start.get())
        end = int(self.end.get())

        self.output.delete(1.0, tk.END)

       
        self.output.insert(tk.END, f"Target: {ip} ({ip})\n")
        self.output.insert(tk.END, f"Range: {start}-{end}\n\n")

        self.scanner = PortScanner(ip, start, end)
        self.thread = threading.Thread(target=self.scanner.run)
        self.thread.start()

        self.after(50, self.update)

    def update(self):
        try:
            while True:
                msg, a, b = self.scanner.result_queue.get_nowait()

                if msg == "open":
                    self.output.insert(tk.END, f"[+] Port {a} ({b}) is open\n")

                elif msg == "progress":
                    self.progress["value"] = (a / b) * 100

                elif msg == "done":
                    total_open = self.output.get("1.0", tk.END).count("[+]")
                    self.output.insert(tk.END, "\nScan complete.\n")
                    self.output.insert(tk.END, f"Open ports found: {total_open}\n")

                    history.append(self.output.get("1.0", tk.END))

        except:
            pass

        if self.thread.is_alive():
            self.after(50, self.update)

    def stop_scan(self):
        if self.scanner:
            self.scanner.stop()

    def save(self):
        file = filedialog.asksaveasfilename(defaultextension=".txt")
        if file:
            with open(file, "w") as f:
                f.write(self.output.get("1.0", tk.END))

    def show_history(self):
        messagebox.showinfo("History", "\n---\n".join(history))


app = ScannerGUI()
app.mainloop()
