#!/usr/bin/env python3
"""
NetWatch - Visual Network Traffic Monitor for Windows 11
A simple Wireshark-like GUI built with tkinter + scapy.

Requirements:
    pip install scapy requests

Also requires Npcap: https://npcap.com/#download
Run as Administrator.
"""

import sys
import socket
import requests
import threading
import ctypes
from datetime import datetime
from collections import defaultdict
import tkinter as tk
from tkinter import ttk, scrolledtext, font

try:
    import logging
    logging.getLogger("scapy.runtime").setLevel(logging.ERROR)
    from scapy.all import sniff, IP, TCP, UDP, DNS, DNSQR, conf, get_if_list
    from scapy.layers.http import HTTPRequest, HTTPResponse
except ImportError:
    import tkinter.messagebox as mb
    root = tk.Tk(); root.withdraw()
    mb.showerror("Missing Package", "scapy not found.\n\nRun:\n  pip install scapy requests\n\nAlso install Npcap:\n  https://npcap.com/#download")
    sys.exit(1)

# ── Constants ─────────────────────────────────────────────────────────────────
LOCAL_PREFIXES = ("192.168.", "10.", "172.16.", "172.17.", "172.18.", "172.19.",
                  "172.20.", "172.21.", "172.22.", "172.23.", "172.24.", "172.25.",
                  "172.26.", "172.27.", "172.28.", "172.29.", "172.30.", "172.31.",
                  "127.", "0.0.0.0", "169.254.")

PROTO_COLORS = {
    "HTTPS":    "#4ade80",
    "HTTP":     "#facc15",
    "DNS":      "#60a5fa",
    "RDP":      "#f87171",
    "SSH":      "#c084fc",
    "FTP":      "#fb923c",
    "QUIC":     "#34d399",
    "TCP":      "#94a3b8",
    "UDP":      "#94a3b8",
    "OTHER":    "#64748b",
}

GEO_CACHE   = {}
SEEN_IPS    = defaultdict(int)
sniffer_thread = None
stop_event  = threading.Event()

# ── Network helpers ───────────────────────────────────────────────────────────

def is_local(ip):
    return any(ip.startswith(p) for p in LOCAL_PREFIXES)

def get_geo(ip):
    if ip in GEO_CACHE:
        return GEO_CACHE[ip]
    try:
        r = requests.get(f"http://ip-api.com/json/{ip}?fields=status,country,city,isp,org", timeout=3)
        d = r.json()
        if d.get("status") == "success":
            res = {"country": d.get("country","?"), "city": d.get("city","?"), "org": d.get("org") or d.get("isp","?")}
        else:
            res = {"country": "Private", "city": "-", "org": "-"}
    except:
        res = {"country": "?", "city": "-", "org": "-"}
    GEO_CACHE[ip] = res
    return res

def resolve_host(ip):
    try:
        return socket.gethostbyaddr(ip)[0]
    except:
        return ip

def get_proto_label(pkt):
    if pkt.haslayer(DNS):        return "DNS"
    if pkt.haslayer(HTTPRequest) or pkt.haslayer(HTTPResponse): return "HTTP"
    if pkt.haslayer(TCP):
        p = pkt[TCP].dport
        m = {80:"HTTP",443:"HTTPS",22:"SSH",21:"FTP",25:"SMTP",3389:"RDP",8080:"HTTP"}
        return m.get(p, m.get(pkt[TCP].sport, "TCP"))
    if pkt.haslayer(UDP):
        p = pkt[UDP].dport
        m = {53:"DNS",123:"NTP",443:"QUIC",67:"DHCP",68:"DHCP"}
        return m.get(p, "UDP")
    return "OTHER"

def get_dns_query(pkt):
    try:
        if pkt.haslayer(DNSQR):
            return pkt[DNSQR].qname.decode().rstrip(".")
    except: pass
    return ""

def get_http_info(pkt):
    try:
        if pkt.haslayer(HTTPRequest):
            l = pkt[HTTPRequest]
            m = l.Method.decode() if l.Method else "?"
            h = l.Host.decode()   if l.Host   else "?"
            p = l.Path.decode()   if l.Path   else "/"
            return f"{m} {h}{p}"
    except: pass
    return ""

def get_windows_interfaces():
    try:
        from scapy.arch.windows import get_windows_if_list
        ifaces = get_windows_if_list()
        return [(i.get("description","?"), i.get("name","?")) for i in ifaces
                if "loopback" not in i.get("description","").lower()]
    except:
        return [(conf.iface, conf.iface)]

# ── GUI App ───────────────────────────────────────────────────────────────────

class NetWatchApp:
    def __init__(self, root):
        self.root = root
        self.root.title("NetWatch  —  Network Traffic Monitor")
        self.root.geometry("1100x720")
        self.root.minsize(900, 600)
        self.root.configure(bg="#0d1117")

        self.packet_rows = []
        self.selected_pkt = None
        self.capturing = False
        self.packet_count = 0
        self.filter_proto = tk.StringVar(value="ALL")
        self.filter_dir   = tk.StringVar(value="ALL")
        self.paused = False

        self._build_ui()
        self._load_interfaces()

    # ── UI Construction ───────────────────────────────────────────────────────

    def _build_ui(self):
        # ── Top bar ──
        topbar = tk.Frame(self.root, bg="#161b22", height=54)
        topbar.pack(fill="x", side="top")
        topbar.pack_propagate(False)

        tk.Label(topbar, text="◉ NetWatch", bg="#161b22", fg="#58a6ff",
                 font=("Consolas", 15, "bold")).pack(side="left", padx=18, pady=12)

        # Interface selector
        tk.Label(topbar, text="Interface:", bg="#161b22", fg="#8b949e",
                 font=("Consolas", 10)).pack(side="left", padx=(20,4))
        self.iface_var = tk.StringVar()
        self.iface_combo = ttk.Combobox(topbar, textvariable=self.iface_var,
                                         width=30, state="readonly",
                                         font=("Consolas", 10))
        self.iface_combo.pack(side="left", padx=(0,16), pady=12)

        # Protocol filter
        tk.Label(topbar, text="Protocol:", bg="#161b22", fg="#8b949e",
                 font=("Consolas", 10)).pack(side="left", padx=(0,4))
        proto_combo = ttk.Combobox(topbar, textvariable=self.filter_proto,
                                    values=["ALL","HTTPS","HTTP","DNS","SSH","RDP","FTP","TCP","UDP"],
                                    width=8, state="readonly", font=("Consolas", 10))
        proto_combo.pack(side="left", padx=(0,12))
        proto_combo.bind("<<ComboboxSelected>>", lambda e: self._apply_filter())

        # Direction filter
        tk.Label(topbar, text="Direction:", bg="#161b22", fg="#8b949e",
                 font=("Consolas", 10)).pack(side="left", padx=(0,4))
        dir_combo = ttk.Combobox(topbar, textvariable=self.filter_dir,
                                  values=["ALL","IN","OUT"],
                                  width=6, state="readonly", font=("Consolas", 10))
        dir_combo.pack(side="left", padx=(0,16))
        dir_combo.bind("<<ComboboxSelected>>", lambda e: self._apply_filter())

        # Buttons
        self.btn_start = tk.Button(topbar, text="▶  Start", bg="#238636", fg="white",
                                    font=("Consolas", 10, "bold"), relief="flat",
                                    padx=14, pady=4, cursor="hand2",
                                    command=self._start_capture)
        self.btn_start.pack(side="left", padx=4)

        self.btn_stop = tk.Button(topbar, text="■  Stop", bg="#3d1f1f", fg="#f87171",
                                   font=("Consolas", 10, "bold"), relief="flat",
                                   padx=14, pady=4, cursor="hand2",
                                   state="disabled", command=self._stop_capture)
        self.btn_stop.pack(side="left", padx=4)

        self.btn_clear = tk.Button(topbar, text="⊘  Clear", bg="#21262d", fg="#8b949e",
                                    font=("Consolas", 10), relief="flat",
                                    padx=14, pady=4, cursor="hand2",
                                    command=self._clear)
        self.btn_clear.pack(side="left", padx=4)

        # Packet counter
        self.lbl_count = tk.Label(topbar, text="0 packets", bg="#161b22", fg="#3fb950",
                                   font=("Consolas", 10, "bold"))
        self.lbl_count.pack(side="right", padx=20)

        # Status dot
        self.status_dot = tk.Label(topbar, text="●", bg="#161b22", fg="#484f58",
                                    font=("Consolas", 14))
        self.status_dot.pack(side="right", padx=4)

        # ── Main pane (packet list + detail) ──
        paned = tk.PanedWindow(self.root, orient="vertical", bg="#0d1117",
                                sashwidth=5, sashrelief="flat")
        paned.pack(fill="both", expand=True, padx=0, pady=0)

        # ── Packet list ──
        list_frame = tk.Frame(paned, bg="#0d1117")
        paned.add(list_frame, minsize=200)

        cols = ("time","direction","src","dst","protocol","hostname","location","info")
        self.tree = ttk.Treeview(list_frame, columns=cols, show="headings",
                                  selectmode="browse")

        headers = {
            "time":      ("Time",      80),
            "direction": ("Dir",       50),
            "src":       ("Source IP", 130),
            "dst":       ("Dest IP",   130),
            "protocol":  ("Protocol",  90),
            "hostname":  ("Hostname",  180),
            "location":  ("Location",  180),
            "info":      ("Info",      260),
        }
        for col, (label, width) in headers.items():
            self.tree.heading(col, text=label, command=lambda c=col: self._sort(c))
            self.tree.column(col, width=width, minwidth=40, anchor="w")

        self.tree.pack(fill="both", expand=True, side="left")
        self.tree.bind("<<TreeviewSelect>>", self._on_select)

        sb = ttk.Scrollbar(list_frame, orient="vertical", command=self.tree.yview)
        sb.pack(side="right", fill="y")
        self.tree.configure(yscrollcommand=sb.set)

        # ── Detail panel ──
        detail_frame = tk.Frame(paned, bg="#0d1117")
        paned.add(detail_frame, minsize=120)

        tk.Label(detail_frame, text="Packet Detail", bg="#161b22", fg="#58a6ff",
                 font=("Consolas", 10, "bold"), anchor="w", padx=12, pady=6
                 ).pack(fill="x")

        self.detail_text = scrolledtext.ScrolledText(
            detail_frame, bg="#0d1117", fg="#c9d1d9",
            font=("Consolas", 10), relief="flat",
            insertbackground="#58a6ff", state="disabled",
            padx=12, pady=8
        )
        self.detail_text.pack(fill="both", expand=True)

        # Tag colors for detail text
        self.detail_text.tag_configure("key",   foreground="#58a6ff")
        self.detail_text.tag_configure("val",   foreground="#c9d1d9")
        self.detail_text.tag_configure("geo",   foreground="#3fb950")
        self.detail_text.tag_configure("warn",  foreground="#f87171")
        self.detail_text.tag_configure("head",  foreground="#e3b341", font=("Consolas",10,"bold"))

        # ── Status bar ──
        statusbar = tk.Frame(self.root, bg="#161b22", height=24)
        statusbar.pack(fill="x", side="bottom")
        statusbar.pack_propagate(False)
        self.lbl_status = tk.Label(statusbar, text="Ready — select an interface and press Start",
                                    bg="#161b22", fg="#6e7681", font=("Consolas", 9), anchor="w")
        self.lbl_status.pack(side="left", padx=12)

        # ── Style ──
        self._apply_style()

    def _apply_style(self):
        style = ttk.Style()
        style.theme_use("default")
        style.configure("Treeview",
                         background="#0d1117", foreground="#c9d1d9",
                         fieldbackground="#0d1117", rowheight=24,
                         font=("Consolas", 9), borderwidth=0)
        style.configure("Treeview.Heading",
                         background="#161b22", foreground="#8b949e",
                         font=("Consolas", 9, "bold"), relief="flat")
        style.map("Treeview",
                   background=[("selected","#1f3a5f")],
                   foreground=[("selected","#ffffff")])
        style.configure("TCombobox", fieldbackground="#21262d",
                         background="#21262d", foreground="#c9d1d9",
                         selectbackground="#21262d", selectforeground="#c9d1d9")
        style.configure("TScrollbar", background="#21262d", troughcolor="#0d1117",
                         arrowcolor="#8b949e", relief="flat")

    # ── Interface loading ─────────────────────────────────────────────────────

    def _load_interfaces(self):
        ifaces = get_windows_interfaces()
        self.iface_map = {desc: name for desc, name in ifaces}
        self.iface_combo["values"] = list(self.iface_map.keys())
        if ifaces:
            # Default to Wi-Fi if found
            for desc, name in ifaces:
                if "wi-fi" in desc.lower() or "wireless" in desc.lower():
                    self.iface_combo.set(desc)
                    return
            self.iface_combo.current(0)

    # ── Capture control ───────────────────────────────────────────────────────

    def _start_capture(self):
        desc = self.iface_var.get()
        if not desc:
            self._set_status("Please select a network interface first.", error=True)
            return
        iface = self.iface_map.get(desc, desc)
        self.capturing = True
        stop_event.clear()
        self.btn_start.config(state="disabled")
        self.btn_stop.config(state="normal", bg="#3d1f1f")
        self.status_dot.config(fg="#3fb950")
        self._set_status(f"Capturing on: {desc}")

        def run():
            try:
                sniff(iface=iface, prn=self._handle_packet, store=False,
                      filter="ip", stop_filter=lambda p: stop_event.is_set())
            except Exception as e:
                self.root.after(0, lambda: self._set_status(f"Error: {e}", error=True))

        self.sniffer_thread = threading.Thread(target=run, daemon=True)
        self.sniffer_thread.start()

    def _stop_capture(self):
        stop_event.set()
        self.capturing = False
        self.btn_start.config(state="normal")
        self.btn_stop.config(state="disabled", bg="#3d1f1f")
        self.status_dot.config(fg="#484f58")
        self._set_status(f"Capture stopped — {self.packet_count} packets captured.")

    def _clear(self):
        self.tree.delete(*self.tree.get_children())
        self.packet_rows.clear()
        self.packet_count = 0
        SEEN_IPS.clear()
        GEO_CACHE.clear()
        self.lbl_count.config(text="0 packets")
        self._clear_detail()

    # ── Packet processing ─────────────────────────────────────────────────────

    def _handle_packet(self, pkt):
        if not pkt.haslayer(IP):
            return
        src = pkt[IP].src
        dst = pkt[IP].dst
        src_local = is_local(src)
        dst_local = is_local(dst)
        if src_local and dst_local:
            return

        direction  = "IN"  if (not src_local and dst_local) else "OUT"
        remote_ip  = src if not src_local else dst
        proto      = get_proto_label(pkt)
        dns_q      = get_dns_query(pkt)
        http_inf   = get_http_info(pkt)
        geo        = get_geo(remote_ip)
        hostname   = resolve_host(remote_ip)
        ts         = datetime.now().strftime("%H:%M:%S.%f")[:-3]
        SEEN_IPS[remote_ip] += 1

        info = dns_q or http_inf or f"port {pkt[TCP].dport if pkt.haslayer(TCP) else (pkt[UDP].dport if pkt.haslayer(UDP) else '-')}"
        location = f"{geo['city']}, {geo['country']}"

        row = {
            "time": ts, "direction": direction, "src": src, "dst": dst,
            "protocol": proto, "hostname": hostname, "location": location,
            "info": info, "remote_ip": remote_ip, "geo": geo, "dns": dns_q,
            "http": http_inf, "seen": SEEN_IPS[remote_ip],
        }
        self.root.after(0, lambda r=row: self._insert_row(r))

    def _insert_row(self, row):
        # Filter check
        fp = self.filter_proto.get()
        fd = self.filter_dir.get()
        visible = (fp == "ALL" or fp in row["protocol"]) and \
                  (fd == "ALL" or fd == row["direction"])

        self.packet_rows.append(row)
        self.packet_count += 1
        self.lbl_count.config(text=f"{self.packet_count} packets")

        if not visible:
            return

        color = PROTO_COLORS.get(row["protocol"], "#64748b")
        tag = row["protocol"]
        iid = self.tree.insert("", "end", values=(
            row["time"], row["direction"], row["src"], row["dst"],
            row["protocol"], row["hostname"], row["location"], row["info"]
        ), tags=(tag, row["direction"]))

        self.tree.tag_configure(tag, foreground=color)
        self.tree.tag_configure("IN",  background="#0d1a0d")
        self.tree.tag_configure("OUT", background="#0d0d1a")

        # Auto-scroll to bottom
        self.tree.see(iid)

    def _apply_filter(self):
        # Re-render visible rows based on current filters
        self.tree.delete(*self.tree.get_children())
        fp = self.filter_proto.get()
        fd = self.filter_dir.get()
        for row in self.packet_rows:
            if (fp == "ALL" or fp in row["protocol"]) and \
               (fd == "ALL" or fd == row["direction"]):
                color = PROTO_COLORS.get(row["protocol"], "#64748b")
                tag   = row["protocol"]
                self.tree.insert("", "end", values=(
                    row["time"], row["direction"], row["src"], row["dst"],
                    row["protocol"], row["hostname"], row["location"], row["info"]
                ), tags=(tag, row["direction"]))
                self.tree.tag_configure(tag, foreground=color)
                self.tree.tag_configure("IN",  background="#0d1a0d")
                self.tree.tag_configure("OUT", background="#0d0d1a")

    # ── Detail panel ─────────────────────────────────────────────────────────

    def _on_select(self, event):
        sel = self.tree.selection()
        if not sel:
            return
        vals = self.tree.item(sel[0], "values")
        # Find matching row
        for row in reversed(self.packet_rows):
            if row["time"] == vals[0] and row["src"] == vals[2] and row["dst"] == vals[3]:
                self._show_detail(row)
                return

    def _show_detail(self, row):
        dt = self.detail_text
        dt.config(state="normal")
        dt.delete("1.0", "end")

        def line(key, val, tag="val"):
            dt.insert("end", f"  {key:<18}", "key")
            dt.insert("end", f"{val}\n", tag)

        dt.insert("end", f"  ═══ Packet Detail ═══\n\n", "head")
        line("Time",       row["time"])
        line("Direction",  row["direction"], "warn" if row["direction"]=="IN" else "val")
        line("Source IP",  row["src"])
        line("Dest IP",    row["dst"])
        line("Protocol",   row["protocol"])
        line("Port Info",  row["info"])
        dt.insert("end", "\n")
        dt.insert("end", "  ═══ Remote Host ═══\n\n", "head")
        line("Remote IP",  row["remote_ip"])
        line("Hostname",   row["hostname"])
        line("Times Seen", f"{row['seen']}x")
        dt.insert("end", "\n")
        dt.insert("end", "  ═══ Geo Location ═══\n\n", "head")
        line("City",       row["geo"]["city"],    "geo")
        line("Country",    row["geo"]["country"], "geo")
        line("ISP / Org",  row["geo"]["org"],     "geo")
        if row["dns"]:
            dt.insert("end", "\n")
            dt.insert("end", "  ═══ DNS ═══\n\n", "head")
            line("Query", row["dns"])
        if row["http"]:
            dt.insert("end", "\n")
            dt.insert("end", "  ═══ HTTP ═══\n\n", "head")
            line("Request", row["http"])

        dt.config(state="disabled")

    def _clear_detail(self):
        self.detail_text.config(state="normal")
        self.detail_text.delete("1.0", "end")
        self.detail_text.config(state="disabled")

    # ── Sorting ───────────────────────────────────────────────────────────────

    def _sort(self, col):
        items = [(self.tree.set(k, col), k) for k in self.tree.get_children()]
        items.sort()
        for i, (_, k) in enumerate(items):
            self.tree.move(k, "", i)

    # ── Helpers ───────────────────────────────────────────────────────────────

    def _set_status(self, msg, error=False):
        self.lbl_status.config(text=msg, fg="#f87171" if error else "#6e7681")


# ── Entry ─────────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    try:
        is_admin = ctypes.windll.shell32.IsUserAnAdmin()
    except:
        is_admin = False

    if not is_admin:
        import tkinter.messagebox as mb
        root = tk.Tk(); root.withdraw()
        mb.showerror("Administrator Required",
                     "NetWatch needs to be run as Administrator to capture packets.\n\n"
                     "Right-click your terminal → 'Run as administrator'\nthen run the script again.")
        sys.exit(1)

    root = tk.Tk()
    app = NetWatchApp(root)
    root.mainloop()
