import tkinter as tk
from tkinter import ttk, messagebox, scrolledtext, filedialog
import asyncio
import threading
import vt
import truststore
import json
import datetime
import csv
import io
import os
import configparser
import webbrowser

truststore.inject_into_ssl()


APP_VERSION = "0.1.0"

# Theme configuration
THEME = "dark"  # "dark" or "light"


def load_api_key():
    key = os.environ.get("VT_API_KEY")
    if key:
        return key

    config_path = os.path.join(os.path.dirname(__file__), "vt_config.ini")
    if os.path.exists(config_path):
        config = configparser.ConfigParser()
        config.read(config_path)
        if "virustotal" in config and "api_key" in config["virustotal"]:
            return config["virustotal"]["api_key"]

    return None


VT_API_KEY = load_api_key()


def save_api_key(key):
    config_path = os.path.join(os.path.dirname(__file__), "vt_config.ini")
    config = configparser.ConfigParser()
    config["virustotal"] = {"api_key": key}
    with open(config_path, "w") as f:
        config.write(f)


DARK_BG = "#0d1117"
CARD_BG = "#161b22"
BORDER_COLOR = "#30363d"
ACCENT_BLUE = "#58a6ff"
ACCENT_GREEN = "#3fb950"
ACCENT_RED = "#f85149"
ACCENT_YELLOW = "#d29922"
ACCENT_PURPLE = "#a371f7"
TEXT_PRIMARY = "#e6edf3"
TEXT_SECONDARY = "#8b949e"
TEXT_MUTED = "#6e7681"
INPUT_BG = "#0d1117"
BUTTON_BG = "#238636"
BUTTON_HOVER = "#2ea043"
BUTTON_DANGER = "#da3633"

LIGHT_BG = "#f5f5f5"
LIGHT_CARD_BG = "#ffffff"
LIGHT_BORDER_COLOR = "#d0d7de"
LIGHT_TEXT_PRIMARY = "#24292f"
LIGHT_TEXT_SECONDARY = "#57606a"
LIGHT_TEXT_MUTED = "#6e7781"
LIGHT_INPUT_BG = "#ffffff"


class ModernStyle:
    @staticmethod
    def configure_styles():
        style = ttk.Style()
        style.theme_use("clam")

        if THEME == "light":
            bg = LIGHT_BG
            card_bg = LIGHT_CARD_BG
            border = LIGHT_BORDER_COLOR
            text_primary = LIGHT_TEXT_PRIMARY
            text_secondary = LIGHT_TEXT_SECONDARY
            text_muted = LIGHT_TEXT_MUTED
            input_bg = LIGHT_INPUT_BG
        else:
            bg = DARK_BG
            card_bg = CARD_BG
            border = BORDER_COLOR
            text_primary = TEXT_PRIMARY
            text_secondary = TEXT_SECONDARY
            text_muted = TEXT_MUTED
            input_bg = INPUT_BG

        style.configure(".", background=bg, foreground=text_primary, font=("Segoe UI", 10))
        style.configure("TFrame", background=bg)
        style.configure("TLabel", background=bg, foreground=text_primary)
        style.configure("TLabelFrame", background=card_bg, borderwidth=1, relief="solid")
        style.configure("TLabelFrame.Label", background=card_bg, foreground=ACCENT_BLUE, font=("Segoe UI", 10, "bold"))

        style.configure("Card.TFrame", background=card_bg, borderwidth=1, relief="solid", bordercolor=border)
        style.configure("Title.TLabel", font=("Segoe UI", 20, "bold"), foreground=text_primary)
        style.configure("Subtitle.TLabel", font=("Segoe UI", 10), foreground=text_secondary)
        style.configure("Header.TLabel", font=("Segoe UI", 11, "bold"), foreground=ACCENT_BLUE)
        style.configure("Stat.TLabel", font=("JetBrains Mono", 10), foreground=TEXT_PRIMARY)
        style.configure("StatValue.TLabel", font=("JetBrains Mono", 14, "bold"), foreground=ACCENT_BLUE)
        style.configure("Muted.TLabel", foreground=text_muted)

        style.configure("TEntry", fieldbackground=input_bg, foreground=text_primary, borderwidth=1, relief="flat", padding=8)
        style.map("TEntry", bordercolor=[("focus", ACCENT_BLUE), ("!focus", border)])

        style.configure("TCombobox", fieldbackground=input_bg, background=input_bg, foreground=text_primary, borderwidth=1, relief="flat", padding=8)
        style.map("TCombobox",
            fieldbackground=[("readonly", input_bg), ("disabled", input_bg)],
            background=[("readonly", input_bg), ("disabled", input_bg)],
            foreground=[("readonly", text_primary), ("disabled", text_muted)],
            bordercolor=[("focus", ACCENT_BLUE), ("!focus", border)])

        style.configure("Primary.TButton", font=("Segoe UI", 10, "bold"), padding=(20, 10), background=BUTTON_BG, foreground="white", borderwidth=0)
        style.map("Primary.TButton", background=[("active", BUTTON_HOVER), ("pressed", "#1f6f2b"), ("disabled", BORDER_COLOR)])

        style.configure("Secondary.TButton", font=("Segoe UI", 10), padding=(15, 8), background=BORDER_COLOR, foreground=TEXT_PRIMARY, borderwidth=0)
        style.map("Secondary.TButton", background=[("active", "#484f58"), ("pressed", "#30363d"), ("disabled", "#21262d")])

        style.configure("Danger.TButton", font=("Segoe UI", 10), padding=(15, 8), background=BUTTON_DANGER, foreground="white", borderwidth=0)
        style.map("Danger.TButton", background=[("active", "#f85149"), ("pressed", "#b32d2d")])

        style.configure("TNotebook", background=bg, borderwidth=0)
        style.configure(
            "TNotebook.Tab",
            background=CARD_BG,
            foreground=TEXT_SECONDARY,
            padding=(24, 10),
            font=("Segoe UI", 10, "bold"),
            borderwidth=1,
            relief="solid",
            bordercolor=BORDER_COLOR,
        )
        style.map(
            "TNotebook.Tab",
            background=[("selected", "#21262d"), ("active", "#1b1f24")],
            foreground=[("selected", ACCENT_BLUE)],
            bordercolor=[("selected", ACCENT_BLUE)],
        )

        style.configure("TProgressbar", background=ACCENT_BLUE, troughcolor=CARD_BG, borderwidth=0, thickness=4)
        style.configure("Horizontal.TProgressbar", background=ACCENT_BLUE)

        style.configure("TSeparator", background=BORDER_COLOR)

        style.configure("Malicious.TLabel", foreground=ACCENT_RED, font=("JetBrains Mono", 10, "bold"))
        style.configure("Suspicious.TLabel", foreground=ACCENT_YELLOW, font=("JetBrains Mono", 10, "bold"))
        style.configure("Clean.TLabel", foreground=ACCENT_GREEN, font=("JetBrains Mono", 10, "bold"))
        style.configure("Undetected.TLabel", foreground=TEXT_MUTED, font=("JetBrains Mono", 10))


class VirusTotalGUI:
    def __init__(self, root):
        self.root = root
        self.root.title("VirusTotal Intelligence")
        self.root.geometry("1100x800")
        self.root.minsize(900, 650)
        self.root.configure(bg=DARK_BG if THEME == "dark" else LIGHT_BG)

        ModernStyle.configure_styles()
        self.root.option_add("*TCombobox*Listbox.background", CARD_BG)
        self.root.option_add("*TCombobox*Listbox.foreground", TEXT_PRIMARY)
        self.root.option_add("*TCombobox*Listbox.selectBackground", ACCENT_BLUE)
        self.root.option_add("*TCombobox*Listbox.selectForeground", "#ffffff")
        self.create_widgets()
        self.client = None
        self.current_result = None
        self.detection_data = []
        self.relations_data = []

        if not VT_API_KEY:
            self.root.after(100, self.prompt_api_key)

    def create_widgets(self):
        self.root.columnconfigure(0, weight=1)
        self.root.rowconfigure(0, weight=1)

        menubar = tk.Menu(self.root, bg=CARD_BG, fg=TEXT_PRIMARY, activebackground=ACCENT_BLUE, activeforeground="white", borderwidth=0)
        settings_menu = tk.Menu(menubar, tearoff=0, bg=CARD_BG, fg=TEXT_PRIMARY, activebackground=ACCENT_BLUE, activeforeground="white")
        settings_menu.add_command(label="Change API Key", command=self.change_api_key)
        settings_menu.add_command(label="Check for Updates", command=self.check_for_updates)
        settings_menu.add_command(label="Toggle Light/Dark Mode", command=self.toggle_theme)
        settings_menu.add_separator()
        settings_menu.add_command(label="Exit", command=self.root.quit)
        menubar.add_cascade(label="Settings", menu=settings_menu)
        self.root.config(menu=menubar)

        main_container = tk.Frame(self.root, bg=DARK_BG)
        main_container.grid(row=0, column=0, sticky="nsew", padx=24, pady=24)
        main_container.columnconfigure(0, weight=1)
        main_container.rowconfigure(2, weight=1)

        self.create_header(main_container)
        self.create_input_section(main_container)
        self.create_results_section(main_container)
        self.create_status_bar(main_container)

    def create_header(self, parent):
        header_frame = tk.Frame(parent, bg=DARK_BG)
        header_frame.grid(row=0, column=0, sticky="ew", pady=(0, 24))
        header_frame.columnconfigure(1, weight=1)

        logo_frame = tk.Frame(header_frame, bg=DARK_BG)
        logo_frame.grid(row=0, column=0, sticky="w")

        canvas = tk.Canvas(logo_frame, width=40, height=40, bg=DARK_BG, highlightthickness=0)
        canvas.pack(side=tk.LEFT, padx=(0, 12))
        self.draw_shield_icon(canvas)

        title_frame = tk.Frame(logo_frame, bg=DARK_BG)
        title_frame.pack(side=tk.LEFT)
        ttk.Label(title_frame, text="VirusTotal Intelligence", style="Title.TLabel").pack(anchor="w")
        ttk.Label(title_frame, text="Threat intelligence lookup & analysis", style="Subtitle.TLabel").pack(anchor="w")

        self.api_status = tk.Label(header_frame, text="● API Connected", bg=DARK_BG, fg=ACCENT_GREEN, font=("Segoe UI", 9))
        self.api_status.grid(row=0, column=2, sticky="e")

    def draw_shield_icon(self, canvas):
        canvas.create_polygon(20, 4, 36, 12, 36, 28, 20, 36, 4, 28, 4, 12, fill=ACCENT_BLUE, outline="")
        canvas.create_polygon(20, 10, 32, 16, 32, 26, 20, 32, 8, 26, 8, 16, fill="#1f6feb", outline="")
        canvas.create_oval(16, 14, 24, 22, fill=ACCENT_BLUE, outline="")
        canvas.create_text(20, 38, text="VT", fill=ACCENT_BLUE, font=("Segoe UI", 6, "bold"))

    def create_input_section(self, parent):
        card = tk.Frame(parent, bg=CARD_BG, highlightbackground=BORDER_COLOR, highlightthickness=1)
        card.grid(row=1, column=0, sticky="ew", pady=(0, 16))
        card.columnconfigure(1, weight=1)

        inner = tk.Frame(card, bg=CARD_BG)
        inner.pack(fill=tk.X, padx=20, pady=20)
        inner.columnconfigure(1, weight=1)

        ttk.Label(inner, text="QUERY", style="Header.TLabel").grid(row=0, column=0, columnspan=4, sticky="w", pady=(0, 12))

        ttk.Label(inner, text="TYPE", style="Muted.TLabel").grid(row=1, column=0, sticky="w", padx=(0, 12))
        self.type_var = tk.StringVar(value="hash")
        self.type_combo = ttk.Combobox(
            inner,
            textvariable=self.type_var,
            values=["hash", "ip", "domain", "url"],
            state="readonly",
            width=14,
            font=("Segoe UI", 10)
        )
        self.type_combo.grid(row=2, column=0, sticky="w", padx=(0, 12), pady=(0, 16))
        self.type_combo.bind("<<ComboboxSelected>>", self.on_type_change)

        type_desc = {
            "hash": "SHA256, SHA1, MD5",
            "ip": "IPv4 or IPv6 address",
            "domain": "Domain name (e.g., google.com)",
            "url": "Full URL (e.g., https://example.com)"
        }
        self.type_hint = ttk.Label(inner, text=type_desc["hash"], style="Muted.TLabel")
        self.type_hint.grid(row=1, column=1, columnspan=2, sticky="w", pady=(0, 4))

        ttk.Label(inner, text="VALUE", style="Muted.TLabel").grid(row=1, column=3, sticky="w", padx=(24, 12))

        self.entry = ttk.Entry(inner, width=50, font=("JetBrains Mono", 10))
        self.entry.grid(row=2, column=1, columnspan=2, sticky="ew", padx=(0, 12), pady=(0, 16), ipady=4)
        self.entry.bind("<Return>", lambda e: self.start_lookup())
        self.entry.insert(0, "3f25bd9bd235e8749243e21a9f58a6b37855dbc8df5d0d8e05e2ab9f9e277b8b")
        self.entry.bind("<FocusIn>", lambda e: self.on_entry_focus_in())
        self.entry.bind("<FocusOut>", lambda e: self.on_entry_focus_out())

        button_frame = tk.Frame(inner, bg=CARD_BG)
        button_frame.grid(row=2, column=3, sticky="e", pady=(0, 16))

        self.lookup_btn = ttk.Button(button_frame, text="🔍  Lookup", command=self.start_lookup, style="Primary.TButton")
        self.lookup_btn.pack(side=tk.LEFT, padx=(0, 8))

        self.clear_btn = ttk.Button(button_frame, text="Clear", command=self.clear_results, style="Secondary.TButton")
        self.clear_btn.pack(side=tk.LEFT)

        self.progress_frame = tk.Frame(inner, bg=CARD_BG)
        self.progress_frame.grid(row=3, column=0, columnspan=4, sticky="ew", pady=(8, 0))
        self.progress_frame.columnconfigure(0, weight=1)

        self.progress = ttk.Progressbar(self.progress_frame, mode="indeterminate", style="Horizontal.TProgressbar")
        self.progress.grid(row=0, column=0, sticky="ew")
        self.progress_frame.grid_remove()

        self.progress_label = ttk.Label(self.progress_frame, text="Querying VirusTotal...", style="Muted.TLabel")
        self.progress_label.grid(row=1, column=0, sticky="w", pady=(6, 0))

    def on_type_change(self, event=None):
        type_desc = {
            "hash": "SHA256, SHA1, MD5",
            "ip": "IPv4 or IPv6 address",
            "domain": "Domain name (e.g., google.com)",
            "url": "Full URL (e.g., https://example.com)"
        }
        examples = {
            "hash": "3f25bd9bd235e8749243e21a9f58a6b37855dbc8df5d0d8e05e2ab9f9e277b8b",
            "ip": "8.8.8.8",
            "domain": "google.com",
            "url": "https://example.com"
        }
        self.type_hint.config(text=type_desc.get(self.type_var.get(), ""))
        self.entry.delete(0, tk.END)
        self.entry.insert(0, examples.get(self.type_var.get(), ""))

    def on_entry_focus_in(self):
        self.entry.configure(style="TEntry")

    def on_entry_focus_out(self):
        pass

    def create_results_section(self, parent):
        self.notebook = ttk.Notebook(parent)
        self.notebook.grid(row=2, column=0, sticky="nsew")

        self.create_summary_tab()
        self.create_detection_tab()
        self.create_details_tab()
        self.create_relations_tab()

    def create_summary_tab(self):
        frame = tk.Frame(self.notebook, bg=DARK_BG)
        self.notebook.add(frame, text="  Overview  ")
        frame.columnconfigure(0, weight=1)
        frame.rowconfigure(1, weight=1)

        header = tk.Frame(frame, bg=CARD_BG, highlightbackground=BORDER_COLOR, highlightthickness=1)
        header.grid(row=0, column=0, sticky="ew", padx=8, pady=(8, 4))
        header.columnconfigure(1, weight=1)

        self.threat_badge = tk.Label(
            header,
            text="UNKNOWN",
            bg="#21262d",
            fg=TEXT_SECONDARY,
            font=("Segoe UI", 11, "bold"),
            padx=18,
            pady=8,
        )
        self.threat_badge.configure(highlightbackground=BORDER_COLOR, highlightthickness=1)
        self.threat_badge.grid(row=0, column=0, sticky="w", padx=(12, 8), pady=8)

        info_actions = tk.Frame(header, bg=CARD_BG)
        info_actions.grid(row=0, column=1, sticky="e", padx=(8, 12), pady=8)

        self.object_info = tk.Label(info_actions, text="No data", bg=CARD_BG, fg=TEXT_MUTED, font=("Segoe UI", 9))
        self.object_info.pack(side=tk.LEFT, padx=(0, 8))

        self.open_vt_btn = ttk.Button(
            info_actions,
            text="Open in VirusTotal",
            style="Secondary.TButton",
            command=self.open_in_virustotal,
        )
        self.open_vt_btn.pack(side=tk.LEFT)

        self.summary_canvas = tk.Canvas(frame, bg=DARK_BG, highlightthickness=0)
        self.summary_canvas.grid(row=1, column=0, sticky="nsew", padx=8, pady=(0, 8))
        self.summary_scrollbar = ttk.Scrollbar(frame, orient="vertical", command=self.summary_canvas.yview)
        self.summary_scrollbar.grid(row=1, column=1, sticky="ns", pady=(0, 8))
        self.summary_canvas.configure(yscrollcommand=self.summary_scrollbar.set)

        self.summary_inner = tk.Frame(self.summary_canvas, bg=DARK_BG)
        self.summary_window = self.summary_canvas.create_window((0, 0), window=self.summary_inner, anchor="nw")
        self.summary_inner.bind("<Configure>", lambda e: self.summary_canvas.configure(scrollregion=self.summary_canvas.bbox("all")))
        self.summary_canvas.bind("<Configure>", lambda e: self.summary_canvas.itemconfig(self.summary_window, width=e.width))

        self.summary_canvas.bind_all("<MouseWheel>", lambda e: self.summary_canvas.yview_scroll(int(-1*(e.delta/120)), "units"))

    def create_detection_tab(self):
        frame = tk.Frame(self.notebook, bg=DARK_BG)
        self.notebook.add(frame, text="  Detections  ")
        frame.columnconfigure(0, weight=1)
        frame.rowconfigure(1, weight=1)

        header = tk.Frame(frame, bg=CARD_BG, highlightbackground=BORDER_COLOR, highlightthickness=1)
        header.grid(row=0, column=0, sticky="ew", padx=8, pady=(8, 4))
        header.columnconfigure(0, weight=1)

        ttk.Label(header, text="ENGINE DETECTIONS", style="Header.TLabel").grid(
            row=0, column=0, sticky="w", padx=12, pady=8
        )
        ttk.Button(
            header,
            text="📥 Export CSV",
            command=self.export_detections_csv,
            style="Secondary.TButton",
        ).grid(row=0, column=1, sticky="e", padx=12, pady=8)

        self.detection_canvas = tk.Canvas(frame, bg=DARK_BG, highlightthickness=0)
        self.detection_canvas.grid(row=1, column=0, sticky="nsew", padx=8, pady=(0, 8))
        self.detection_scrollbar = ttk.Scrollbar(frame, orient="vertical", command=self.detection_canvas.yview)
        self.detection_scrollbar.grid(row=1, column=1, sticky="ns", pady=(0, 8))
        self.detection_canvas.configure(yscrollcommand=self.detection_scrollbar.set)

        self.detection_inner = tk.Frame(self.detection_canvas, bg=DARK_BG)
        self.detection_window = self.detection_canvas.create_window((0, 0), window=self.detection_inner, anchor="nw")
        self.detection_inner.bind("<Configure>", lambda e: self.detection_canvas.configure(scrollregion=self.detection_canvas.bbox("all")))
        self.detection_canvas.bind("<Configure>", lambda e: self.detection_canvas.itemconfig(self.detection_window, width=e.width))

        self.detection_canvas.bind_all("<MouseWheel>", lambda e: self.detection_canvas.yview_scroll(int(-1*(e.delta/120)), "units"))

    def create_details_tab(self):
        frame = tk.Frame(self.notebook, bg=DARK_BG)
        self.notebook.add(frame, text="  Raw Data  ")
        frame.columnconfigure(0, weight=1)
        frame.rowconfigure(1, weight=1)

        header = tk.Frame(frame, bg=CARD_BG, highlightbackground=BORDER_COLOR, highlightthickness=1)
        header.grid(row=0, column=0, sticky="ew", padx=8, pady=(8, 4))
        header.columnconfigure(0, weight=1)

        ttk.Label(header, text="RAW JSON RESPONSE", style="Header.TLabel").grid(
            row=0, column=0, sticky="w", padx=12, pady=8
        )
        ttk.Button(
            header,
            text="📥 Export CSV",
            command=self.export_raw_csv,
            style="Secondary.TButton",
        ).grid(row=0, column=1, sticky="e", padx=12, pady=8)

        self.details_text = scrolledtext.ScrolledText(
            frame,
            wrap=tk.WORD,
            font=("JetBrains Mono", 10),
            bg=INPUT_BG,
            fg=TEXT_PRIMARY,
            insertbackground=ACCENT_BLUE,
            selectbackground="#264f78",
            relief="flat",
            borderwidth=1,
            highlightbackground=BORDER_COLOR,
            highlightthickness=1,
            padx=12,
            pady=12
        )
        self.details_text.grid(row=1, column=0, sticky="nsew", padx=8, pady=(0, 8))

    def create_relations_tab(self):
        frame = tk.Frame(self.notebook, bg=DARK_BG)
        self.notebook.add(frame, text="  Relations  ")
        frame.columnconfigure(0, weight=1)
        frame.rowconfigure(1, weight=1)

        header = tk.Frame(frame, bg=CARD_BG, highlightbackground=BORDER_COLOR, highlightthickness=1)
        header.grid(row=0, column=0, sticky="ew", padx=8, pady=(8, 4))
        header.columnconfigure(0, weight=1)

        ttk.Label(header, text="RELATED OBJECTS", style="Header.TLabel").grid(
            row=0, column=0, sticky="w", padx=12, pady=8
        )
        ttk.Button(
            header,
            text="📥 Export CSV",
            command=self.export_relations_csv,
            style="Secondary.TButton",
        ).grid(row=0, column=1, sticky="e", padx=12, pady=8)

        self.relations_canvas = tk.Canvas(frame, bg=DARK_BG, highlightthickness=0)
        self.relations_canvas.grid(row=1, column=0, sticky="nsew", padx=8, pady=(0, 8))
        self.relations_scrollbar = ttk.Scrollbar(frame, orient="vertical", command=self.relations_canvas.yview)
        self.relations_scrollbar.grid(row=1, column=1, sticky="ns", pady=(0, 8))
        self.relations_canvas.configure(yscrollcommand=self.relations_scrollbar.set)

        self.relations_inner = tk.Frame(self.relations_canvas, bg=DARK_BG)
        self.relations_window = self.relations_canvas.create_window((0, 0), window=self.relations_inner, anchor="nw")
        self.relations_inner.bind("<Configure>", lambda e: self.relations_canvas.configure(scrollregion=self.relations_canvas.bbox("all")))
        self.relations_canvas.bind("<Configure>", lambda e: self.relations_canvas.itemconfig(self.relations_window, width=e.width))

    def create_status_bar(self, parent):
        status_frame = tk.Frame(parent, bg=CARD_BG, highlightbackground=BORDER_COLOR, highlightthickness=1)
        status_frame.grid(row=3, column=0, sticky="ew", pady=(20, 0))
        status_frame.columnconfigure(1, weight=1)

        inner = tk.Frame(status_frame, bg=CARD_BG)
        inner.pack(fill=tk.X, padx=16, pady=8)

        self.status_icon = tk.Label(inner, text="●", bg=CARD_BG, fg=ACCENT_GREEN, font=("Segoe UI", 10))
        self.status_icon.pack(side=tk.LEFT, padx=(0, 8))

        self.status_var = tk.StringVar(value="Ready to query")
        self.status_label = tk.Label(inner, textvariable=self.status_var, bg=CARD_BG, fg=TEXT_SECONDARY, font=("Segoe UI", 9))
        self.status_label.pack(side=tk.LEFT)

        self.query_count = tk.Label(inner, text="Queries: 0", bg=CARD_BG, fg=TEXT_MUTED, font=("Segoe UI", 9))
        self.query_count.pack(side=tk.RIGHT)

        self.query_count_var = 0

    def start_lookup(self):
        value = self.entry.get().strip()
        if not value:
            self.show_toast("Please enter a value to look up")
            return

        self.lookup_btn.config(state=tk.DISABLED)
        self.clear_btn.config(state=tk.DISABLED)
        self.entry.config(state=tk.DISABLED)
        self.type_combo.config(state=tk.DISABLED)

        self.progress_frame.grid()
        self.progress.start(10)
        self.status_var.set("Querying VirusTotal API...")
        self.status_icon.config(text="⟳", fg=ACCENT_BLUE)

        self.clear_results()

        thread = threading.Thread(target=self.run_lookup, args=(value,), daemon=True)
        thread.start()

    def run_lookup(self, value):
        try:
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            result = loop.run_until_complete(self.lookup(value))
            self.root.after(0, self.on_lookup_complete, result, None)
        except Exception as e:
            self.root.after(0, self.on_lookup_complete, None, str(e))

    async def lookup(self, value):
        async with vt.Client(VT_API_KEY, verify_ssl=False) as client:
            self.client = client
            obj_type = self.type_var.get()

            if obj_type == "hash":
                obj = await client.get_object_async(f"/files/{value}")
            elif obj_type == "ip":
                obj = await client.get_object_async(f"/ip_addresses/{value}")
            elif obj_type == "domain":
                obj = await client.get_object_async(f"/domains/{value}")
            elif obj_type == "url":
                url_id = vt.url_id(value)
                obj = await client.get_object_async(f"/urls/{url_id}")
            else:
                raise ValueError(f"Unknown type: {obj_type}")

            return obj

    def on_lookup_complete(self, result, error):
        self.progress.stop()
        self.progress_frame.grid_remove()

        self.lookup_btn.config(state=tk.NORMAL)
        self.clear_btn.config(state=tk.NORMAL)
        self.entry.config(state=tk.NORMAL)
        self.type_combo.config(state="readonly")

        if error:
            self.status_var.set(f"Error: {error}")
            self.status_icon.config(text="✕", fg=ACCENT_RED)
            self.show_toast(f"Lookup failed: {error}")
            return

        self.query_count_var += 1
        self.query_count.config(text=f"Queries: {self.query_count_var}")
        self.status_var.set("Lookup complete")
        self.status_icon.config(text="✓", fg=ACCENT_GREEN)
        self.display_results(result)

    def display_results(self, obj):
        self.current_result = obj
        self.clear_result_displays()

        self.object_info.config(text=f"{obj.type.upper()} • {obj.id[:32]}...")

        stats = getattr(obj, "last_analysis_stats", {})
        malicious = stats.get("malicious", 0)
        suspicious = stats.get("suspicious", 0)
        total = sum(stats.values())

        if malicious > 0:
            threat_level = f"MALICIOUS ({malicious}/{total})"
            self.threat_badge.config(text=threat_level, bg=ACCENT_RED, fg="white")
        elif suspicious > 0:
            threat_level = f"SUSPICIOUS ({suspicious}/{total})"
            self.threat_badge.config(text=threat_level, bg=ACCENT_YELLOW, fg="#0d1117")
        elif total > 0:
            threat_level = f"CLEAN (0/{total})"
            self.threat_badge.config(text=threat_level, bg=ACCENT_GREEN, fg="white")
        else:
            threat_level = "UNKNOWN"
            self.threat_badge.config(text=threat_level, bg="#21262d", fg=TEXT_SECONDARY)

        self.build_summary_cards(obj)
        self.build_detection_list(obj)
        self.build_details_json(obj)
        self.build_relations(obj)

    def open_in_virustotal(self):
        """Open the current IOC in the VirusTotal web UI."""
        obj = self.current_result
        if not obj:
            self.show_toast("No result to open")
            return

        obj_type = getattr(obj, "type", "") or ""
        obj_id = getattr(obj, "id", "") or ""

        # Map API object types to web UI URLs
        if obj_type == "file":
            url = f"https://www.virustotal.com/gui/file/{obj_id}"
        elif obj_type == "ip_address":
            url = f"https://www.virustotal.com/gui/ip-address/{obj_id}"
        elif obj_type == "domain":
            url = f"https://www.virustotal.com/gui/domain/{obj_id}"
        elif obj_type == "url":
            # VT API returns URL objects with an encoded id; the same id is used in the GUI
            url = f"https://www.virustotal.com/gui/url/{obj_id}"
        else:
            self.show_toast(f"Cannot build URL for type: {obj_type}")
            return

        try:
            webbrowser.open(url)
        except Exception as e:
            self.show_toast(f"Failed to open in browser: {e}")

    def toggle_theme(self):
        """Toggle between light and dark themes and reconfigure styles."""
        global THEME
        THEME = "light" if THEME == "dark" else "dark"

        ModernStyle.configure_styles()
        # Update root background to match theme
        self.root.configure(bg=DARK_BG if THEME == "dark" else LIGHT_BG)

        # Force a redraw of main containers
        self.root.update_idletasks()

    def check_for_updates(self):
        """Check GitHub for a newer release or tag."""
        # Simple HTTP check using urllib to avoid extra dependencies
        import urllib.request
        import urllib.error
        import json as _json

        latest_version = None
        try:
            # Try latest release first
            req = urllib.request.Request(
                "https://api.github.com/repos/sidoyle/virustotal-intelligence/releases/latest",
                headers={"Accept": "application/vnd.github+json"},
            )
            with urllib.request.urlopen(req, timeout=5) as resp:
                data = _json.loads(resp.read().decode("utf-8"))
                latest_version = data.get("tag_name") or data.get("name")
        except urllib.error.HTTPError:
            # Fallback to tags if no releases are defined
            try:
                req = urllib.request.Request(
                    "https://api.github.com/repos/sidoyle/virustotal-intelligence/tags",
                    headers={"Accept": "application/vnd.github+json"},
                )
                with urllib.request.urlopen(req, timeout=5) as resp:
                    data = _json.loads(resp.read().decode("utf-8"))
                    if isinstance(data, list) and data:
                        latest_version = data[0].get("name")
            except Exception as e:
                self.show_toast(f"Update check failed: {e}")
                return
        except Exception as e:
            self.show_toast(f"Update check failed: {e}")
            return

        if not latest_version:
            self.show_toast("Could not determine latest version")
            return

        # Normalize versions (strip leading 'v')
        current = APP_VERSION.lstrip("v")
        latest = str(latest_version).lstrip("v")

        if latest == current:
            messagebox.showinfo("Check for Updates", f"You are running the latest version ({current}).")
        else:
            messagebox.showinfo(
                "Check for Updates",
                f"A newer version is available: {latest}\n\nCurrent version: {current}\n\nVisit GitHub to download the latest release.",
            )

    def build_summary_cards(self, obj):
        cards_data = []

        if hasattr(obj, "meaningful_name") and obj.meaningful_name:
            cards_data.append(("Name", obj.meaningful_name, "📄"))

        if hasattr(obj, "type_description") and obj.type_description:
            cards_data.append(("Type", obj.type_description, "🏷️"))

        stats = getattr(obj, "last_analysis_stats", {})
        if stats:
            total = sum(stats.values())
            malicious = stats.get("malicious", 0)
            suspicious = stats.get("suspicious", 0)
            undetected = stats.get("undetected", 0)
            harmless = stats.get("harmless", 0)

            cards_data.append(("Detections", f"{malicious + suspicious}/{total} flagged", "🔍"))
            cards_data.append(("Malicious", str(malicious), "🔴"))
            cards_data.append(("Suspicious", str(suspicious), "🟡"))
            cards_data.append(("Harmless", str(harmless), "🟢"))
            cards_data.append(("Undetected", str(undetected), "⚪"))

        if hasattr(obj, "reputation") and obj.reputation is not None:
            rep_text = f"{obj.reputation:+d}" if obj.reputation != 0 else "Neutral"
            rep_icon = "📈" if obj.reputation > 0 else "📉" if obj.reputation < 0 else "➖"
            cards_data.append(("Reputation", rep_text, rep_icon))

        if hasattr(obj, "categories") and obj.categories:
            cats = list(obj.categories.keys()) if hasattr(obj.categories, "keys") else list(obj.categories)
            cards_data.append(("Categories", ", ".join(cats[:5]), "📂"))

        if hasattr(obj, "tags") and obj.tags:
            cards_data.append(("Tags", ", ".join(obj.tags[:8]), "🏷️"))

        if hasattr(obj, "size") and obj.size:
            size_mb = obj.size / (1024 * 1024)
            cards_data.append(("Size", f"{size_mb:.2f} MB", "💾"))

        for attr_name, label, icon in [
            ("first_submission_date", "First Seen", "📅"),
            ("last_submission_date", "Last Seen", "📅"),
            ("last_analysis_date", "Last Analysis", "🔬"),
        ]:
            if hasattr(obj, attr_name) and getattr(obj, attr_name):
                val = getattr(obj, attr_name)
                if isinstance(val, (int, float)):
                    dt = datetime.datetime.fromtimestamp(val)
                    cards_data.append((label, dt.strftime("%Y-%m-%d %H:%M:%S UTC"), icon))
                elif isinstance(val, datetime.datetime):
                    cards_data.append((label, val.strftime("%Y-%m-%d %H:%M:%S UTC"), icon))

        if hasattr(obj, "times_submitted") and obj.times_submitted:
            cards_data.append(("Submissions", str(obj.times_submitted), "🔄"))

        for i, (label, value, icon) in enumerate(cards_data):
            self.create_summary_card(label, value, icon, i)

    def create_summary_card(self, label, value, icon, index):
        card = tk.Frame(self.summary_inner, bg=CARD_BG, highlightbackground=BORDER_COLOR, highlightthickness=1)
        card.grid(row=index // 2, column=index % 2, sticky="nsew", padx=4, pady=4)
        card.grid_columnconfigure(0, weight=1)
        self.summary_inner.grid_columnconfigure(index % 2, weight=1)

        header = tk.Frame(card, bg=CARD_BG)
        header.pack(fill=tk.X, padx=16, pady=(12, 4))

        tk.Label(header, text=icon, bg=CARD_BG, fg=ACCENT_BLUE, font=("Segoe UI", 14)).pack(side=tk.LEFT)
        tk.Label(header, text=label, bg=CARD_BG, fg=TEXT_SECONDARY, font=("Segoe UI", 9)).pack(side=tk.LEFT, padx=(8, 0))

        tk.Label(card, text=value, bg=CARD_BG, fg=TEXT_PRIMARY, font=("JetBrains Mono", 11), wraplength=280, justify="left").pack(fill=tk.X, padx=16, pady=(0, 12))

    def build_detection_list(self, obj):
        if not hasattr(obj, "last_analysis_results"):
            tk.Label(self.detection_inner, text="No detection data available", bg=DARK_BG, fg=TEXT_MUTED, font=("Segoe UI", 10)).pack(pady=40)
            return

        detections = obj.last_analysis_results
        stats = getattr(obj, "last_analysis_stats", {})

        self.detection_data = []

        summary_frame = tk.Frame(self.detection_inner, bg=CARD_BG, highlightbackground=BORDER_COLOR, highlightthickness=1)
        summary_frame.pack(fill=tk.X, padx=4, pady=4, ipady=12)

        tk.Label(summary_frame, text="SUMMARY", bg=CARD_BG, fg=TEXT_SECONDARY, font=("Segoe UI", 8, "bold")).pack(anchor="w", padx=16, pady=(12, 4))

        total = sum(stats.values())
        categories = [
            ("Malicious", stats.get("malicious", 0), ACCENT_RED),
            ("Suspicious", stats.get("suspicious", 0), ACCENT_YELLOW),
            ("Harmless", stats.get("harmless", 0), ACCENT_GREEN),
            ("Undetected", stats.get("undetected", 0), TEXT_MUTED),
        ]

        bars_frame = tk.Frame(summary_frame, bg=CARD_BG)
        bars_frame.pack(fill=tk.X, padx=16, pady=(0, 12))

        for cat, count, color in categories:
            row = tk.Frame(bars_frame, bg=CARD_BG)
            row.pack(fill=tk.X, pady=2)
            pct = (count / total * 100) if total > 0 else 0
            tk.Label(row, text=f"{cat}:", bg=CARD_BG, fg=TEXT_PRIMARY, font=("JetBrains Mono", 9), width=12, anchor="w").pack(side=tk.LEFT)
            bar_bg = tk.Frame(row, bg="#21262d", height=6)
            bar_bg.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(8, 8))
            if count > 0:
                bar_fill = tk.Frame(bar_bg, bg=color, height=6)
                bar_fill.place(relwidth=pct/100, relheight=1)
            tk.Label(row, text=f"{count} ({pct:.1f}%)", bg=CARD_BG, fg=color, font=("JetBrains Mono", 9, "bold"), width=10, anchor="e").pack(side=tk.LEFT)

        tk.Label(self.detection_inner, text="PER-ENGINE RESULTS", bg=DARK_BG, fg=TEXT_SECONDARY, font=("Segoe UI", 8, "bold")).pack(anchor="w", padx=8, pady=(12, 4))

        sorted_det = sorted(detections.items(), key=lambda x: (x[1].get("category", "") not in ("malicious", "suspicious"), x[0].lower()))

        for engine, detail in sorted_det:
            cat = detail.get("category", "unknown")
            result = detail.get("result", "N/A")
            method = detail.get("method", "static")

            self.detection_data.append({
                "engine": engine,
                "category": cat,
                "result": result,
                "method": method
            })

            row = tk.Frame(self.detection_inner, bg=CARD_BG, highlightbackground=BORDER_COLOR, highlightthickness=1)
            row.pack(fill=tk.X, padx=4, pady=2)
            row.columnconfigure(1, weight=1)

            cat_colors = {
                "malicious": ACCENT_RED,
                "suspicious": ACCENT_YELLOW,
                "harmless": ACCENT_GREEN,
                "undetected": TEXT_MUTED,
                "timeout": ACCENT_PURPLE,
                "failure": "#8b949e"
            }
            color = cat_colors.get(cat, TEXT_MUTED)

            indicator = tk.Frame(row, bg=color, width=4)
            indicator.grid(row=0, column=0, rowspan=2, sticky="ns")

            tk.Label(row, text=engine, bg=CARD_BG, fg=TEXT_PRIMARY, font=("JetBrains Mono", 9)).grid(row=0, column=1, sticky="w", padx=12, pady=(6, 0))
            tk.Label(row, text=result if result != "N/A" else "—", bg=CARD_BG, fg=color if cat in ("malicious", "suspicious") else TEXT_SECONDARY, font=("JetBrains Mono", 9)).grid(row=0, column=2, sticky="e", padx=12, pady=(6, 0))

            meta = f"{cat.upper()}  •  {method}"
            tk.Label(row, text=meta, bg=CARD_BG, fg=TEXT_MUTED, font=("Segoe UI", 7)).grid(row=1, column=1, sticky="w", padx=12, pady=(0, 6))

    def build_details_json(self, obj):
        try:
            obj_dict = obj.to_dict() if hasattr(obj, "to_dict") else obj.__dict__
            json_str = json.dumps(obj_dict, indent=2, default=str)
            self.details_text.delete(1.0, tk.END)
            self.details_text.insert(tk.END, json_str)
        except Exception as e:
            self.details_text.delete(1.0, tk.END)
            self.details_text.insert(tk.END, f"Error serializing: {e}\n\n{obj}")

    def build_relations(self, obj):
        relations = []
        relation_attrs = [
            ("contacted_ips", "Contacted IPs"),
            ("contacted_domains", "Contacted Domains"),
            ("contacted_urls", "Contacted URLs"),
            ("dropped_files", "Dropped Files"),
            ("embedded_domains", "Embedded Domains"),
            ("embedded_ips", "Embedded IPs"),
            ("execution_parents", "Execution Parents"),
            ("itw_ips", "In-the-wild IPs"),
            ("itw_domains", "In-the-wild Domains"),
            ("itw_urls", "In-the-wild URLs"),
        ]

        self.relations_data = []

        for attr, label in relation_attrs:
            if hasattr(obj, attr) and getattr(obj, attr):
                relations.append((label, getattr(obj, attr)))

        if not relations:
            tk.Label(self.relations_inner, text="No related objects found", bg=DARK_BG, fg=TEXT_MUTED, font=("Segoe UI", 10)).pack(pady=40)
            return

        for label, items in relations:
            for item in items:
                self.relations_data.append({
                    "relation_type": label,
                    "value": str(item)
                })

            section = tk.Frame(self.relations_inner, bg=CARD_BG, highlightbackground=BORDER_COLOR, highlightthickness=1)
            section.pack(fill=tk.X, padx=4, pady=4)

            header = tk.Frame(section, bg=CARD_BG)
            header.pack(fill=tk.X, padx=16, pady=8)
            tk.Label(header, text=label, bg=CARD_BG, fg=ACCENT_BLUE, font=("Segoe UI", 10, "bold")).pack(side=tk.LEFT)
            tk.Label(header, text=f"{len(items)} items", bg=CARD_BG, fg=TEXT_MUTED, font=("Segoe UI", 9)).pack(side=tk.RIGHT)

            items_frame = tk.Frame(section, bg=CARD_BG)
            items_frame.pack(fill=tk.X, padx=16, pady=(0, 8))

            for item in items[:10]:
                item_row = tk.Frame(items_frame, bg="#21262d", highlightbackground=BORDER_COLOR, highlightthickness=1)
                item_row.pack(fill=tk.X, pady=2)
                tk.Label(item_row, text="  " + str(item), bg="#21262d", fg=TEXT_PRIMARY, font=("JetBrains Mono", 9), anchor="w").pack(fill=tk.X, padx=12, pady=6)

            if len(items) > 10:
                tk.Label(items_frame, text=f"  ... and {len(items) - 10} more", bg=CARD_BG, fg=TEXT_MUTED, font=("Segoe UI", 8)).pack(anchor="w", pady=(4, 0))

    def clear_result_displays(self):
        for widget in self.summary_inner.winfo_children():
            widget.destroy()
        for widget in self.detection_inner.winfo_children():
            widget.destroy()
        for widget in self.relations_inner.winfo_children():
            widget.destroy()
        self.details_text.delete(1.0, tk.END)
        self.threat_badge.config(text="UNKNOWN", bg="#21262d", fg=TEXT_SECONDARY)
        self.object_info.config(text="No data")

    def clear_results(self):
        self.clear_result_displays()
        self.status_var.set("Ready")
        self.status_icon.config(text="✓", fg=ACCENT_GREEN)

    def prompt_api_key(self):
        dialog = tk.Toplevel(self.root)
        dialog.title("VirusTotal API Key Required")
        dialog.geometry("500x250")
        dialog.resizable(False, False)
        dialog.configure(bg=DARK_BG)
        dialog.transient(self.root)
        dialog.grab_set()

        dialog.columnconfigure(0, weight=1)
        dialog.rowconfigure(0, weight=1)

        frame = tk.Frame(dialog, bg=CARD_BG, highlightbackground=BORDER_COLOR, highlightthickness=1)
        frame.grid(row=0, column=0, sticky="nsew", padx=20, pady=20)
        frame.columnconfigure(0, weight=1)

        tk.Label(frame, text="🔑 API Key Required", bg=CARD_BG, fg=ACCENT_BLUE, font=("Segoe UI", 14, "bold")).pack(pady=(20, 8))
        tk.Label(frame, text="Enter your VirusTotal API key to continue.\nGet a free key at virustotal.com", bg=CARD_BG, fg=TEXT_SECONDARY, font=("Segoe UI", 9), justify=tk.CENTER).pack(pady=(0, 20))

        entry_frame = tk.Frame(frame, bg=CARD_BG)
        entry_frame.pack(fill=tk.X, padx=30, pady=(0, 20))
        entry_frame.columnconfigure(0, weight=1)

        api_entry = ttk.Entry(entry_frame, font=("JetBrains Mono", 10), show="•")
        api_entry.grid(row=0, column=0, sticky="ew", ipady=6)
        api_entry.focus()

        def save_key():
            key = api_entry.get().strip()
            if key:
                save_api_key(key)
                global VT_API_KEY
                VT_API_KEY = key
                self.api_status.config(text="● API Connected", fg=ACCENT_GREEN)
                dialog.destroy()
            else:
                self.show_toast("Please enter an API key")

        btn_frame = tk.Frame(frame, bg=CARD_BG)
        btn_frame.pack(pady=(0, 20))

        ttk.Button(btn_frame, text="Save", command=save_key, style="Primary.TButton").pack(side=tk.LEFT, padx=5)
        ttk.Button(btn_frame, text="Cancel", command=self.root.quit, style="Secondary.TButton").pack(side=tk.LEFT, padx=5)

        api_entry.bind("<Return>", lambda e: save_key())

        x = self.root.winfo_rootx() + (self.root.winfo_width() - 500) // 2
        y = self.root.winfo_rooty() + (self.root.winfo_height() - 250) // 2
        dialog.geometry(f"+{x}+{y}")

    def show_toast(self, message):
        toast = tk.Toplevel(self.root)
        toast.overrideredirect(True)
        toast.configure(bg=CARD_BG, highlightbackground=ACCENT_RED, highlightthickness=1)
        toast.attributes("-topmost", True)

        label = tk.Label(toast, text=message, bg=CARD_BG, fg=ACCENT_RED, font=("Segoe UI", 9), padx=16, pady=10)
        label.pack()

        x = self.root.winfo_rootx() + (self.root.winfo_width() - toast.winfo_reqwidth()) // 2
        y = self.root.winfo_rooty() + 60
        toast.geometry(f"+{x}+{y}")

        self.root.after(3000, toast.destroy)

    def change_api_key(self):
        self.prompt_api_key()

    def export_detections_csv(self):
        if not self.detection_data:
            self.show_toast("No detection data to export")
            return

        file_path = filedialog.asksaveasfilename(
            defaultextension=".csv",
            filetypes=[("CSV files", "*.csv"), ("All files", "*.*")],
            title="Export Detections to CSV",
            initialfile=f"vt_detections_{self.current_result.id[:16] if self.current_result else 'export'}.csv"
        )
        if not file_path:
            return

        try:
            with open(file_path, 'w', newline='', encoding='utf-8') as f:
                writer = csv.DictWriter(f, fieldnames=["engine", "category", "result", "method"])
                writer.writeheader()
                writer.writerows(self.detection_data)
            self.show_toast(f"Exported {len(self.detection_data)} detections to CSV")
        except Exception as e:
            self.show_toast(f"Export failed: {e}")

    def export_raw_csv(self):
        if not self.current_result:
            self.show_toast("No data to export")
            return

        file_path = filedialog.asksaveasfilename(
            defaultextension=".csv",
            filetypes=[("CSV files", "*.csv"), ("All files", "*.*")],
            title="Export Raw Data to CSV",
            initialfile=f"vt_raw_{self.current_result.id[:16] if self.current_result else 'export'}.csv"
        )
        if not file_path:
            return

        try:
            obj_dict = self.current_result.to_dict() if hasattr(self.current_result, "to_dict") else self.current_result.__dict__
            flat_data = self.flatten_dict(obj_dict)
            with open(file_path, 'w', newline='', encoding='utf-8') as f:
                writer = csv.writer(f)
                writer.writerow(["key", "value"])
                for k, v in flat_data.items():
                    writer.writerow([k, v])
            self.show_toast("Exported raw data to CSV")
        except Exception as e:
            self.show_toast(f"Export failed: {e}")

    def export_relations_csv(self):
        if not self.relations_data:
            self.show_toast("No relations data to export")
            return

        file_path = filedialog.asksaveasfilename(
            defaultextension=".csv",
            filetypes=[("CSV files", "*.csv"), ("All files", "*.*")],
            title="Export Relations to CSV",
            initialfile=f"vt_relations_{self.current_result.id[:16] if self.current_result else 'export'}.csv"
        )
        if not file_path:
            return

        try:
            with open(file_path, 'w', newline='', encoding='utf-8') as f:
                writer = csv.DictWriter(f, fieldnames=["relation_type", "value"])
                writer.writeheader()
                writer.writerows(self.relations_data)
            self.show_toast(f"Exported {len(self.relations_data)} relations to CSV")
        except Exception as e:
            self.show_toast(f"Export failed: {e}")

    def flatten_dict(self, d, parent_key='', sep='.'):
        items = []
        for k, v in d.items():
            new_key = f"{parent_key}{sep}{k}" if parent_key else k
            if isinstance(v, dict):
                items.extend(self.flatten_dict(v, new_key, sep=sep).items())
            elif isinstance(v, list):
                items.append((new_key, json.dumps(v, default=str)))
            else:
                items.append((new_key, v))
        return dict(items)


def main():
    root = tk.Tk()
    app = VirusTotalGUI(root)
    root.mainloop()


if __name__ == "__main__":
    main()
