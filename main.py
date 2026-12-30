
import tkinter as tk
from tkinter import ttk, messagebox, simpledialog
import paramiko
import threading
import queue
import json
import os
import time

APP_TITLE = "MAMINE - OPNsense Command Center v3.12"

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_FILE = os.path.join(BASE_DIR, "commands.json")
KNOWN_HOSTS = os.path.expanduser("~/.ssh/known_hosts")

DEFAULT_HOST = "192.168.215.2"
DEFAULT_PORT = 22

SERVICES = {
    "Squid": {
        "command": "tail -n 0 -F /var/log/squid/access.log"
    },
    "C-ICAP": {
        "command": "tail -n 0 -F /var/log/cicap/latest.log"
    },
    "ClamAV": {
        "command": "tail -n 0 -F /var/log/clamd/latest.log"
    }
}

DEFAULT_COMMANDS = {
    "Squid": [{
        "name": "Live Access Log",
        "command": "tail -n 0 -F /var/log/squid/access.log"
    }],
    "C-ICAP": [{
        "name": "Live ICAP Log",
        "command": "tail -n 0 -F /var/log/cicap/latest.log"
    }],
    "ClamAV": [{
        "name": "Live Antivirus Log",
        "command": "tail -n 0 -F /var/log/clamd/latest.log"
    }]
}


class SSHMonitor:

    def __init__(self, name, event_queue):
        self.name = name
        self.events = event_queue
        self.client = None
        self.channel = None
        self.connected = False
        self.running = False
        self.connecting = False
        self.lock = threading.RLock()

    def connect(self, host, port, username, password):
        with self.lock:
            if self.connected or self.connecting:
                return
            self.connecting = True

        threading.Thread(
            target=self._connect_worker,
            args=(host, port, username, password),
            daemon=True
        ).start()

    def _connect_worker(self, host, port, username, password):
        client = None
        channel = None

        try:
            if not os.path.exists(KNOWN_HOSTS):
                raise Exception("SSH known_hosts file was not found.")

            client = paramiko.SSHClient()
            client.load_host_keys(KNOWN_HOSTS)
            client.set_missing_host_key_policy(paramiko.RejectPolicy())

            client.connect(
                hostname=host,
                port=port,
                username=username,
                password=password,
                timeout=15,
                banner_timeout=15,
                auth_timeout=15,
                look_for_keys=False,
                allow_agent=False
            )

            channel = client.invoke_shell(
                term="xterm",
                width=180,
                height=45
            )
            channel.settimeout(0.5)

            with self.lock:
                if not self.connecting:
                    channel.close()
                    client.close()
                    return

                self.client = client
                self.channel = channel

            time.sleep(1)
            output = self._read_available()

            if "Enter an option" in output or "Console" in output:
                channel.send("8\n")
                time.sleep(1)
                output += self._read_available()

            if not self._wait_for_shell():
                raise Exception("Could not access OPNsense Shell.")

            with self.lock:
                if not self.connecting:
                    return

                self.connected = True
                self.connecting = False

            self.events.put((
                self.name,
                "connected",
                "SSH CONNECTION ESTABLISHED"
            ))

        except Exception as error:
            if channel:
                try:
                    channel.close()
                except Exception:
                    pass

            if client:
                try:
                    client.close()
                except Exception:
                    pass

            with self.lock:
                self.client = None
                self.channel = None
                self.connected = False
                self.connecting = False
                self.running = False

            self.events.put((self.name, "error", str(error)))

    def _read_available(self):
        result = ""

        with self.lock:
            channel = self.channel

        if channel is None:
            return result

        try:
            while channel.recv_ready():
                data = channel.recv(65535)
                result += data.decode("utf-8", errors="replace")
        except Exception:
            pass

        return result

    def _wait_for_shell(self):
        for _ in range(20):
            with self.lock:
                if not self.connecting or self.channel is None:
                    return False

            output = self._read_available()

            if "#" in output:
                return True

            time.sleep(0.4)

        return False

    def start_monitoring(self, command):
        with self.lock:
            if not self.connected or self.channel is None:
                self.events.put((
                    self.name,
                    "error",
                    "Connect before starting monitoring."
                ))
                return

            if self.running:
                return

            self.running = True

        threading.Thread(
            target=self._monitor_worker,
            args=(command,),
            daemon=True
        ).start()

    def _monitor_worker(self, command):
        try:
            with self.lock:
                if not self.connected or self.channel is None:
                    raise Exception("SSH channel unavailable.")

                self.channel.send(command + "\n")

            self.events.put((
                self.name,
                "monitoring",
                "MONITORING STARTED"
            ))

            while True:
                with self.lock:
                    if not self.running or not self.connected:
                        break
                    channel = self.channel

                if channel is None:
                    break

                try:
                    if channel.recv_ready():
                        data = channel.recv(65535).decode(
                            "utf-8",
                            errors="replace"
                        )

                        if data:
                            self.events.put((
                                self.name,
                                "output",
                                data
                            ))
                    else:
                        time.sleep(0.15)

                except Exception as error:
                    with self.lock:
                        still_running = self.running and self.connected

                    if still_running:
                        self.events.put((
                            self.name,
                            "error",
                            str(error)
                        ))
                    break

        finally:
            with self.lock:
                self.running = False
                connected = self.connected

            if connected:
                self.events.put((
                    self.name,
                    "stopped",
                    "MONITORING STOPPED"
                ))

    def stop_monitoring(self):
        with self.lock:
            self.running = False

    def disconnect(self):
        with self.lock:
            self.running = False
            self.connecting = False
            self.connected = False

            channel = self.channel
            client = self.client

            self.channel = None
            self.client = None

        try:
            if channel:
                channel.close()
        except Exception:
            pass

        try:
            if client:
                client.close()
        except Exception:
            pass

        self.events.put((
            self.name,
            "disconnected",
            "SSH DISCONNECTED"
        ))


class CredentialsDialog(tk.Toplevel):

    def __init__(self, parent):
        super().__init__(parent)

        self.result = None
        self.title("SSH Connection")
        self.geometry("420x300")
        self.resizable(False, False)
        self.configure(bg="#101d33")
        self.transient(parent)
        self.grab_set()

        tk.Label(
            self,
            text="OPNsense SSH CONNECTION",
            bg="#101d33",
            fg="#39a9ff",
            font=("Segoe UI", 14, "bold")
        ).pack(pady=(20, 15))

        self.entries = {}

        fields = [
            ("Host", DEFAULT_HOST),
            ("Port", str(DEFAULT_PORT)),
            ("Username", "root"),
            ("Password", "")
        ]

        for label, default in fields:
            frame = tk.Frame(self, bg="#101d33")
            frame.pack(fill="x", padx=25, pady=6)

            tk.Label(
                frame,
                text=label,
                width=10,
                anchor="w",
                bg="#101d33",
                fg="white",
                font=("Segoe UI", 10)
            ).pack(side="left")

            entry = tk.Entry(
                frame,
                bg="#1c2d49",
                fg="white",
                insertbackground="white",
                relief="flat",
                font=("Consolas", 10),
                show="*" if label == "Password" else ""
            )

            entry.pack(fill="x", expand=True, ipady=5)
            entry.insert(0, default)
            self.entries[label] = entry

        buttons = tk.Frame(self, bg="#101d33")
        buttons.pack(pady=18)

        tk.Button(
            buttons,
            text="CONNECT",
            command=self.accept,
            bg="#087fca",
            fg="white",
            width=13,
            relief="flat"
        ).pack(side="left", padx=6)

        tk.Button(
            buttons,
            text="CANCEL",
            command=self.destroy,
            bg="#35445d",
            fg="white",
            width=13,
            relief="flat"
        ).pack(side="left", padx=6)

        self.bind("<Return>", lambda event: self.accept())

    def accept(self):
        try:
            host = self.entries["Host"].get().strip()
            port = int(self.entries["Port"].get())
            username = self.entries["Username"].get().strip()
            password = self.entries["Password"].get()

            if not host or not username:
                raise ValueError("Host and username are required.")

            if not 1 <= port <= 65535:
                raise ValueError("Invalid port number.")

            self.result = {
                "host": host,
                "port": port,
                "username": username,
                "password": password
            }

            self.destroy()

        except ValueError as error:
            messagebox.showerror(
                "Invalid connection details",
                str(error),
                parent=self
            )


class CommandCenter:

    def __init__(self, root):
        self.root = root

        self.root.title(APP_TITLE)
        self.root.configure(bg="#0b1527")

        try:
            self.root.state("zoomed")
        except tk.TclError:
            self.root.geometry("1350x850")

        self.root.minsize(1050, 650)

        self.events = queue.Queue()

        self.monitors = {
            name: SSHMonitor(name, self.events)
            for name in SERVICES
        }

        self.commands = self.load_commands()
        self.current_view = "ALL"

        self.status_labels = {}
        self.output_boxes = {}

        self.log_buffers = {
            name: [] for name in SERVICES
        }

        self.service_states = {
            name: "DISCONNECTED" for name in SERVICES
        }

        self.command_manager = None

        self.build_interface()
        self.process_events()

        self.root.protocol("WM_DELETE_WINDOW", self.close_app)

    # --------------------------------------------------
    # COMMAND STORAGE
    # --------------------------------------------------

    def normalize_commands(self, data):
        normalized = {}

        if not isinstance(data, dict):
            data = {}

        for category, items in data.items():
            category = str(category)
            result = []

            if isinstance(items, str):
                result.append({
                    "name": "Command 1",
                    "command": items
                })

            elif isinstance(items, dict):
                if "command" in items:
                    result.append({
                        "name": str(items.get("name", "Command 1")),
                        "command": str(items.get("command", ""))
                    })
                else:
                    for name, command in items.items():
                        if isinstance(command, dict):
                            result.append({
                                "name": str(command.get("name", name)),
                                "command": str(command.get("command", ""))
                            })
                        else:
                            result.append({
                                "name": str(name),
                                "command": str(command)
                            })

            elif isinstance(items, list):
                for index, item in enumerate(items, start=1):
                    if isinstance(item, dict):
                        command = item.get("command", "")

                        if isinstance(command, dict):
                            command = command.get("command", "")

                        result.append({
                            "name": str(item.get("name", f"Command {index}")),
                            "command": str(command)
                        })

                    elif isinstance(item, str):
                        result.append({
                            "name": f"Command {index}",
                            "command": item
                        })

            normalized[category] = result

        for category, defaults in DEFAULT_COMMANDS.items():
            normalized.setdefault(category, [])

            existing_commands = {
                item.get("command", "")
                for item in normalized[category]
            }

            for default in defaults:
                if default["command"] not in existing_commands:
                    normalized[category].append(dict(default))

        return normalized

    def load_commands(self):
        if os.path.exists(DATA_FILE):
            try:
                with open(DATA_FILE, "r", encoding="utf-8") as file:
                    data = json.load(file)

                normalized = self.normalize_commands(data)
                self.commands = normalized
                self.save_commands()
                return normalized

            except Exception as error:
                messagebox.showerror(
                    "Commands File Error",
                    str(error)
                )

        return self.normalize_commands(DEFAULT_COMMANDS)

    def save_commands(self):
        try:
            temporary_file = DATA_FILE + ".tmp"

            with open(temporary_file, "w", encoding="utf-8") as file:
                json.dump(
                    self.commands,
                    file,
                    ensure_ascii=False,
                    indent=4
                )

            os.replace(temporary_file, DATA_FILE)

        except Exception as error:
            messagebox.showerror("Save Error", str(error))

    # --------------------------------------------------
    # MAIN INTERFACE
    # --------------------------------------------------

    def build_interface(self):
        header = tk.Frame(
            self.root,
            bg="#101f38",
            height=37
        )
        header.pack(fill="x")
        header.pack_propagate(False)

        tk.Label(
            header,
            text="MAMINE",
            bg="#101f38",
            fg="#36aaff",
            font=("Segoe UI", 16, "bold")
        ).pack(pady=(0, 0))


        self.build_navigation()
        self.build_command_manager()

        self.workspace = tk.Frame(
            self.root,
            bg="#0b1527"
        )
        self.workspace.pack(
            fill="both",
            expand=True,
            padx=3,
            pady=1
        )

        self.show_all_services()

    def build_navigation(self):
        nav = tk.Frame(self.root, bg="#142642")
        nav.pack(fill="x", padx=5, pady=(1, 1))

        options = [
            ("ALL SERVICES", "ALL"),
            ("SQUID", "Squid"),
            ("C-ICAP", "C-ICAP"),
            ("CLAMAV", "ClamAV")
        ]

        self.nav_buttons = {}

        for label, key in options:
            button = tk.Button(
                nav,
                text=label,
                command=lambda value=key: self.change_view(value),
                bg="#203957",
                fg="white",
                activebackground="#087fca",
                activeforeground="white",
                relief="flat",
                padx=13,
                pady=3,
                font=("Segoe UI", 8, "bold"),
                cursor="hand2"
            )
            button.pack(side="left", padx=2, pady=1)
            self.nav_buttons[key] = button

    def update_navigation(self):
        for key, button in self.nav_buttons.items():
            button.configure(
                bg="#087fca" if key == self.current_view else "#203957",
                fg="white"
            )

    # --------------------------------------------------
    # COMMAND MANAGER
    # --------------------------------------------------

    def build_command_manager(self):
        frame = tk.Frame(self.root, bg="#101f38")
        self.command_manager = frame

        frame.pack(fill="x", padx=6, pady=2)

        top = tk.Frame(frame, bg="#101f38")
        top.pack(fill="x", padx=4, pady=(3, 1))

        tk.Label(
            top,
            text="COMMAND DETAILS",
            bg="#101f38",
            fg="#8fa9c7",
            font=("Segoe UI", 8, "bold")
        ).pack(side="left", padx=5)

        self.category_var = tk.StringVar(value="Squid")

        self.category_select = ttk.Combobox(
            top,
            textvariable=self.category_var,
            values=list(self.commands.keys()),
            state="readonly",
            width=13,
            font=("Segoe UI", 8)
        )
        self.category_select.pack(side="left", padx=4)
        self.category_select.bind(
            "<<ComboboxSelected>>",
            self.refresh_command_list
        )

        self.command_select = ttk.Combobox(
            top,
            width=30,
            state="readonly",
            font=("Segoe UI", 8)
        )
        self.command_select.pack(
            side="left",
            padx=4,
            fill="x",
            expand=True
        )
        self.command_select.bind(
            "<<ComboboxSelected>>",
            self.select_command
        )

        buttons = [
            ("COPY", self.copy_command),
            ("ADD", self.add_command),
            ("EDIT", self.edit_command),
            ("DELETE", self.delete_command),
            ("ADD CATEGORY", self.add_category),
            ("DELETE CATEGORY", self.delete_category)
        ]

        for label, callback in buttons:
            tk.Button(
                top,
                text=label,
                command=callback,
                bg="#203957",
                fg="white",
                activebackground="#087fca",
                relief="flat",
                font=("Segoe UI", 7, "bold"),
                padx=5,
                pady=3,
                cursor="hand2"
            ).pack(side="left", padx=2)

        self.command_entry = tk.Entry(
            frame,
            bg="#071629",
            fg="#d7e6f5",
            insertbackground="white",
            relief="flat",
            font=("Consolas", 9)
        )
        self.command_entry.pack(
            fill="x",
            padx=9,
            pady=(2, 4),
            ipady=4
        )

        self.refresh_command_list()

    def refresh_command_list(self, event=None):
        category = self.category_var.get()
        items = self.commands.get(category, [])

        names = [
            item.get("name", "Unnamed command")
            for item in items
        ]

        self.command_select["values"] = names

        if names:
            self.command_select.current(0)
            self.select_command()
        else:
            self.command_select.set("")
            self.command_entry.delete(0, "end")
            self.command_entry.insert(
                0,
                "No commands available in this category."
            )

    def select_command(self, event=None):
        category = self.category_var.get()
        index = self.command_select.current()
        items = self.commands.get(category, [])

        self.command_entry.delete(0, "end")

        if 0 <= index < len(items):
            self.command_entry.insert(
                0,
                items[index].get("command", "")
            )

    def copy_command(self):
        command = self.command_entry.get().strip()

        if not command or command.startswith("No commands"):
            return

        self.root.clipboard_clear()
        self.root.clipboard_append(command)
        self.root.update()

        messagebox.showinfo("Copy", "Command copied.")

    def add_command(self):
        category = self.category_var.get()

        name = simpledialog.askstring(
            "Add Command",
            "Command name:",
            parent=self.root
        )
        if not name or not name.strip():
            return

        command = simpledialog.askstring(
            "Add Command",
            "Command:",
            parent=self.root
        )
        if not command or not command.strip():
            return

        self.commands.setdefault(category, []).append({
            "name": name.strip(),
            "command": command.strip()
        })

        self.save_commands()
        self.refresh_command_list()

        self.command_select.current(
            len(self.commands[category]) - 1
        )
        self.select_command()

    def edit_command(self):
        category = self.category_var.get()
        index = self.command_select.current()
        items = self.commands.get(category, [])

        if not 0 <= index < len(items):
            messagebox.showwarning(
                "Edit Command",
                "Select a command first."
            )
            return

        item = items[index]

        name = simpledialog.askstring(
            "Edit Command",
            "Command name:",
            initialvalue=item["name"],
            parent=self.root
        )
        if name is None:
            return

        command = simpledialog.askstring(
            "Edit Command",
            "Command:",
            initialvalue=item["command"],
            parent=self.root
        )
        if command is None:
            return

        item["name"] = name.strip()
        item["command"] = command.strip()

        self.save_commands()
        self.refresh_command_list()

        self.command_select.current(index)
        self.select_command()

    def delete_command(self):
        category = self.category_var.get()
        index = self.command_select.current()
        items = self.commands.get(category, [])

        if not 0 <= index < len(items):
            return

        if not messagebox.askyesno(
            "Delete Command",
            "Delete the selected command?"
        ):
            return

        items.pop(index)
        self.save_commands()
        self.refresh_command_list()

    def add_category(self):
        name = simpledialog.askstring(
            "Add Category",
            "Category name:",
            parent=self.root
        )

        if not name or not name.strip():
            return

        name = name.strip()

        if name in self.commands:
            messagebox.showwarning(
                "Category",
                "Category already exists."
            )
            return

        self.commands[name] = []
        self.category_select["values"] = list(self.commands.keys())
        self.category_var.set(name)

        self.save_commands()
        self.refresh_command_list()

    def delete_category(self):
        category = self.category_var.get()

        if category in SERVICES:
            messagebox.showwarning(
                "Category",
                "System service categories cannot be deleted."
            )
            return

        if not category:
            return

        if not messagebox.askyesno(
            "Delete Category",
            f"Delete category {category}?"
        ):
            return

        self.commands.pop(category, None)
        self.category_select["values"] = list(self.commands.keys())

        if self.commands:
            self.category_var.set(next(iter(self.commands)))

        self.save_commands()
        self.refresh_command_list()

    # --------------------------------------------------
    # SERVICE VIEWS
    # --------------------------------------------------

    def change_view(self, view):
        if view == "ALL":
            self.show_all_services()
        else:
            self.show_single_service(view)

        self.update_navigation()

    def clear_workspace(self):
        for widget in self.workspace.winfo_children():
            widget.destroy()

        self.status_labels.clear()
        self.output_boxes.clear()

    def show_all_services(self):
        self.current_view = "ALL"
        self.clear_workspace()

        # Restore COMMAND DETAILS above the workspace.
        if not self.command_manager.winfo_manager():
            self.command_manager.pack(
                fill="x",
                padx=6,
                pady=2,
                before=self.workspace
            )

        for column in range(3):
            self.workspace.columnconfigure(
                column,
                weight=1,
                uniform="services"
            )

        self.workspace.rowconfigure(0, weight=1)

        for index, name in enumerate(SERVICES):
            panel = self.create_service_panel(
                self.workspace,
                name,
                large=False
            )

            panel.grid(
                row=0,
                column=index,
                sticky="nsew",
                padx=3,
                pady=2
            )

    def show_single_service(self, name):
        self.current_view = name
        self.clear_workspace()

        if self.command_manager.winfo_manager():
            self.command_manager.pack_forget()

        for column in range(3):
            self.workspace.columnconfigure(
                column,
                weight=0,
                uniform=""
            )

        self.workspace.columnconfigure(0, weight=1)
        self.workspace.rowconfigure(0, weight=1)

        panel = self.create_service_panel(
            self.workspace,
            name,
            large=True
        )

        panel.grid(
            row=0,
            column=0,
            sticky="nsew",
            padx=1,
            pady=1
        )

        self.update_navigation()

    # --------------------------------------------------
    # SERVICE PANEL
    # --------------------------------------------------

    def create_service_panel(self, parent, name, large=False):
        panel = tk.Frame(
            parent,
            bg="#101f38",
            highlightbackground="#29496d",
            highlightthickness=1
        )

        title = tk.Frame(panel, bg="#142b49")
        title.pack(fill="x")

        tk.Label(
            title,
            text=name.upper(),
            bg="#142b49",
            fg="#42b5ff",
            font=("Segoe UI", 18 if large else 11, "bold")
        ).pack(
            side="left",
            padx=14,
            pady=7 if large else 5
        )

        controls = tk.Frame(panel, bg="#101f38")
        controls.pack(fill="x", padx=5, pady=(5, 4))

        buttons = [
            ("CONNECT", lambda n=name: self.connect_service(n)),
            ("DISCONNECT", lambda n=name: self.disconnect_service(n)),
            ("START MONITORING", lambda n=name: self.start_service(n)),
            ("STOP MONITORING", lambda n=name: self.stop_service(n))
        ]

        if large:
            button_font = ("Segoe UI", 10, "bold")
            button_padx = 5
            button_pady = 8
            button_width = 18
            button_wrap = 250
        else:
            button_font = ("Segoe UI", 7, "bold")
            button_padx = 2
            button_pady = 5
            button_width = 0
            button_wrap = 115

        for label, callback in buttons:
            tk.Button(
                controls,
                text=label,
                command=callback,
                bg="#203957",
                fg="white",
                activebackground="#087fca",
                activeforeground="white",
                relief="flat",
                font=button_font,
                width=button_width,
                padx=button_padx,
                pady=button_pady,
                cursor="hand2",
                wraplength=button_wrap
            ).pack(
                side="left",
                padx=3,
                fill="x",
                expand=True
            )

        output_frame = tk.Frame(panel, bg="#07111f")
        output_frame.pack(
            fill="both",
            expand=True,
            padx=8 if large else 5,
            pady=(3, 7)
        )

        output = tk.Text(
            output_frame,
            bg="#07111f",
            fg="#F3F4F6",
            insertbackground="white",
            font=("Consolas", 12 if large else 9),
            wrap="word",
            relief="flat",
            height=25 if large else 12,
            state="disabled"
        )

        scrollbar = ttk.Scrollbar(
            output_frame,
            orient="vertical",
            command=output.yview
        )

        output.configure(yscrollcommand=scrollbar.set)

        scrollbar.pack(side="right", fill="y")
        output.pack(side="left", fill="both", expand=True)

        output.tag_configure(
            "highlight_red",
            foreground="#EF4444"
        )
        output.tag_configure(
            "highlight_green",
            foreground="#22C55E"
        )
        output.tag_configure(
            "normal",
            foreground="#F3F4F6"
        )

        self.output_boxes[name] = output
        self.render_log_buffer(name)

        return panel

    def get_status_color(self, state):
        colors = {
            "DISCONNECTED": "#ffb74d",
            "CONNECTING": "#42b5ff",
            "CONNECTED": "#4cdb91",
            "MONITORING": "#4cdb91",
            "ERROR": "#ff5555"
        }

        return colors.get(state, "#d7e6f5")

    # --------------------------------------------------
    # LOG OUTPUT
    # --------------------------------------------------

    def is_important_event(self, message):
        return bool(IMPORTANT_PATTERN.search(message))

    def insert_highlighted_log(self, output, message):
        matches = []

        for match in RED_PATTERN.finditer(message):
            matches.append((
                match.start(),
                match.end(),
                "highlight_red"
            ))

        for match in GREEN_PATTERN.finditer(message):
            matches.append((
                match.start(),
                match.end(),
                "highlight_green"
            ))

        # Negative events have priority if patterns overlap.
        matches.sort(
            key=lambda item: (
                item[0],
                0 if item[2] == "highlight_red" else 1,
                -(item[1] - item[0])
            )
        )

        position = 0

        for start, end, tag in matches:
            if start < position:
                continue

            if start > position:
                output.insert(
                    "end",
                    message[position:start],
                    "normal"
                )

            output.insert(
                "end",
                message[start:end],
                tag
            )

            position = end

        if position < len(message):
            output.insert(
                "end",
                message[position:],
                "normal"
            )

    def add_output(self, name, message):
        self.log_buffers[name].append(message)

        if len(self.log_buffers[name]) > 3000:
            self.log_buffers[name] = self.log_buffers[name][-2500:]

        output = self.output_boxes.get(name)

        if output is None:
            return

        if self.log_mode == "IMPORTANT" and not self.is_important_event(message):
            return

        output.configure(state="normal")
        self.insert_highlighted_log(output, message)
        output.see("end")
        output.configure(state="disabled")

    def render_log_buffer(self, name):
        output = self.output_boxes.get(name)

        if output is None:
            return

        output.configure(state="normal")
        output.delete("1.0", "end")

        for message in self.log_buffers[name]:
            if (
                self.log_mode == "IMPORTANT"
                and not self.is_important_event(message)
            ):
                continue

            self.insert_highlighted_log(output, message)

        output.see("end")
        output.configure(state="disabled")

    # --------------------------------------------------
    # SSH CONTROLS
    # --------------------------------------------------

    def connect_service(self, name):
        monitor = self.monitors[name]

        if monitor.connected or monitor.connecting:
            self.add_output(
                name,
                "Connection already active or in progress.\n"
            )
            return

        dialog = CredentialsDialog(self.root)
        self.root.wait_window(dialog)

        if not dialog.result:
            return

        credentials = dialog.result

        self.service_states[name] = "CONNECTING"
        self.update_status(name)

        self.add_output(name, "Connecting to OPNsense...\n")

        monitor.connect(
            credentials["host"],
            credentials["port"],
            credentials["username"],
            credentials["password"]
        )

    def disconnect_service(self, name):
        self.monitors[name].disconnect()

    def start_service(self, name):
        monitor = self.monitors[name]

        if not monitor.connected:
            self.add_output(
                name,
                "Connect before starting monitoring.\n"
            )
            return

        monitor.start_monitoring(SERVICES[name]["command"])

    def stop_service(self, name):
        self.monitors[name].stop_monitoring()

    def update_status(self, name):
        return

    # --------------------------------------------------
    # EVENT PROCESSING
    # --------------------------------------------------

    def process_events(self):
        try:
            while True:
                name, event, data = self.events.get_nowait()

                if event == "output":
                    self.add_output(name, data)

                elif event == "connected":
                    self.service_states[name] = "CONNECTED"
                    self.update_status(name)
                    self.add_output(name, data + "\n")

                elif event == "monitoring":
                    self.service_states[name] = "MONITORING"
                    self.update_status(name)
                    self.add_output(name, data + "\n")

                elif event == "stopped":
                    if self.monitors[name].connected:
                        self.service_states[name] = "CONNECTED"
                    else:
                        self.service_states[name] = "DISCONNECTED"

                    self.update_status(name)
                    self.add_output(name, data + "\n")

                elif event == "disconnected":
                    self.service_states[name] = "DISCONNECTED"
                    self.update_status(name)
                    self.add_output(name, data + "\n")

                elif event == "error":
                    self.service_states[name] = "ERROR"
                    self.update_status(name)
                    self.add_output(name, "ERROR: " + data + "\n")

        except queue.Empty:
            pass

        if self.root.winfo_exists():
            self.root.after(100, self.process_events)

    # --------------------------------------------------
    # EXIT
    # --------------------------------------------------

    def close_app(self):
        for monitor in self.monitors.values():
            monitor.disconnect()

        self.root.destroy()


# --------------------------------------------------
# MAMINE SPLASH SCREEN
# --------------------------------------------------

def show_splash(root, on_complete):
    splash = tk.Toplevel(root)
    splash.overrideredirect(True)
    splash.configure(bg="#071A35")

    width = 560
    height = 340

    screen_width = splash.winfo_screenwidth()
    screen_height = splash.winfo_screenheight()

    x = (screen_width - width) // 2
    y = (screen_height - height) // 2

    splash.geometry(f"{width}x{height}+{x}+{y}")

    # Outer border
    outer = tk.Frame(
        splash,
        bg="#16466C",
        padx=1,
        pady=1
    )
    outer.pack(fill="both", expand=True)

    main = tk.Frame(
        outer,
        bg="#071A35"
    )
    main.pack(fill="both", expand=True)

    # Decorative top line
    tk.Frame(
        main,
        bg="#38BDF8",
        height=3
    ).pack(fill="x")

    # Shield symbol
    shield = tk.Canvas(
        main,
        width=90,
        height=90,
        bg="#071A35",
        highlightthickness=0
    )
    shield.pack(pady=(28, 5))

    shield.create_polygon(
        45, 5,
        78, 17,
        75, 49,
        64, 69,
        45, 84,
        26, 69,
        15, 49,
        12, 17,
        fill="#0D3154",
        outline="#38BDF8",
        width=3
    )

    shield.create_line(
        28, 44,
        40, 56,
        63, 31,
        fill="#22D3EE",
        width=5,
        capstyle=tk.ROUND,
        joinstyle=tk.ROUND
    )

    # Application name
    tk.Label(
        main,
        text="MAMINE",
        bg="#071A35",
        fg="#F8FAFC",
        font=("Segoe UI", 29, "bold")
    ).pack(pady=(3, 0))

    tk.Label(
        main,
        text="OPNsense Command Center",
        bg="#071A35",
        fg="#38BDF8",
        font=("Segoe UI", 11, "bold")
    ).pack(pady=(1, 18))

    # Progress bar styling
    style = ttk.Style(splash)
    style.theme_use("clam")

    style.configure(
        "Mamine.Horizontal.TProgressbar",
        troughcolor="#142B49",
        background="#22D3EE",
        bordercolor="#142B49",
        lightcolor="#22D3EE",
        darkcolor="#22D3EE",
        thickness=5
    )

    progress = ttk.Progressbar(
        main,
        style="Mamine.Horizontal.TProgressbar",
        orient="horizontal",
        mode="determinate",
        maximum=100,
        length=330
    )
    progress.pack(pady=(0, 12))

    status = tk.Label(
        main,
        text="INITIALIZING...",
        bg="#071A35",
        fg="#8FA9C7",
        font=("Consolas", 9)
    )
    status.pack()

    # Bottom decorative line
    tk.Frame(
        main,
        bg="#16466C",
        height=1
    ).pack(
        side="bottom",
        fill="x",
        padx=35,
        pady=(0, 18)
    )

    start_time = time.monotonic()
    duration = 3.0

    def update_progress():
        if not splash.winfo_exists():
            return

        elapsed = time.monotonic() - start_time
        percentage = min(100, (elapsed / duration) * 100)

        progress["value"] = percentage

        if elapsed >= duration:
            splash.destroy()
            on_complete()
            return

        splash.after(30, update_progress)

    splash.after(30, update_progress)


# --------------------------------------------------
# APPLICATION START
# --------------------------------------------------

if __name__ == "__main__":
    root = tk.Tk()
    root.withdraw()

    def launch_main_application():
        app = CommandCenter(root)
        root.deiconify()

    show_splash(root, launch_main_application)
    root.mainloop()
