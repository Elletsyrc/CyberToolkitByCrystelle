"""Window interface. Run with: py gui.py"""
import threading
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

from core import TOOLS

COLORS = {"ALERT": "#c0392b", "WARN": "#b9770e", "OK": "#1e8449", "INFO": "#222222"}


class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("Cyber Toolkit")
        self.geometry("900x560")
        self.tabs = ttk.Notebook(self)
        self.tabs.pack(fill="x", padx=8, pady=8)
        self.forms = []
        for name, _, labels in TOOLS:
            tab = ttk.Frame(self.tabs, padding=10)
            tab.columnconfigure(1, weight=1)
            self.tabs.add(tab, text=name)
            values = []
            for row, label in enumerate(labels):
                var = tk.StringVar()
                values.append(var)
                ttk.Label(tab, text=label).grid(row=row, column=0, sticky="w")
                ttk.Entry(tab, textvariable=var).grid(row=row, column=1,
                                                      sticky="ew", padx=6, pady=2)
                if "file" in label:
                    ttk.Button(tab, text="Browse", command=lambda v=var: v.set(
                        filedialog.askopenfilename() or v.get())).grid(row=row, column=2)
            self.forms.append(values)
        bar = ttk.Frame(self)
        bar.pack(fill="x", padx=8)
        self.button = ttk.Button(bar, text="Run tool", command=self.run)
        self.button.pack(side="left")
        ttk.Button(bar, text="Save report", command=self.save).pack(side="left", padx=6)
        self.report = tk.Text(self, wrap="word", state="disabled")
        self.report.pack(fill="both", expand=True, padx=8, pady=8)
        for level, color in COLORS.items():
            self.report.tag_config(level, foreground=color)

    def show(self, rows):
        self.report.config(state="normal")
        self.report.delete("1.0", "end")
        for level, text in rows:
            self.report.insert("end", f"[{level}] {text}\n", level)
        self.report.config(state="disabled")

    def run(self):
        index = self.tabs.index("current")
        function = TOOLS[index][1]
        args = [v.get() for v in self.forms[index]]
        result = []

        def job():
            try:
                result.extend(function(*args))
            except Exception as err:
                result.append(("ALERT", f"Error: {err}"))

        def poll():
            if thread.is_alive():
                self.after(100, poll)
            else:
                self.button.state(["!disabled"])
                self.show(result)

        self.button.state(["disabled"])
        self.show([("INFO", "Working...")])
        thread = threading.Thread(target=job, daemon=True)
        thread.start()
        poll()

    def save(self):
        path = filedialog.asksaveasfilename(defaultextension=".txt")
        if path:
            try:
                with open(path, "w", encoding="utf-8") as f:
                    f.write(self.report.get("1.0", "end"))
            except OSError as err:
                messagebox.showerror("Save", str(err))


if __name__ == "__main__":
    App().mainloop()
