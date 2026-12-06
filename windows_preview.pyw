"""Interactive Windows preview for pairing with a configured Civis Link portal."""

from concurrent.futures import ThreadPoolExecutor
import argparse
from pathlib import Path
import re
import socket
import sys
import tkinter as tk
from tkinter import filedialog, ttk
from urllib.error import HTTPError, URLError
import webbrowser

from windows_enrollment import enroll_current_user


def main(portal_url, mesh_origin):
    root = tk.Tk()
    root.title("Civis Link | Apri il file codice")
    root.geometry("480x335")
    root.resizable(False, False)
    root.configure(background="#101d36")
    icon = Path(__file__).with_name("Civis-Link.ico")
    if icon.is_file():
        root.iconbitmap(str(icon))
    pool = ThreadPoolExecutor(max_workers=1)
    style = ttk.Style(root)
    style.theme_use("clam")
    style.configure("Civis.TButton", background="#e7bf69", foreground="#101d36", padding=8)
    name = tk.StringVar(value=socket.gethostname()[:100])
    code = tk.StringVar()
    status = tk.StringVar()
    invite = None

    def label(text, row, size=11):
        tk.Label(root, text=text, bg="#101d36", fg="#e7bf69", font=("Segoe UI", size)).grid(
            row=row, column=0, sticky="w", padx=28, pady=(13, 3)
        )

    def send():
        value = code.get().strip()
        device = name.get().strip()
        if not value or not device:
            status.set("Inserisci il nome del PC e il codice del portale.")
            return
        submit.configure(state="disabled")
        status.set("Associazione in corso…")
        job = pool.submit(enroll_current_user, portal_url, value, device, mesh_origin=mesh_origin)

        def finish():
            nonlocal invite
            if not job.done():
                root.after(100, finish)
                return
            try:
                _, invite = job.result()
            except HTTPError as error:
                status.set("Codice non valido o scaduto." if error.code == 400 else f"Errore del portale ({error.code}).")
            except URLError:
                status.set("Non riesco a raggiungere il portale via HTTPS.")
            except OSError:
                status.set("Windows non ha permesso di salvare la chiave locale.")
            except (ValueError, KeyError):
                status.set("Il portale ha risposto con un invito non valido.")
            else:
                code.set("")
                status.set("Associazione riuscita. Puoi aprire la pagina di MeshAgent.")
                open_agent.configure(state="normal")
                return
            submit.configure(state="normal")

        root.after(100, finish)

    def open_code_file():
        path = filedialog.askopenfilename(
            parent=root, initialdir=Path.home() / "Downloads",
            title="Apri il codice Civis Link", filetypes=[("Codice Civis Link", "*.civis")]
        )
        if not path:
            return
        try:
            with Path(path).open("r", encoding="utf-8-sig") as file:
                copied = file.read(128).strip()
        except (OSError, UnicodeError):
            status.set("Non riesco a leggere il file del codice.")
            return
        if not re.fullmatch(r"[A-Za-z0-9_-]{32}", copied):
            status.set("Il file non contiene un codice valido.")
            return
        code.set(copied)
        status.set("Codice caricato. Premi Associa PC.")
        field.focus_set()

    label("Civis Link", 0, 23)
    label("Nome del PC", 1)
    ttk.Entry(root, textvariable=name, width=52).grid(row=2, column=0, sticky="w", padx=28)
    label("Codice di associazione", 3)
    code_row = tk.Frame(root, bg="#101d36")
    code_row.grid(row=4, column=0, sticky="w", padx=28)
    field = ttk.Entry(code_row, textvariable=code, show="•", width=32)
    field.pack(side="left")
    ttk.Button(code_row, text="Apri file codice", command=open_code_file).pack(side="left", padx=8)
    buttons = tk.Frame(root, bg="#101d36")
    buttons.grid(row=5, column=0, sticky="w", padx=28, pady=(18, 8))
    submit = ttk.Button(buttons, text="Associa PC", style="Civis.TButton", command=send)
    submit.pack(side="left")
    open_agent = ttk.Button(buttons, text="Apri MeshAgent", state="disabled", command=lambda: webbrowser.open(invite))
    open_agent.pack(side="left", padx=12)
    tk.Label(root, textvariable=status, wraplength=420, justify="left", bg="#101d36", fg="#f5f2e9").grid(
        row=6, column=0, sticky="w", padx=28
    )
    root.bind("<Return>", lambda _: send() if not submit.instate(["disabled"]) else None)
    root.protocol("WM_DELETE_WINDOW", lambda: (pool.shutdown(wait=False, cancel_futures=True), root.destroy()))
    field.focus_set()
    root.mainloop()


if __name__ == "__main__":
    if sys.argv[1:] == ["--self-test"]:
        window = tk.Tk()
        window.withdraw()
        window.destroy()
    else:
        parser = argparse.ArgumentParser(description="Civis Link preview")
        parser.add_argument("--portal", required=True)
        parser.add_argument("--mesh-origin", required=True)
        settings = parser.parse_args()
        main(settings.portal, settings.mesh_origin)

