#!/usr/bin/env python3
import os
import threading
import json
import base64
from pathlib import Path
from tkinter import filedialog
import tkinter as tk

import customtkinter as ctk
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

ctk.set_appearance_mode("dark")
ctk.set_default_color_theme("blue")

MARKER_FILE = ".cryptovault_key"

def derive_key(password: str, salt: bytes) -> bytes:
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=480_000,
    )
    return base64.urlsafe_b64encode(kdf.derive(password.encode()))


def encrypt_folder(folder, password, progress_cb=None, done_cb=None, error_cb=None):
    try:
        print(f"[ENCRYPT] Iniciando en: {folder}")
        folder_path = Path(folder)
        files = [f for f in folder_path.rglob("*") if f.is_file() and f.name != MARKER_FILE]
        total = len(files)
        print(f"[ENCRYPT] Archivos encontrados: {total}")
        if total == 0:
            if done_cb: done_cb(0)
            return
        salt = os.urandom(16)
        key = derive_key(password, salt)
        fernet = Fernet(key)
        for i, file_path in enumerate(files, 1):
            print(f"[ENCRYPT] Procesando {i}/{total}: {file_path.name}")
            data = file_path.read_bytes()
            encrypted = fernet.encrypt(data)
            file_path.write_bytes(encrypted)
            if progress_cb: progress_cb(i / total, i, total, file_path.name)
        marker = folder_path / MARKER_FILE
        marker.write_text(json.dumps({"salt": base64.b64encode(salt).decode(), "files": total}))
        print("[ENCRYPT] Completado")
        if done_cb: done_cb(total)
    except Exception as e:
        print(f"[ENCRYPT ERROR] {e}")
        if error_cb: error_cb(str(e))


def decrypt_folder(folder, password, progress_cb=None, done_cb=None, error_cb=None):
    try:
        print(f"[DECRYPT] Iniciando en: {folder}")
        folder_path = Path(folder)
        marker = folder_path / MARKER_FILE
        if not marker.exists():
            msg = "Carpeta no encriptada con CryptoVault."
            print(f"[DECRYPT ERROR] {msg}")
            if error_cb: error_cb(msg)
            return
        meta = json.loads(marker.read_text())
        salt = base64.b64decode(meta["salt"])
        key = derive_key(password, salt)
        fernet = Fernet(key)
        files = [f for f in folder_path.rglob("*") if f.is_file() and f.name != MARKER_FILE]
        total = len(files)
        print(f"[DECRYPT] Archivos encontrados: {total}")
        for i, file_path in enumerate(files, 1):
            print(f"[DECRYPT] Procesando {i}/{total}: {file_path.name}")
            data = file_path.read_bytes()
            decrypted = fernet.decrypt(data)
            file_path.write_bytes(decrypted)
            if progress_cb: progress_cb(i / total, i, total, file_path.name)
        marker.unlink()
        print("[DECRYPT] Completado")
        if done_cb: done_cb(total)
    except Exception as e:
        msg = str(e)
        if "InvalidToken" in msg or "invalid token" in msg.lower():
            msg = "Contraseña incorrecta o archivo dañado."
        print(f"[DECRYPT ERROR] {msg}")
        if error_cb: error_cb(msg)


class CryptoVault(ctk.CTk):
    def __init__(self):
        super().__init__()
        self.title("CryptoVault DEBUG")
        self.geometry("600x500")
        self._folder = tk.StringVar()
        self._password = tk.StringVar()
        self._mode = tk.StringVar(value="encrypt")
        self._busy = False
        self._build()

    def _build(self):
        self.grid_columnconfigure(0, weight=1)

        # Carpeta
        ctk.CTkLabel(self, text="Carpeta:").grid(row=0, column=0, sticky="w", padx=20, pady=(20,0))
        row0 = ctk.CTkFrame(self, fg_color="transparent")
        row0.grid(row=1, column=0, sticky="ew", padx=20)
        row0.grid_columnconfigure(0, weight=1)
        ctk.CTkEntry(row0, textvariable=self._folder, placeholder_text="Sin seleccionar").grid(row=0, column=0, sticky="ew", padx=(0,8))
        ctk.CTkButton(row0, text="Examinar", width=100, command=self._browse).grid(row=0, column=1)

        # Contraseña
        ctk.CTkLabel(self, text="Contraseña:").grid(row=2, column=0, sticky="w", padx=20, pady=(16,0))
        ctk.CTkEntry(self, textvariable=self._password, show="*", placeholder_text="Contraseña...").grid(row=3, column=0, sticky="ew", padx=20)

        # Modo
        row_mode = ctk.CTkFrame(self, fg_color="transparent")
        row_mode.grid(row=4, column=0, sticky="ew", padx=20, pady=16)
        row_mode.grid_columnconfigure((0,1), weight=1)
        ctk.CTkButton(row_mode, text="ENCRIPTAR", command=lambda: self._set_mode("encrypt")).grid(row=0, column=0, sticky="ew", padx=(0,4))
        ctk.CTkButton(row_mode, text="DESENCRIPTAR", command=lambda: self._set_mode("decrypt")).grid(row=0, column=1, sticky="ew", padx=(4,0))

        # Modo actual
        self._mode_label = ctk.CTkLabel(self, text="Modo: ENCRIPTAR", font=ctk.CTkFont(weight="bold"))
        self._mode_label.grid(row=5, column=0, pady=(0,8))

        # Botones accion
        row_btns = ctk.CTkFrame(self, fg_color="transparent")
        row_btns.grid(row=6, column=0, sticky="ew", padx=20)
        row_btns.grid_columnconfigure(0, weight=1)
        self._run_btn = ctk.CTkButton(row_btns, text="▶  EJECUTAR", height=48, command=self._run)
        self._run_btn.grid(row=0, column=0, sticky="ew", padx=(0, 8))
        ctk.CTkButton(
            row_btns, text="✕  SALIR", height=48, width=110,
            fg_color="#2A1A1A", hover_color="#4A2020",
            text_color="#FF6B6B", border_color="#FF4757", border_width=1,
            command=self.destroy,
        ).grid(row=0, column=1)

        # Progreso
        self._progress = ctk.CTkProgressBar(self)
        self._progress.grid(row=7, column=0, sticky="ew", padx=20, pady=12)
        self._progress.set(0)

        # Log
        self._log = ctk.CTkTextbox(self, height=150, font=ctk.CTkFont(family="Courier", size=11))
        self._log.grid(row=8, column=0, sticky="nsew", padx=20, pady=(0,20))
        self.grid_rowconfigure(8, weight=1)
        self._log_write("Listo.")

    def _log_write(self, msg):
        print(f"[LOG] {msg}")
        self._log.configure(state="normal")
        self._log.insert("end", f"{msg}\n")
        self._log.see("end")
        self._log.configure(state="disabled")

    def _browse(self):
        print("[BTN] Examinar pulsado")
        folder = filedialog.askdirectory(title="Selecciona carpeta")
        print(f"[BTN] Carpeta seleccionada: {folder!r}")
        if folder:
            self._folder.set(folder)
            self._log_write(f"Carpeta: {folder}")

    def _set_mode(self, mode):
        print(f"[BTN] Modo: {mode}")
        self._mode.set(mode)
        self._mode_label.configure(text=f"Modo: {mode.upper()}")

    def _run(self):
        print("[BTN] EJECUTAR pulsado")
        if self._busy:
            print("[BTN] Ocupado, saliendo")
            return

        folder = self._folder.get().strip()
        password = self._password.get().strip()
        mode = self._mode.get()

        print(f"[RUN] folder={folder!r} password={'*'*len(password)} mode={mode}")

        if not folder:
            self._log_write("⚠ Selecciona una carpeta.")
            return
        if not os.path.isdir(folder):
            self._log_write(f"⚠ No existe: {folder}")
            return
        if not password:
            self._log_write("⚠ Introduce contraseña.")
            return

        self._busy = True
        self._run_btn.configure(state="disabled")
        self._log_write(f"Iniciando {mode}...")

        def progress_cb(ratio, i, total, fname):
            self.after(0, lambda r=ratio: self._progress.set(r))
            self.after(0, lambda: self._log_write(f"[{i}/{total}] {fname}"))

        def done_cb(total):
            def _d():
                self._progress.set(1.0)
                self._log_write(f"✓ Completado: {total} archivo(s)")
                self._busy = False
                self._run_btn.configure(state="normal")
            self.after(0, _d)

        def error_cb(msg):
            def _e():
                self._log_write(f"✗ ERROR: {msg}")
                self._busy = False
                self._run_btn.configure(state="normal")
            self.after(0, _e)

        fn = encrypt_folder if mode == "encrypt" else decrypt_folder
        t = threading.Thread(
            target=fn,
            args=(folder, password),
            kwargs=dict(progress_cb=progress_cb, done_cb=done_cb, error_cb=error_cb),
            daemon=True,
        )
        print(f"[RUN] Lanzando hilo...")
        t.start()
        print(f"[RUN] Hilo lanzado")


if __name__ == "__main__":
    print("[START] Arrancando CryptoVault debug...")
    app = CryptoVault()
    app.mainloop()