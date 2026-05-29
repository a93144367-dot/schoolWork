# client_gui.py
"""
KMS Client GUI
==============
Security fix: OS Explorer completely removed.
All file browsing is done through an internal Tkinter file browser
that shows ONLY the current user's files, with no filesystem path exposed.
"""

import socket, struct, threading, logging, os, time, shutil, sys
import tkinter as tk
from tkinter import filedialog, messagebox

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..', 'core')))
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from key_manager import KeyManager
from validation import (
    normalize_username,
    parse_user_list,
    validate_password,
    validate_username,
)
from cryptography.fernet import Fernet

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)
PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


# ═══════════════════════════════════════════════════════════════════
# Internal File Browser — replaces OS Explorer entirely
# ═══════════════════════════════════════════════════════════════════

class InternalFileBrowser(tk.Toplevel):
    """
    A secure, self-contained file browser window.

    Security properties:
    - Shows ONLY files in `folder_path` (no navigation up/down)
    - Never displays the real filesystem path to the user
    - Only file *names* are visible, not full paths
    - 'Open' launches the file with the OS default app by full path
      (so the user can VIEW the file) but cannot navigate the folder
    - Delete removes the selected encrypted/decrypted file
    """

    def __init__(self, parent, folder_path, title_label, allow_open=True, filter_mode="all", share_callback=None, decrypt_callback=None):
        super().__init__(parent)
        self.folder_path  = folder_path
        self.allow_open   = allow_open   # allow opening decrypted files; not encrypted
        self.filter_mode  = filter_mode
        self.share_callback = share_callback
        self.decrypt_callback = decrypt_callback
        self.selected_file = None

        self.title(f"📁 {title_label}")
        self.geometry("560x440")
        self.configure(bg="#f0f8ff")
        self.resizable(False, False)
        self.transient(parent)
        self.grab_set()

        # Center
        self.update_idletasks()
        x = parent.winfo_x() + (parent.winfo_width()  - 560) // 2
        y = parent.winfo_y() + (parent.winfo_height() - 440) // 2
        self.geometry(f"560x440+{x}+{y}")

        self._build_ui(title_label)
        self._load_files()

    def _build_ui(self, title_label):
        # Header
        hdr = tk.Frame(self, bg="#1e3a8a")
        hdr.pack(fill="x")
        tk.Label(hdr, text=f"📁  {title_label}",
                 font=("Arial", 14, "bold"), bg="#1e3a8a", fg="white",
                 pady=10).pack(side="left", padx=15)

        # File count badge (filled in _load_files)
        self.count_lbl = tk.Label(hdr, text="", font=("Arial", 11),
                                  bg="#1e3a8a", fg="#93c5fd")
        self.count_lbl.pack(side="right", padx=15)

        # File list with scrollbar
        list_frame = tk.Frame(self, bg="#f0f8ff")
        list_frame.pack(fill="both", expand=True, padx=15, pady=(12, 6))

        sb = tk.Scrollbar(list_frame)
        sb.pack(side="right", fill="y")

        self.listbox = tk.Listbox(
            list_frame,
            yscrollcommand=sb.set,
            font=("Consolas", 12),
            selectmode=tk.SINGLE,
            bg="#ffffff",
            fg="#1e293b",
            selectbackground="#8b5cf6",
            selectforeground="white",
            activestyle="none",
            borderwidth=0,
            highlightthickness=1,
            highlightcolor="#8b5cf6",
            relief="solid",
        )
        self.listbox.pack(side="left", fill="both", expand=True)
        sb.config(command=self.listbox.yview)
        self.listbox.bind("<<ListboxSelect>>", self._on_select)
        self.listbox.bind("<Double-Button-1>", self._on_double_click)

        # Empty-state label (hidden when files exist)
        self.empty_lbl = tk.Label(
            list_frame,
            text="אין קבצים בתיקייה זו",
            font=("Arial", 12), bg="#ffffff", fg="#94a3b8"
        )

        # Info bar
        self.info_lbl = tk.Label(self, text="בחר קובץ לפעולות נוספות",
                                 font=("Arial", 10), bg="#f0f8ff", fg="#64748b")
        self.info_lbl.pack(pady=(0, 4))

        # Buttons
        btn_frame = tk.Frame(self, bg="#f0f8ff")
        btn_frame.pack(pady=(2, 14))

        if self.allow_open:
            self.open_btn = tk.Button(
                btn_frame, text="🔍 פתח קובץ", width=14, height=2,
                font=("Arial", 11, "bold"), bg="#10b981", fg="white",
                activebackground="#059669", cursor="hand2",
                state="disabled", command=self._open_selected)
            self.open_btn.pack(side="left", padx=8)

        if hasattr(self, 'share_callback') and self.share_callback:
            self.share_btn = tk.Button(
                btn_frame, text="🔗 שתף קובץ", width=14, height=2,
                font=("Arial", 11, "bold"), bg="#8b5cf6", fg="white",
                activebackground="#7c3aed", cursor="hand2",
                state="disabled", command=self._share_selected)
            self.share_btn.pack(side="left", padx=8)

        if hasattr(self, 'decrypt_callback') and self.decrypt_callback:
            self.decrypt_btn = tk.Button(
                btn_frame, text="🔓 פענח ופתח", width=14, height=2,
                font=("Arial", 11, "bold"), bg="#0ea5e9", fg="white",
                activebackground="#0284c7", cursor="hand2",
                state="disabled", command=self._decrypt_selected)
            self.decrypt_btn.pack(side="left", padx=8)

        self.del_btn = tk.Button(
            btn_frame, text="🗑 מחק קובץ", width=14, height=2,
            font=("Arial", 11, "bold"), bg="#ef4444", fg="white",
            activebackground="#dc2626", cursor="hand2",
            state="disabled", command=self._delete_selected)
        self.del_btn.pack(side="left", padx=8)

        tk.Button(
            btn_frame, text="סגור", width=10, height=2,
            font=("Arial", 11, "bold"), bg="#64748b", fg="white",
            activebackground="#475569", cursor="hand2",
            command=self.destroy).pack(side="left", padx=8)

    def _load_files(self):
        self.listbox.delete(0, tk.END)
        self._files = []

        if not os.path.exists(self.folder_path):
            self.count_lbl.config(text="0 קבצים")
            self._show_empty(True)
            return

        try:
            entries = sorted(os.listdir(self.folder_path))
        except PermissionError:
            entries = []

        for name in entries:
            if name.endswith('.sender'):
                continue
            full = os.path.join(self.folder_path, name)
            if os.path.isfile(full):
                # Show size alongside name
                size = os.path.getsize(full)
                size_str = self._fmt_size(size)
                
                try:
                    import datetime
                    mtime = os.path.getmtime(full)
                    dt_str = datetime.datetime.fromtimestamp(mtime).strftime("%d/%m/%Y %H:%M")
                except:
                    dt_str = ""
                
                sender = ""
                sender_file = full + ".sender"
                if os.path.exists(sender_file):
                    try:
                        with open(sender_file, "r", encoding="utf-8") as sf:
                            sender = sf.read().strip()
                    except:
                        pass
                
                if getattr(self, 'filter_mode', 'all') == "my_encrypted" and sender:
                    continue
                if getattr(self, 'filter_mode', 'all') == "shared_encrypted" and not sender:
                    continue

                self._files.append(full)
                if sender:
                    self.listbox.insert(tk.END, f"📧 {name} | מאת: {sender} | ⌚ {dt_str} | 📦 {size_str}")
                else:
                    self.listbox.insert(tk.END, f"  {name}   | ⌚ {dt_str} | 📦 {size_str}")

        count = len(self._files)
        self.count_lbl.config(text=f"{count} קבצים")
        self._show_empty(count == 0)

    def _show_empty(self, empty):
        if empty:
            self.empty_lbl.place(relx=0.5, rely=0.4, anchor="center")
        else:
            self.empty_lbl.place_forget()

    @staticmethod
    def _fmt_size(n):
        if n < 1024:        return f"{n} B"
        if n < 1024**2:     return f"{n/1024:.1f} KB"
        return               f"{n/1024**2:.1f} MB"

    def _on_select(self, _event=None):
        sel = self.listbox.curselection()
        if not sel:
            self.selected_file = None
            self.info_lbl.config(text="בחר קובץ לפעולות נוספות")
            if self.allow_open: self.open_btn.config(state="disabled")
            if hasattr(self, 'share_btn'): self.share_btn.config(state="disabled")
            if hasattr(self, 'decrypt_btn'): self.decrypt_btn.config(state="disabled")
            self.del_btn.config(state="disabled")
            return

        idx = sel[0]
        self.selected_file = self._files[idx]
        name = os.path.basename(self.selected_file)
        self.info_lbl.config(text=f"נבחר: {name}")
        if self.allow_open: self.open_btn.config(state="normal")
        if hasattr(self, 'share_btn'): self.share_btn.config(state="normal")
        if hasattr(self, 'decrypt_btn'): self.decrypt_btn.config(state="normal")
        self.del_btn.config(state="normal")

    def _on_double_click(self, _event=None):
        if self.allow_open:
            self._open_selected()

    def _open_selected(self):
        if not self.selected_file or not os.path.isfile(self.selected_file):
            return
        try:
            import subprocess, platform
            if platform.system() == "Windows":
                os.startfile(self.selected_file)
            elif platform.system() == "Darwin":
                subprocess.run(["open", self.selected_file])
            else:
                subprocess.run(["xdg-open", self.selected_file])
        except Exception as e:
            messagebox.showerror("שגיאה", f"לא ניתן לפתוח:\n{e}", parent=self)

    def _share_selected(self):
        if self.selected_file and getattr(self, 'share_callback', None):
            self.share_callback(self.selected_file)

    def _decrypt_selected(self):
        if self.selected_file and getattr(self, 'decrypt_callback', None):
            self.decrypt_callback(self.selected_file)

    def _delete_selected(self):
        if not self.selected_file:
            return
        name = os.path.basename(self.selected_file)
        if not messagebox.askyesno("מחיקת קובץ",
                                   f"האם למחוק את הקובץ?\n\n{name}",
                                   parent=self):
            return
        try:
            os.remove(self.selected_file)
            sender_file = self.selected_file + ".sender"
            if os.path.exists(sender_file):
                os.remove(sender_file)
            logger.info(f"Deleted: {self.selected_file}")
            self.selected_file = None
            self._load_files()
            self.info_lbl.config(text="הקובץ נמחק")
            if self.allow_open: self.open_btn.config(state="disabled")
            self.del_btn.config(state="disabled")
        except Exception as e:
            messagebox.showerror("שגיאת מחיקה", str(e), parent=self)


# ═══════════════════════════════════════════════════════════════════
# Main GUI
# ═══════════════════════════════════════════════════════════════════

class ClientGUI:
    CMD_REGISTER       = 100
    CMD_LOGIN          = 101
    CMD_GET_PUBLIC_KEY = 102
    CMD_SAVE_KEY       = 103
    CMD_GET_KEY        = 104
    CMD_CHECK_USER     = 105
    CMD_LOG_SHARE      = 106

    BASE_FOLDER = os.path.join(PROJECT_ROOT, "KMS_Files")

    def __init__(self, host='127.0.0.1', port=5555):
        self.host = host
        self.port = port
        self.sock = None
        self.user_id = None
        self.username = None
        self.user_enc_folder = None
        self.user_dec_folder = None
        self.net_lock = threading.Lock()
        self.credentials_path = os.path.join(PROJECT_ROOT, "Login_Details", "my_login_details.txt")

        os.makedirs(self.BASE_FOLDER, exist_ok=True)
        os.makedirs(os.path.dirname(self.credentials_path), exist_ok=True)
        self._migrate_legacy_base_folder()

        self.root = tk.Tk()
        self.root.title("KMS - מערכת ניהול מפתחות")
        self.root.geometry("700x620")
        self.root.configure(bg="#f0f8ff")
        self.root.resizable(False, False)

        if not self._connect_to_server():
            self.root.destroy()
            return

        self.show_login()
        self.root.protocol("WM_DELETE_WINDOW", self._on_closing)
        self.root.mainloop()

    # ──────────────────────────────────────────────
    # Security: folder setup + OS permissions
    # ──────────────────────────────────────────────

    def setup_user_directories(self):
        if not self.username:
            return
        user_root = os.path.join(self.BASE_FOLDER, self.username)
        self.user_enc_folder = os.path.join(user_root, "Encrypted")
        self.user_dec_folder = os.path.join(user_root, "Decrypted")
        for folder in [user_root, self.user_enc_folder, self.user_dec_folder]:
            os.makedirs(folder, exist_ok=True)
            self._lock_folder(folder)
        logger.info(f"Dirs ready: {self.username}")

    def _migrate_legacy_base_folder(self):
        legacy_folder = os.path.join(os.path.dirname(os.path.abspath(__file__)), "KMS_Files")
        if not os.path.isdir(legacy_folder):
            return
        if os.path.abspath(legacy_folder) == os.path.abspath(self.BASE_FOLDER):
            return
        try:
            for current_root, _dirs, files in os.walk(legacy_folder):
                rel_root = os.path.relpath(current_root, legacy_folder)
                target_root = self.BASE_FOLDER if rel_root == "." else os.path.join(self.BASE_FOLDER, rel_root)
                os.makedirs(target_root, exist_ok=True)
                for file_name in files:
                    src = os.path.join(current_root, file_name)
                    dst = os.path.join(target_root, file_name)
                    if not os.path.exists(dst):
                        shutil.copy2(src, dst)
                        self._lock_file(dst)
        except Exception as e:
            logger.warning(f"legacy KMS_Files migration skipped: {e}")

    def _lock_folder(self, folder):
        try:
            import platform
            if platform.system() != "Windows":
                os.chmod(folder, 0o700)
        except Exception as e:
            logger.warning(f"chmod folder: {e}")

    def _lock_file(self, path):
        try:
            import platform
            if platform.system() != "Windows":
                os.chmod(path, 0o600)
        except Exception as e:
            logger.warning(f"chmod file: {e}")

    def get_target_enc_folder(self, username):
        return os.path.join(self.BASE_FOLDER, username, "Encrypted")

    # ──────────────────────────────────────────────
    # Internal browser (replaces open_folder / Explorer)
    # ──────────────────────────────────────────────

    def show_encrypted_browser(self):
        """Open the internal browser for the user's Encrypted folder."""
        InternalFileBrowser(
            self.root,
            folder_path=self.user_enc_folder,
            title_label=f"הקבצים המוצפנים שלי — {self.username}",
            allow_open=False,          # encrypted files cannot be 'opened'
            filter_mode="my_encrypted",
            share_callback=self.prompt_share_file
        )

    def show_shared_encrypted_browser(self):
        """Open the internal browser for the user's shared encrypted files."""
        InternalFileBrowser(
            self.root,
            folder_path=self.user_enc_folder,
            title_label=f"קבצים ששיתפו איתי — {self.username}",
            allow_open=False,
            filter_mode="shared_encrypted",
            decrypt_callback=self._decrypt_and_open_specific
        )
        
    def prompt_share_file(self, enc_path):
        enc_name = os.path.basename(enc_path)
        dlg = tk.Toplevel(self.root)
        dlg.title("שיתוף קובץ")
        dlg.geometry("460x220")
        dlg.configure(bg="#f0f8ff")
        dlg.transient(self.root)
        dlg.grab_set()

        dlg.update_idletasks()
        x = self.root.winfo_x() + (self.root.winfo_width() - 460) // 2
        y = self.root.winfo_y() + (self.root.winfo_height() - 220) // 2
        dlg.geometry(f"460x220+{x}+{y}")

        tk.Label(dlg, text=f"שיתוף קובץ: {enc_name}",
                 font=("Arial",14,"bold"), bg="#f0f8ff", fg="#1e3a8a").pack(pady=16)
        tk.Label(dlg, text="שתף עם משתמשים נוספים (שמות מופרדים בפסיקים):",
                 font=("Arial",11), bg="#f0f8ff").pack()

        ent = tk.Entry(dlg, width=34, font=("Arial",12), justify="center")
        ent.pack(pady=8)

        def share():
            targets = ent.get().strip()
            if targets:
                threading.Thread(target=self._share_file, args=(enc_path, enc_name, targets), daemon=True).start()
            dlg.destroy()

        tk.Button(dlg, text="שתף", width=15, height=2,
                  font=("Arial",11,"bold"), bg="#8b5cf6", fg="white",
                  cursor="hand2", command=share).pack(pady=10)

    def show_decrypted_browser(self):
        """Open the internal browser for the user's Decrypted folder."""
        InternalFileBrowser(
            self.root,
            folder_path=self.user_dec_folder,
            title_label=f"קבצים מפוענחים — {self.username}",
            allow_open=True           # decrypted files can be opened
        )

    # ──────────────────────────────────────────────
    # Network
    # ──────────────────────────────────────────────

    def _connect_to_server(self):
        for attempt in range(3):
            try:
                self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                self.sock.settimeout(5)
                self.sock.connect((self.host, self.port))
                self.sock.settimeout(None)
                return True
            except Exception as e:
                logger.warning(f"Connect {attempt+1}: {e}")
                if attempt < 2: time.sleep(0.5)
        messagebox.showerror("שגיאת חיבור",
            f"לא ניתן להתחבר לשרת\n{self.host}:{self.port}\n\nהפעל: python server_kms.py")
        return False

    def send_recv(self, cmd, data=b''):
        with self.net_lock:
            try:
                pkt = struct.pack('!I', len(data)+8) + struct.pack('!I', cmd) + data
                self.sock.sendall(pkt)
                lb = self._recv_exact(4)
                if not lb: return None
                length = struct.unpack('!I', lb)[0]
                self._recv_exact(4)
                return self._recv_exact(length - 8)
            except Exception as e:
                logger.error(f"send_recv: {e}"); return None

    def _recv_exact(self, n):
        data = b''
        while len(data) < n:
            pkt = self.sock.recv(n - len(data))
            if not pkt: return None
            data += pkt
        return data

    def _on_closing(self):
        if messagebox.askokcancel("יציאה", "האם אתה בטוח שברצונך לצאת?"):
            if self.sock:
                try: self.sock.close()
                except: pass
            self.root.destroy()

    def start_polling(self):
        self._last_enc_count = self._count_files(self.user_enc_folder)
        self._poll_files()

    def _poll_files(self):
        if not self.username: return
        try:
            current_count = self._count_files(self.user_enc_folder)
        except:
            current_count = 0
            
        if hasattr(self, '_last_enc_count') and current_count > self._last_enc_count:
            self._last_enc_count = current_count
            if hasattr(self, 'badges_lbl') and self.badges_lbl.winfo_exists():
                dec_count = self._count_files(self.user_dec_folder)
                self.badges_lbl.config(text=f"🔒 מוצפנים: {current_count}    🔓 מפוענחים: {dec_count}")
                self._show_toast("התקבל קובץ חדש!")
        
        self.root.after(5000, self._poll_files)
        
    def _show_toast(self, msg):
        toast = tk.Toplevel(self.root)
        toast.overrideredirect(True)
        toast.config(bg="#10b981")
        tk.Label(toast, text=msg, bg="#10b981", fg="white", font=("Arial", 12, "bold")).pack(padx=20, pady=10)
        toast.update_idletasks()
        x = self.root.winfo_x() + (self.root.winfo_width()  - toast.winfo_width()) // 2
        y = self.root.winfo_y() + self.root.winfo_height() - 60
        toast.geometry(f"+{x}+{y}")
        toast.after(3000, toast.destroy)

    # ──────────────────────────────────────────────
    # Screen helpers
    # ──────────────────────────────────────────────

    def clear_screen(self):
        for w in self.root.winfo_children():
            w.destroy()

    # ──────────────────────────────────────────────
    # Login screen
    # ──────────────────────────────────────────────

    def show_login(self):
        self.clear_screen()
        self.root.unbind('<Return>')

        main = tk.Frame(self.root, bg="#f0f8ff")
        main.pack(expand=True, fill="both", padx=40, pady=30)

        tk.Label(main, text="🔐 KMS", font=("Arial",36,"bold"),
                 bg="#f0f8ff", fg="#1e3a8a").pack()
        tk.Label(main, text="מערכת ניהול מפתחות הצפנה",
                 font=("Arial",15), bg="#f0f8ff", fg="#475569").pack(pady=4)

        form = tk.Frame(main, bg="#ffffff", relief="raised", bd=2)
        form.pack(pady=15, padx=50, fill="both")

        tk.Label(form, text="שם משתמש:", font=("Arial",13), bg="#ffffff").pack(pady=(18,4))
        self.user_e = tk.Entry(form, width=30, font=("Arial",13), justify="center")
        self.user_e.pack(pady=4)

        tk.Label(form, text="סיסמה:", font=("Arial",13), bg="#ffffff").pack(pady=(12,4))
        pf = tk.Frame(form, bg="#ffffff"); pf.pack(pady=4)

        self.pass_e = tk.Entry(pf, width=26, show="●", font=("Arial",13), justify="center")
        self.pass_e.pack(side="left")

        self._show_pass = False
        def toggle_pass():
            self._show_pass = not self._show_pass
            self.pass_e.config(show="" if self._show_pass else "●")
            eye_btn.config(text="🔒" if self._show_pass else "👁")

        eye_btn = tk.Button(pf, text="👁", font=("Arial",12), bg="#e2e8f0",
                            relief="flat", cursor="hand2", width=2,
                            command=toggle_pass)
        eye_btn.pack(side="left", padx=(5,0))

        bf = tk.Frame(form, bg="#ffffff"); bf.pack(pady=22)
        tk.Button(bf, text="הרשמה", width=12, height=2,
                  font=("Arial",12,"bold"), bg="#10b981", fg="white",
                  activebackground="#059669", cursor="hand2",
                  command=self.register).pack(side="left", padx=12)
        tk.Button(bf, text="התחברות", width=12, height=2,
                  font=("Arial",12,"bold"), bg="#3b82f6", fg="white",
                  activebackground="#2563eb", cursor="hand2",
                  command=self.login).pack(side="right", padx=12)

        tk.Label(main, text='פרויקט KMS | אריאל | כיתה י"ב תשפ"ו',
                 font=("Arial",9), bg="#f0f8ff", fg="#64748b").pack(side="bottom", pady=8)

        self.user_e.focus()
        self.root.bind('<Return>', lambda e: self.login())

    # ──────────────────────────────────────────────
    # Register / Login
    # ──────────────────────────────────────────────

    def register(self):
        un = normalize_username(self.user_e.get())
        pw = self.pass_e.get()
        if not un or not pw:
            messagebox.showerror("שגיאה", "נא למלא את כל השדות"); return
        ok, msg = validate_username(un)
        if not ok:
            messagebox.showerror("שגיאה", msg); return
        ok, msg = validate_password(pw)
        if not ok:
            messagebox.showerror("שגיאה", msg); return

        def run():
            resp = self.send_recv(self.CMD_REGISTER, f"{un}|{pw}".encode())
            if resp and b"successful" in resp:
                self._save_credentials(un, pw)
                self.root.after(0, lambda: messagebox.showinfo(
                    "הצלחה", f"ברוך הבא {un}!\nכעת תוכל להתחבר."))
            elif resp:
                msg = resp.decode('utf-8', errors='ignore')
                self.root.after(0, lambda m=msg: messagebox.showerror("שגיאה", m))
            else:
                self.root.after(0, lambda: messagebox.showerror("שגיאה", "אבד החיבור לשרת"))

        threading.Thread(target=run, daemon=True).start()

    def login(self):
        un = normalize_username(self.user_e.get())
        pw = self.pass_e.get()
        if not un or not pw:
            messagebox.showerror("שגיאה", "נא למלא את כל השדות"); return

        def run():
            resp = self.send_recv(self.CMD_LOGIN, f"{un}|{pw}".encode())
            login_data = self._parse_login_response(resp)
            if login_data:
                self.user_id, self.username = login_data
                self.setup_user_directories()
                self.start_polling()
                self._save_credentials(self.username, pw)
                self.root.after(0, self.show_main_panel)
            elif resp:
                msg = resp.decode('utf-8', errors='ignore')
                self.root.after(0, lambda m=msg: messagebox.showerror("שגיאה", m))
            else:
                self.root.after(0, lambda: messagebox.showerror("שגיאה", "אבד החיבור לשרת"))

        threading.Thread(target=run, daemon=True).start()

    def _parse_login_response(self, resp):
        if not resp:
            return None
        text = resp.decode('utf-8', errors='ignore').strip()
        if '|' in text:
            uid, username = text.split('|', 1)
            if uid.isdigit() and username:
                return int(uid), username
        if text.isdigit():
            return int(text), normalize_username(self.user_e.get())
        return None

    def _save_credentials(self, username, password):
        try:
            fp = self.credentials_path
            exists = os.path.exists(fp) and os.path.getsize(fp) > 0
            if exists:
                with open(fp, "r", encoding="utf-8") as f:
                    for line in f:
                        cols = line.split("|")
                        if len(cols) >= 2 and cols[0].strip().lower() == username.lower():
                            return
            with open(fp, "a", encoding="utf-8") as f:
                if not exists:
                    f.write("=" * 52 + "\n")
                    f.write("    KMS - פרטי התחברות (נשמר מקומית)\n")
                    f.write("=" * 52 + "\n")
                    f.write(f"{'username':<20} | {'password':<20}\n")
                    f.write("-" * 52 + "\n")
                f.write(f"{username:<20} | {'*' * len(password):<20}\n")
        except Exception as e:
            logger.error(f"_save_credentials: {e}")

    # ──────────────────────────────────────────────
    # Main panel
    # ──────────────────────────────────────────────

    def show_main_panel(self):
        self.clear_screen()
        self.root.unbind('<Return>')

        main = tk.Frame(self.root, bg="#f0f8ff")
        main.pack(expand=True, fill="both", padx=40, pady=20)

        tk.Label(main, text=f"שלום, {self.username}! 👋",
                 font=("Arial",26,"bold"), bg="#f0f8ff", fg="#1e3a8a").pack(pady=20)

        # File count badges
        badges = tk.Frame(main, bg="#f0f8ff"); badges.pack(pady=(0,15))
        enc_count = self._count_files(self.user_enc_folder)
        dec_count = self._count_files(self.user_dec_folder)

        self.badges_lbl = tk.Label(badges,
                 text=f"🔒 מוצפנים: {enc_count}    🔓 מפוענחים: {dec_count}",
                 font=("Arial",11), bg="#f0f8ff", fg="#475569")
        self.badges_lbl.pack()

        acts = tk.Frame(main, bg="#f0f8ff"); acts.pack()

        rows = [
            ("🔒 הצפן קובץ",          "#8b5cf6", "#7c3aed", self.encrypt_file),
            ("🔓 פענח קובץ",          "#06b6d4", "#0891b2", self.decrypt_file),
            ("📂 הקבצים המוצפנים שלי", "#6366f1", "#4f46e5", self.show_encrypted_browser),
            ("🤝 קבצים ששיתפו איתי",    "#f59e0b", "#d97706", self.show_shared_encrypted_browser),
            ("📂 הקבצים המפוענחים שלי","#0ea5e9", "#0284c7", self.show_decrypted_browser),
            ("ℹ️ עזרה",               "#64748b", "#475569", self.show_help),
            ("🚪 התנתק",              "#ef4444", "#dc2626", self.logout),
        ]

        for txt, bg, hover, cmd in rows:
            tk.Button(acts, text=txt, width=28, height=2,
                      font=("Arial",12,"bold"), bg=bg, fg="white",
                      activebackground=hover, cursor="hand2",
                      command=cmd).pack(pady=7)

    def _count_files(self, folder):
        try:
            return sum(1 for f in os.listdir(folder)
                       if not f.endswith('.sender') and os.path.isfile(os.path.join(folder, f)))
        except Exception:
            return 0

    # ──────────────────────────────────────────────
    # Encrypt
    # ──────────────────────────────────────────────

    def encrypt_file(self):
        if not self.user_enc_folder:
            messagebox.showerror("שגיאה", "שגיאה פנימית"); return

        fp = filedialog.askopenfilename(
            title="בחר קובץ להצפנה",
            filetypes=[("כל הקבצים","*.*"),
                       ("תמונות","*.jpg *.jpeg *.png *.gif *.bmp"),
                       ("מסמכים","*.pdf *.docx *.txt"),
                       ("סרטונים","*.mp4 *.avi *.mkv")])
        if not fp: return

        def run():
            try:
                aes_key  = KeyManager.generate_aes_key()
                pub_pem  = self.send_recv(self.CMD_GET_PUBLIC_KEY)
                if not pub_pem:
                    raise Exception("לא התקבל מפתח ציבורי מהשרת")

                enc_aes  = KeyManager.encrypt_with_rsa(aes_key, pub_pem)

                with open(fp, 'rb') as f: plain = f.read()
                cipher = Fernet(aes_key).encrypt(plain)

                fname    = os.path.basename(fp)
                enc_name = fname + ".enc"
                enc_path = os.path.join(self.user_enc_folder, enc_name)

                with open(enc_path, 'wb') as f:
                    f.write(len(enc_aes).to_bytes(4, 'big'))
                    f.write(enc_aes)
                    f.write(cipher)
                self._lock_file(enc_path)

                self.send_recv(
                    self.CMD_SAVE_KEY,
                    str(self.user_id).encode('utf-8') + b'|' + enc_name.encode('utf-8') + b'|' + enc_aes
                )

                try:
                    os.remove(fp)
                    logger.info(f"Source deleted: {fp}")
                except Exception as e:
                    logger.warning(f"Could not delete source: {e}")

                logger.info(f"Encrypted → {enc_path}")
                self.root.after(0, lambda: self._after_encrypt(enc_path, enc_name))

            except Exception as e:
                em = str(e)
                self.root.after(0, lambda m=em: messagebox.showerror("שגיאה בהצפנה", m))

        threading.Thread(target=run, daemon=True).start()

    def _after_encrypt(self, enc_path, enc_name):
        """Post-encrypt dialog: share + optionally open internal browser."""
        dlg = tk.Toplevel(self.root)
        dlg.title("הצפנה הצליחה")
        dlg.geometry("460x320")
        dlg.configure(bg="#f0f8ff")
        dlg.transient(self.root)
        dlg.grab_set()
        dlg.update_idletasks()
        x = self.root.winfo_x() + (700-460)//2
        y = self.root.winfo_y() + (620-320)//2
        dlg.geometry(f"460x320+{x}+{y}")

        tk.Label(dlg, text="✅ הקובץ הוצפן בהצלחה!",
                 font=("Arial",15,"bold"), bg="#f0f8ff", fg="#10b981").pack(pady=16)
        tk.Label(dlg, text=f"📄 {enc_name}",
                 font=("Arial",11), bg="#f0f8ff").pack()
        tk.Label(dlg, text="שתף עם משתמשים נוספים (שמות מופרדים בפסיקים):",
                 font=("Arial",12), bg="#f0f8ff").pack(pady=(16,4))
        tk.Label(dlg, text="למשל: Yoni, Ronit",
                 font=("Arial",10), bg="#f0f8ff", fg="#64748b").pack()

        ent = tk.Entry(dlg, width=34, font=("Arial",12), justify="center")
        ent.pack(pady=8)

        res = {}
        def share():
            t = ent.get().strip()
            if t: res['targets'] = t
            dlg.destroy()
        def skip(): dlg.destroy()

        bf = tk.Frame(dlg, bg="#f0f8ff"); bf.pack(pady=10)
        tk.Button(bf, text="שתף", width=13, height=2,
                  font=("Arial",11,"bold"), bg="#8b5cf6", fg="white",
                  cursor="hand2", command=share).pack(side="left", padx=8)
        tk.Button(bf, text="דלג", width=13, height=2,
                  font=("Arial",11,"bold"), bg="#64748b", fg="white",
                  cursor="hand2", command=skip).pack(side="right", padx=8)

        dlg.wait_window()

        if res.get('targets'):
            threading.Thread(target=self._share_file,
                             args=(enc_path, enc_name, res['targets']),
                             daemon=True).start()
        else:
            # ✅ Open internal browser instead of Explorer
            self.show_encrypted_browser()
            self.show_main_panel()   # refresh counts

    def _parse_check_user_response(self, resp, requested_name):
        if not resp:
            return None
        text = resp.decode('utf-8', errors='ignore').strip()
        if text.startswith("EXISTS|"):
            return normalize_username(text.split("|", 1)[1])
        if text == "EXISTS":
            return normalize_username(requested_name)
        return None

    def _unique_destination_path(self, folder, file_name):
        base, ext = os.path.splitext(file_name)
        candidate = os.path.join(folder, file_name)
        counter = 1
        while os.path.exists(candidate):
            candidate = os.path.join(folder, f"{base}_{counter}{ext}")
            counter += 1
        return candidate

    def _log_share(self, recipient, file_name, status):
        payload = f"{self.username}|{recipient}|{file_name}|{status}".encode('utf-8')
        self.send_recv(self.CMD_LOG_SHARE, payload)

    def _share_file(self, enc_path, enc_name, targets_str):
        ok, fail = [], []
        for name in parse_user_list(targets_str):
            if name.lower() == self.username.lower(): continue
            try:
                resp = self.send_recv(self.CMD_CHECK_USER, name.encode())
                canonical_name = self._parse_check_user_response(resp, name)
                if canonical_name:
                    target_folder = self.get_target_enc_folder(canonical_name)
                    os.makedirs(target_folder, exist_ok=True)
                    self._lock_folder(os.path.dirname(target_folder))
                    self._lock_folder(target_folder)
                    dst = self._unique_destination_path(target_folder, enc_name)
                    shutil.copy2(enc_path, dst)
                    self._lock_file(dst)
                    
                    sender_dst = dst + ".sender"
                    try:
                        with open(sender_dst, "w", encoding="utf-8") as sf:
                            sf.write(self.username)
                        self._lock_file(sender_dst)
                    except Exception as e:
                        logger.warning(f"Could not save sender info: {e}")

                    ok.append(canonical_name)
                    self._log_share(canonical_name, os.path.basename(dst), "success")
                else:
                    fail.append(name)
                    self._log_share(name, enc_name, "user_not_found")
            except Exception as e:
                fail.append(name)
                self._log_share(name, enc_name, "copy_failed")
                logger.error(f"share→{name}: {e}")

        def show():
            parts = []
            if ok:   parts.append(f"✅ שותף עם:\n{', '.join(ok)}")
            if fail: parts.append(f"❌ לא נמצאו:\n{', '.join(fail)}")
            if parts: messagebox.showinfo("תוצאות שיתוף", "\n\n".join(parts))
            self.show_encrypted_browser()
            self.show_main_panel()

        self.root.after(0, show)

    # ──────────────────────────────────────────────
    # Decrypt
    # ──────────────────────────────────────────────

    def _decrypt_and_open_specific(self, fp):
        self._run_decrypt(fp, auto_open=True)

    def decrypt_file(self):
        if not self.user_enc_folder:
            messagebox.showerror("שגיאה", "שגיאה פנימית"); return

        # ✅ initialdir points strictly to the user's own Encrypted folder
        fp = filedialog.askopenfilename(
            title="בחר קובץ לפענוח",
            initialdir=self.user_enc_folder,
            filetypes=[("Encrypted Files","*.enc"),("כל הקבצים","*.*")])
        if not fp: return

        # Security: verify chosen file is actually inside user's enc folder
        try:
            chosen  = os.path.realpath(fp)
            allowed = os.path.realpath(self.user_enc_folder)
            if not chosen.startswith(allowed + os.sep) and chosen != allowed:
                messagebox.showerror("שגיאה",
                    "לא ניתן לפענח קבצים מחוץ לתיקייתך האישית.")
                return
        except Exception:
            messagebox.showerror("שגיאה", "שגיאת אימות נתיב"); return

        self._run_decrypt(fp, auto_open=False)

    def _run_decrypt(self, fp, auto_open=False):
        def run():
            try:
                with open(fp, 'rb') as f:
                    kl = f.read(4)
                    if len(kl) < 4: raise Exception("קובץ לא תקין")
                    key_len = int.from_bytes(kl, 'big')
                    enc_aes = f.read(key_len)
                    if len(enc_aes) < key_len: raise Exception("מפתח חלקי")
                    cipher  = f.read()

                aes_key = self.send_recv(self.CMD_GET_KEY, b'EMBEDDED|' + enc_aes)
                if not aes_key:
                    raise Exception("אין תשובה מהשרת")
                for bad in [b"No key", b"Invalid", b"Failed", b"error"]:
                    if bad in aes_key:
                        raise Exception(aes_key.decode('utf-8','ignore'))
                if len(aes_key) != 44:
                    raise Exception(f"מפתח שגוי: {len(aes_key)} bytes")

                plain = Fernet(aes_key).decrypt(cipher)

                orig = os.path.basename(fp)
                if orig.endswith('.enc'):
                    base = orig[:-4]
                    name, ext = os.path.splitext(base)
                    dec_name = f"{name}_decrypted{ext}"
                else:
                    dec_name = orig + "_decrypted"

                dec_path = os.path.join(self.user_dec_folder, dec_name)
                with open(dec_path, 'wb') as f: f.write(plain)
                self._lock_file(dec_path)

                logger.info(f"Decrypted → {dec_path}")
                self.root.after(0, lambda: self._after_decrypt(dec_path, dec_name, auto_open=auto_open))

            except Exception as e:
                em = str(e)
                self.root.after(0, lambda m=em: messagebox.showerror("שגיאה בפענוח", m))

        threading.Thread(target=run, daemon=True).start()

    def _after_decrypt(self, dec_path, dec_name, auto_open=False):
        if auto_open or messagebox.askyesno("✓ הצלחה", f"הקובץ פוענח בהצלחה!\n{dec_name}\n\nהאם תרצה לפתוח את הקובץ כעת?"):
            try:
                import subprocess, platform
                if platform.system() == "Windows":
                    os.startfile(dec_path)
                elif platform.system() == "Darwin":
                    subprocess.run(["open", dec_path])
                else:
                    subprocess.run(["xdg-open", dec_path])
            except Exception as e:
                messagebox.showerror("שגיאה", f"לא ניתן לפתוח:\n{e}")
        # ✅ Open internal browser instead of Explorer
        self.show_decrypted_browser()
        self.show_main_panel()   # refresh counts

    # ──────────────────────────────────────────────
    # Settings / Help / Logout
    # ──────────────────────────────────────────────

    def show_settings(self):
        """Settings screen — folder_preference removed (Explorer no longer used)."""
        self.clear_screen()
        main = tk.Frame(self.root, bg="#f0f8ff")
        main.pack(expand=True, fill="both", padx=40, pady=40)

        tk.Label(main, text="⚙️ הגדרות",
                 font=("Arial",26,"bold"), bg="#f0f8ff", fg="#1e3a8a").pack(pady=25)

        sf = tk.Frame(main, bg="#ffffff", relief="raised", bd=2)
        sf.pack(pady=15, padx=40, fill="both", expand=True)

        tk.Label(sf,
                 text="🔒  מצב אבטחה מוגבר פעיל",
                 font=("Arial",14,"bold"), bg="#ffffff", fg="#10b981").pack(pady=(25,6))

        tk.Label(sf,
                 text=(
                    "הגישה לקבצים מתבצעת דרך הדפדפן הפנימי בלבד.\n"
                    "פתיחת סייר הקבצים של מערכת ההפעלה הושבתה\n"
                    "כדי למנוע ניווט לתיקיות של משתמשים אחרים."
                 ),
                 font=("Arial",11), bg="#ffffff", fg="#374151",
                 justify="center", wraplength=380).pack(pady=20)

        tk.Label(sf,
                 text=f"תיקיית משתמש: KMS_Files/{self.username}/",
                 font=("Arial",10), bg="#ffffff", fg="#6b7280").pack(pady=(0,20))

        tk.Button(
            main, text="← חזור", width=20, height=2,
            font=("Arial",12,"bold"), bg="#3b82f6", fg="white",
            command=self.show_main_panel).pack(pady=20)

    def show_help(self):
        self.clear_screen()
        main = tk.Frame(self.root, bg="#f0f8ff")
        main.pack(expand=True, fill="both", padx=30, pady=20)

        tk.Label(main, text="מדריך למשתמש",
                 font=("Arial",22,"bold"), bg="#f0f8ff", fg="#1e3a8a").pack(pady=12)

        tf = tk.Frame(main, bg="#ffffff", relief="solid", bd=1)
        tf.pack(fill="both", expand=True, padx=15, pady=6)

        ht = tk.Text(tf, wrap=tk.WORD, font=("Arial",11),
                     bg="#ffffff", fg="#1e293b", padx=18, pady=16)
        sb = tk.Scrollbar(tf, command=ht.yview)
        sb.pack(side=tk.RIGHT, fill=tk.Y)
        ht.config(yscrollcommand=sb.set)
        ht.pack(side=tk.LEFT, fill="both", expand=True)

        ht.insert(tk.END, f"""
מדריך - מערכת KMS

═══════════════════════════════════════════
 בידוד בין משתמשים
═══════════════════════════════════════════
• לכל משתמש תיקייה פרטית:
    KMS_Files/{self.username}/Encrypted/
    KMS_Files/{self.username}/Decrypted/

• סייר הקבצים של מערכת ההפעלה (Explorer)
  הושבת לחלוטין מהתוכנית.

• גישה לקבצים מתבצעת דרך הדפדפן
  הפנימי בלבד — שמציג רק את קבציך.

• ב-Linux/Mac: הרשאות 700/600 על כל תיקייה
  וקובץ, כך שרק הבעלים יכול לקרוא אותם.

═══════════════════════════════════════════
 הצפנת קובץ
═══════════════════════════════════════════
1. לחץ "הצפן קובץ" ובחר קובץ מהמחשב
2. מפתח AES אקראי נוצר לקובץ הזה בלבד
3. מפתח AES מוצפן עם RSA-2048 של השרת
4. הקובץ מוצפן עם AES-128/Fernet
5. הקובץ המקורי נמחק
6. ניתן לשתף עם משתמשים אחרים

═══════════════════════════════════════════
 דפדפן קבצים פנימי
═══════════════════════════════════════════
• "הקבצים המוצפנים שלי" — צפייה ומחיקה
• "הקבצים המפוענחים שלי" — פתיחה ומחיקה
• לא מוצג שום נתיב של מערכת הקבצים

═══════════════════════════════════════════
 פענוח קובץ
═══════════════════════════════════════════
1. לחץ "פענח קובץ"
2. נפתח חלון בחירה בתיקיית הקבצים שלך
3. בחר קובץ .enc
4. המפתח נשלח לשרת לפענוח RSA
5. הקובץ מפוענח מקומית עם Fernet

═══════════════════════════════════════════
 פרויקט KMS | אריאל | כיתה י"ב תשפ"ו
═══════════════════════════════════════════
""")
        ht.config(state=tk.DISABLED)

        tk.Button(main, text="← חזור", width=20, height=2,
                  font=("Arial",12,"bold"), bg="#3b82f6", fg="white",
                  command=self.show_main_panel).pack(pady=12)

    def logout(self):
        if messagebox.askyesno("התנתקות", "האם אתה בטוח שברצונך להתנתק?"):
            self.user_id = None
            self.username = None
            self.user_enc_folder = None
            self.user_dec_folder = None
            self.show_login()


if __name__ == "__main__":
    ClientGUI()

