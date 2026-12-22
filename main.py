import os
import string
import secrets
import tkinter as tk
from tkinter import messagebox, ttk

from database import init_db, get_connection
from auth import hash_password, verify_password
from crypto import derive_key, encrypt, decrypt

session = {"key": None}
AUTO_LOCK_MS = 5 * 60 * 1000  # 5 minutes
MAX_ATTEMPTS = 5
LOCKOUT_SECONDS = 30


# ── Helpers ───────────────────────────────────────────────────────────────────

def _get_admin():
    with get_connection() as conn:
        return conn.execute("SELECT hash, kdf_salt FROM admin WHERE id=1").fetchone()

def _enc(value: str) -> bytes | None:
    return encrypt(value, session["key"]) if value else None

def _dec(data: bytes | None) -> str:
    return decrypt(data, session["key"]) if data else ""

def _password_strength(pw: str) -> tuple[str, str]:
    score = sum([
        len(pw) >= 8,
        len(pw) >= 12,
        any(c.isupper() for c in pw),
        any(c.islower() for c in pw),
        any(c.isdigit() for c in pw),
        any(c in string.punctuation for c in pw),
    ])
    if score <= 2:
        return "Weak", "red"
    if score <= 4:
        return "Medium", "orange"
    return "Strong", "green"

def _generate_password(length=16) -> str:
    alphabet = string.ascii_letters + string.digits + string.punctuation
    while True:
        pw = "".join(secrets.choice(alphabet) for _ in range(length))
        if _password_strength(pw)[0] == "Strong":
            return pw


# ── Screens ───────────────────────────────────────────────────────────────────

def show_setup(root: tk.Tk):
    frame = tk.Frame(root, padx=20, pady=20)
    frame.pack(expand=True)

    tk.Label(frame, text="Create Master Password", font=("Helvetica", 14, "bold")).pack(pady=(0, 10))
    tk.Label(frame, text="Password:").pack(anchor="w")
    pw_var = tk.StringVar()
    tk.Entry(frame, textvariable=pw_var, show="*", width=30).pack()
    tk.Label(frame, text="Confirm:").pack(anchor="w", pady=(6, 0))
    pw2_var = tk.StringVar()
    tk.Entry(frame, textvariable=pw2_var, show="*", width=30).pack()

    def on_create():
        pw, pw2 = pw_var.get(), pw2_var.get()
        if len(pw) < 8:
            messagebox.showerror("Error", "Master password must be at least 8 characters.")
            return
        if pw != pw2:
            messagebox.showerror("Error", "Passwords do not match.")
            return
        salt = os.urandom(16)
        with get_connection() as conn:
            conn.execute(
                "INSERT INTO admin (id, hash, kdf_salt) VALUES (1, ?, ?)",
                (hash_password(pw), salt),
            )
        messagebox.showinfo("Success", "Master password created. Please log in.")
        frame.destroy()
        show_login(root)

    tk.Button(frame, text="Create", command=on_create, width=20).pack(pady=10)


def show_login(root: tk.Tk):
    frame = tk.Frame(root, padx=20, pady=20)
    frame.pack(expand=True)

    attempts = {"count": 0, "locked_until": 0}

    tk.Label(frame, text="Password Vault", font=("Helvetica", 14, "bold")).pack(pady=(0, 10))
    tk.Label(frame, text="Master Password:").pack(anchor="w")
    pw_var = tk.StringVar()
    pw_entry = tk.Entry(frame, textvariable=pw_var, show="*", width=30)
    pw_entry.pack()
    status_var = tk.StringVar()
    tk.Label(frame, textvariable=status_var, fg="red").pack()

    def on_login():
        import time
        now = time.time()
        if now < attempts["locked_until"]:
            remaining = int(attempts["locked_until"] - now)
            status_var.set(f"Too many attempts. Wait {remaining}s.")
            return
        pw = pw_var.get()
        row = _get_admin()
        if not row or not verify_password(row[0], pw):
            attempts["count"] += 1
            left = MAX_ATTEMPTS - attempts["count"]
            if attempts["count"] >= MAX_ATTEMPTS:
                attempts["locked_until"] = time.time() + LOCKOUT_SECONDS
                attempts["count"] = 0
                status_var.set(f"Locked out for {LOCKOUT_SECONDS}s.")
            else:
                status_var.set(f"Invalid password. {left} attempt(s) left.")
            return
        session["key"] = derive_key(pw, row[1])
        root.unbind("<Return>")
        frame.destroy()
        show_vault(root)

    tk.Button(frame, text="Unlock", command=on_login, width=20).pack(pady=10)
    root.bind("<Return>", lambda _: on_login())


def show_vault(root: tk.Tk):
    frame = tk.Frame(root, padx=10, pady=10)
    frame.pack(fill="both", expand=True)

    # ── Auto-lock timer ───────────────────────────────────────────────────────
    auto_lock_id = {"id": None}

    def reset_timer(event=None):
        if auto_lock_id["id"]:
            root.after_cancel(auto_lock_id["id"])
        auto_lock_id["id"] = root.after(AUTO_LOCK_MS, lambda: on_lock())

    root.bind_all("<Motion>", reset_timer)
    root.bind_all("<KeyPress>", reset_timer)
    reset_timer()

    # ── Header ────────────────────────────────────────────────────────────────
    tk.Label(frame, text="Vault", font=("Helvetica", 13, "bold")).pack()

    # ── Search + category filter ──────────────────────────────────────────────
    filter_frame = tk.Frame(frame)
    filter_frame.pack(fill="x", pady=(4, 0))

    search_var = tk.StringVar()
    search_entry = tk.Entry(filter_frame, textvariable=search_var, width=28, fg="grey")
    search_entry.insert(0, "Search...")
    search_entry.pack(side="left", padx=(0, 4))

    def _on_search_focus_in(e):
        if search_entry.get() == "Search...":
            search_entry.delete(0, tk.END)
            search_entry.config(fg="black")

    def _on_search_focus_out(e):
        if not search_entry.get():
            search_entry.insert(0, "Search...")
            search_entry.config(fg="grey")

    search_entry.bind("<FocusIn>", _on_search_focus_in)
    search_entry.bind("<FocusOut>", _on_search_focus_out)

    category_var = tk.StringVar(value="All")
    category_menu = ttk.Combobox(filter_frame, textvariable=category_var, width=14, state="readonly")
    category_menu.pack(side="left")

    # ── Entry list ────────────────────────────────────────────────────────────
    listbox = tk.Listbox(frame, width=50, height=12)
    listbox.pack(pady=6)

    entries_cache = []  # [(id, title, category), ...]

    def refresh():
        listbox.delete(0, tk.END)
        entries_cache.clear()
        with get_connection() as conn:
            rows = conn.execute(
                "SELECT id, title, category FROM entries"
            ).fetchall()

        categories = {"All"}
        all_entries = []
        for row_id, title_blob, cat_blob in rows:
            try:
                title = _dec(title_blob)
            except Exception:
                title = "[corrupted]"
            try:
                category = _dec(cat_blob) if cat_blob else ""
            except Exception:
                category = ""
            categories.add(category or "Uncategorised")
            all_entries.append((row_id, title, category))

        all_entries.sort(key=lambda x: x[1].lower())

        category_menu["values"] = sorted(categories)

        search = "" if search_var.get() == "Search..." else search_var.get().lower()
        selected_cat = category_var.get()

        for row_id, title, category in all_entries:
            cat_label = category or "Uncategorised"
            if search and search not in title.lower():
                continue
            if selected_cat != "All" and cat_label != selected_cat:
                continue
            entries_cache.append((row_id, title, category))
            listbox.insert(tk.END, f"{title}  [{cat_label}]" if category else title)

    search_var.trace_add("write", lambda *_: refresh())
    category_var.trace_add("write", lambda *_: refresh())

    def open_entry_dialog(entry_id=None):
        existing = {}
        if entry_id:
            with get_connection() as conn:
                row = conn.execute(
                    "SELECT title, username, password, notes, category FROM entries WHERE id=?",
                    (entry_id,)
                ).fetchone()
            if row:
                try:
                    existing = {
                        "title":    _dec(row[0]),
                        "username": _dec(row[1]),
                        "password": _dec(row[2]),
                        "notes":    _dec(row[3]),
                        "category": _dec(row[4]) if row[4] else "",
                    }
                except Exception:
                    messagebox.showerror("Error", "This entry is corrupted and cannot be opened.", parent=dlg)
                    dlg.destroy()
                    return

        dlg = tk.Toplevel(root)
        dlg.title("Edit Entry" if entry_id else "New Entry")
        dlg.grab_set()
        dlg.resizable(False, False)

        fields = {}

        for label in ("title", "username", "category", "notes"):
            tk.Label(dlg, text=label.capitalize() + ":").pack(anchor="w", padx=10)
            var = tk.StringVar(value=existing.get(label, ""))
            tk.Entry(dlg, textvariable=var, width=35).pack(padx=10, pady=(0, 4))
            fields[label] = var

        # Password row with Show, Copy, Generate and strength indicator
        tk.Label(dlg, text="Password:").pack(anchor="w", padx=10)
        pw_var = tk.StringVar(value=existing.get("password", ""))
        pw_row = tk.Frame(dlg)
        pw_row.pack(padx=10, pady=(0, 2), fill="x")
        pw_entry = tk.Entry(pw_row, textvariable=pw_var, width=22, show="*")
        pw_entry.pack(side="left")

        def _toggle(e=pw_entry):
            e.config(show="" if e.cget("show") == "*" else "*")

        def _copy():
            dlg.clipboard_clear()
            dlg.clipboard_append(pw_var.get())

        def _generate():
            pw_var.set(_generate_password())
            pw_entry.config(show="")
            _update_strength()

        tk.Button(pw_row, text="Show", command=_toggle, width=5).pack(side="left", padx=(4, 2))
        tk.Button(pw_row, text="Copy", command=_copy, width=5).pack(side="left", padx=(0, 2))
        tk.Button(pw_row, text="Gen", command=_generate, width=4).pack(side="left")

        strength_var = tk.StringVar()
        strength_label = tk.Label(dlg, textvariable=strength_var, font=("Helvetica", 9))
        strength_label.pack(anchor="w", padx=10, pady=(0, 6))

        def _update_strength(*_):
            pw = pw_var.get()
            if pw:
                label, colour = _password_strength(pw)
                strength_var.set(f"Strength: {label}")
                strength_label.config(fg=colour)
            else:
                strength_var.set("")

        pw_var.trace_add("write", _update_strength)
        _update_strength()
        fields["password"] = pw_var

        def save():
            title = fields["title"].get().strip()
            if not title:
                messagebox.showerror("Error", "Title is required.", parent=dlg)
                return
            data = (
                _enc(title),
                _enc(fields["username"].get()),
                _enc(fields["password"].get()),
                _enc(fields["notes"].get()),
                _enc(fields["category"].get()),
            )
            with get_connection() as conn:
                if entry_id:
                    conn.execute(
                        "UPDATE entries SET title=?, username=?, password=?, notes=?, category=? WHERE id=?",
                        (*data, entry_id),
                    )
                else:
                    conn.execute(
                        "INSERT INTO entries (title, username, password, notes, category) VALUES (?,?,?,?,?)",
                        data,
                    )
            dlg.destroy()
            refresh()

        tk.Button(dlg, text="Save", command=save, width=20).pack(pady=8)

    def on_add():
        open_entry_dialog()

    def on_edit(entry_id=None):
        if entry_id is None:
            sel = listbox.curselection()
            if not sel:
                messagebox.showinfo("Info", "Select an entry to edit.")
                return
            entry_id = entries_cache[sel[0]][0]
        open_entry_dialog(entry_id)

    def on_double_click(event):
        sel = listbox.curselection()
        if sel:
            on_edit(entries_cache[sel[0]][0])

    listbox.bind("<Double-Button-1>", on_double_click)

    def on_delete():
        sel = listbox.curselection()
        if not sel:
            return
        entry_id, title, _ = entries_cache[sel[0]]
        if messagebox.askyesno("Delete", f"Delete '{title}'?"):
            with get_connection() as conn:
                conn.execute("DELETE FROM entries WHERE id=?", (entry_id,))
            refresh()

    def on_lock():
        root.unbind_all("<Motion>")
        root.unbind_all("<KeyPress>")
        if auto_lock_id["id"]:
            root.after_cancel(auto_lock_id["id"])
        session["key"] = None
        # close any open entry dialogs before destroying the vault frame
        for widget in root.winfo_children():
            if isinstance(widget, tk.Toplevel):
                widget.destroy()
        frame.destroy()
        show_login(root)

    btn_frame = tk.Frame(frame)
    btn_frame.pack()
    for text, cmd in [("Add", on_add), ("Edit", on_edit), ("Delete", on_delete), ("Lock", on_lock)]:
        tk.Button(btn_frame, text=text, command=cmd, width=8).pack(side="left", padx=3)

    refresh()


# ── Entry point ───────────────────────────────────────────────────────────────

def main():
    init_db()
    root = tk.Tk()
    root.title("Password Vault")
    root.resizable(False, False)

    if _get_admin() is None:
        show_setup(root)
    else:
        show_login(root)

    root.mainloop()


if __name__ == "__main__":
    main()
