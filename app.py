import os
import csv
import io
import time
import uuid
import sqlite3
import smtplib
import hmac
import secrets
import atexit
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from email.mime.base import MIMEBase
from email import encoders
from datetime import datetime, timedelta
from functools import wraps
from flask import (Flask, render_template, request, redirect, url_for,
                   session, jsonify, flash, make_response)
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename
from apscheduler.schedulers.background import BackgroundScheduler
import openpyxl

app = Flask(__name__)

# Clave secreta persistente entre reinicios
_key_file = os.path.join(os.path.dirname(__file__), ".secret_key")
if os.path.exists(_key_file):
    with open(_key_file) as f:
        app.secret_key = f.read().strip()
else:
    _key = secrets.token_hex(32)
    with open(_key_file, "w") as f:
        f.write(_key)
    app.secret_key = _key

DB          = "email_automation.db"
UPLOADS_DIR = os.path.join(os.path.dirname(__file__), "uploads")
ALLOWED_EXT = {"pdf", "png", "jpg", "jpeg", "gif", "doc", "docx", "xls", "xlsx", "txt"}
BASE_URL    = os.environ.get("BASE_URL", "http://localhost:5000").rstrip("/")

os.makedirs(UPLOADS_DIR, exist_ok=True)

# ── DB ──────────────────────────────────────────────────────────────────────

def get_db():
    conn = sqlite3.connect(DB)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    with get_db() as db:
        db.executescript("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password TEXT NOT NULL,
                created_at TEXT DEFAULT (datetime('now'))
            );
            CREATE TABLE IF NOT EXISTS smtp_config (
                id INTEGER PRIMARY KEY,
                user_id INTEGER NOT NULL,
                host TEXT, port INTEGER DEFAULT 587,
                email TEXT, password TEXT,
                use_tls INTEGER DEFAULT 1
            );
            CREATE TABLE IF NOT EXISTS recipients (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                name TEXT NOT NULL, email TEXT NOT NULL,
                active INTEGER DEFAULT 1,
                unsubscribe_token TEXT,
                created_at TEXT DEFAULT (datetime('now'))
            );
            CREATE TABLE IF NOT EXISTS campaigns (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                name TEXT NOT NULL, subject TEXT NOT NULL, body TEXT NOT NULL,
                interval_hours INTEGER DEFAULT 1,
                active INTEGER DEFAULT 0,
                last_sent TEXT, next_send TEXT,
                delay_seconds INTEGER DEFAULT 0,
                scheduled_at TEXT,
                is_oneshot INTEGER DEFAULT 0,
                group_id INTEGER,
                attachment TEXT DEFAULT '',
                created_at TEXT DEFAULT (datetime('now'))
            );
            CREATE TABLE IF NOT EXISTS send_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                campaign_id INTEGER NOT NULL,
                recipient_email TEXT NOT NULL,
                status TEXT NOT NULL, error TEXT,
                sent_at TEXT DEFAULT (datetime('now'))
            );
            CREATE TABLE IF NOT EXISTS templates (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                name TEXT NOT NULL, subject TEXT NOT NULL, body TEXT NOT NULL,
                created_at TEXT DEFAULT (datetime('now'))
            );
            CREATE TABLE IF NOT EXISTS blacklist (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                email TEXT NOT NULL COLLATE NOCASE,
                reason TEXT DEFAULT '',
                created_at TEXT DEFAULT (datetime('now')),
                UNIQUE(user_id, email)
            );
            CREATE TABLE IF NOT EXISTS groups (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                name TEXT NOT NULL,
                created_at TEXT DEFAULT (datetime('now'))
            );
            CREATE TABLE IF NOT EXISTS recipient_groups (
                recipient_id INTEGER NOT NULL,
                group_id INTEGER NOT NULL,
                PRIMARY KEY (recipient_id, group_id)
            );
        """)
        # Migraciones para columnas añadidas tras el deploy inicial
        _add_column(db, "campaigns", "delay_seconds",  "INTEGER DEFAULT 0")
        _add_column(db, "campaigns", "scheduled_at",   "TEXT")
        _add_column(db, "campaigns", "is_oneshot",     "INTEGER DEFAULT 0")
        _add_column(db, "campaigns", "group_id",       "INTEGER")
        _add_column(db, "campaigns", "attachment",     "TEXT DEFAULT ''")
        _add_column(db, "recipients","unsubscribe_token","TEXT")
        # Generar tokens para destinatarios que no los tengan
        db.execute("""
            UPDATE recipients
            SET unsubscribe_token = lower(hex(randomblob(16)))
            WHERE unsubscribe_token IS NULL OR unsubscribe_token = ''
        """)
        db.commit()

def _add_column(db, table, column, definition):
    existing = {r[1] for r in db.execute(f"PRAGMA table_info({table})")}
    if column not in existing:
        db.execute(f"ALTER TABLE {table} ADD COLUMN {column} {definition}")

def verify_password(plain, stored):
    if stored.startswith("pbkdf2:") or stored.startswith("scrypt:"):
        return check_password_hash(stored, plain)
    import hashlib
    return hmac.compare_digest(stored, hashlib.sha256(plain.encode()).hexdigest())

def allowed_file(filename):
    return "." in filename and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXT

# ── CSRF ─────────────────────────────────────────────────────────────────────

def generate_csrf_token():
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_hex(16)
    return session["csrf_token"]

app.jinja_env.globals["csrf_token"] = generate_csrf_token

def csrf_protect(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if request.method == "POST":
            token = session.get("csrf_token")
            form_token = (request.form.get("csrf_token") or
                          request.headers.get("X-CSRF-Token", ""))
            if not token or not hmac.compare_digest(token, form_token):
                return "CSRF token inválido", 403
        return f(*args, **kwargs)
    return decorated

# ── AUTH ─────────────────────────────────────────────────────────────────────

def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if "user_id" not in session:
            return redirect(url_for("login"))
        return f(*args, **kwargs)
    return decorated

@app.route("/register", methods=["GET", "POST"])
@csrf_protect
def register():
    if request.method == "POST":
        username = request.form["username"].strip()
        password = request.form["password"]
        with get_db() as db:
            try:
                db.execute("INSERT INTO users (username, password) VALUES (?,?)",
                           (username, generate_password_hash(password)))
                db.commit()
                flash("Cuenta creada. Inicia sesión.", "success")
                return redirect(url_for("login"))
            except sqlite3.IntegrityError:
                flash("Ese usuario ya existe.", "error")
    return render_template("register.html")

@app.route("/login", methods=["GET", "POST"])
@csrf_protect
def login():
    if request.method == "POST":
        username = request.form["username"].strip()
        password = request.form["password"]
        with get_db() as db:
            user = db.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
        if user and verify_password(password, user["password"]):
            if not (user["password"].startswith("pbkdf2:") or
                    user["password"].startswith("scrypt:")):
                with get_db() as db:
                    db.execute("UPDATE users SET password=? WHERE id=?",
                               (generate_password_hash(password), user["id"]))
                    db.commit()
            session["user_id"]  = user["id"]
            session["username"] = user["username"]
            return redirect(url_for("dashboard"))
        flash("Credenciales incorrectas.", "error")
    return render_template("login.html")

@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))

# ── DASHBOARD ────────────────────────────────────────────────────────────────

@app.route("/")
@login_required
def dashboard():
    uid = session["user_id"]
    with get_db() as db:
        campaigns  = db.execute(
            "SELECT * FROM campaigns WHERE user_id=? ORDER BY created_at DESC", (uid,)
        ).fetchall()
        recipients = db.execute(
            "SELECT * FROM recipients WHERE user_id=? ORDER BY created_at DESC", (uid,)
        ).fetchall()
        logs = db.execute("""
            SELECT l.*, c.name as campaign_name FROM send_log l
            JOIN campaigns c ON c.id=l.campaign_id
            WHERE c.user_id=? ORDER BY l.sent_at DESC LIMIT 100
        """, (uid,)).fetchall()
        smtp       = db.execute("SELECT * FROM smtp_config WHERE user_id=?", (uid,)).fetchone()
        templates  = db.execute(
            "SELECT * FROM templates WHERE user_id=? ORDER BY name", (uid,)
        ).fetchall()
        blacklist  = db.execute(
            "SELECT * FROM blacklist WHERE user_id=? ORDER BY created_at DESC", (uid,)
        ).fetchall()
        groups     = db.execute(
            "SELECT * FROM groups WHERE user_id=? ORDER BY name", (uid,)
        ).fetchall()
        # Recipient → groups mapping
        rg_rows = db.execute("""
            SELECT rg.recipient_id, rg.group_id, g.name as group_name
            FROM recipient_groups rg
            JOIN groups g ON g.id=rg.group_id
            WHERE g.user_id=?
        """, (uid,)).fetchall()
        recipient_groups = {}
        for row in rg_rows:
            recipient_groups.setdefault(row["recipient_id"], []).append(
                {"id": row["group_id"], "name": row["group_name"]})
        # Stats globales
        total_sent  = db.execute("""
            SELECT COUNT(*) as n FROM send_log l
            JOIN campaigns c ON c.id=l.campaign_id
            WHERE c.user_id=? AND l.status='ok'
        """, (uid,)).fetchone()["n"]
        total_error = db.execute("""
            SELECT COUNT(*) as n FROM send_log l
            JOIN campaigns c ON c.id=l.campaign_id
            WHERE c.user_id=? AND l.status='error'
        """, (uid,)).fetchone()["n"]
        # Stats por campaña
        stats_rows = db.execute("""
            SELECT l.campaign_id,
                   SUM(CASE WHEN l.status='ok'    THEN 1 ELSE 0 END) as ok,
                   SUM(CASE WHEN l.status='error' THEN 1 ELSE 0 END) as err
            FROM send_log l
            JOIN campaigns c ON c.id=l.campaign_id
            WHERE c.user_id=? GROUP BY l.campaign_id
        """, (uid,)).fetchall()
        campaign_stats = {r["campaign_id"]: {"ok": r["ok"], "err": r["err"]}
                          for r in stats_rows}
        # Destinatarios activos por campaña (según grupo o todos)
        all_active = db.execute(
            "SELECT COUNT(*) as n FROM recipients WHERE user_id=? AND active=1", (uid,)
        ).fetchone()["n"]
        group_counts = {}
        for g in groups:
            cnt = db.execute("""
                SELECT COUNT(*) as n FROM recipients r
                JOIN recipient_groups rg ON rg.recipient_id=r.id
                WHERE r.user_id=? AND r.active=1 AND rg.group_id=?
            """, (uid, g["id"])).fetchone()["n"]
            group_counts[g["id"]] = cnt

    return render_template("dashboard.html",
        campaigns=campaigns, recipients=recipients, logs=logs,
        smtp=smtp, templates=templates, blacklist=blacklist,
        groups=groups, recipient_groups=recipient_groups,
        total_sent=total_sent, total_error=total_error,
        campaign_stats=campaign_stats,
        all_active=all_active, group_counts=group_counts)

# ── SMTP ─────────────────────────────────────────────────────────────────────

@app.route("/smtp", methods=["POST"])
@login_required
@csrf_protect
def save_smtp():
    uid  = session["user_id"]
    data = (request.form["host"], int(request.form["port"]),
            request.form["email"], request.form["password"],
            1 if request.form.get("use_tls") else 0, uid)
    with get_db() as db:
        if db.execute("SELECT id FROM smtp_config WHERE user_id=?", (uid,)).fetchone():
            db.execute("UPDATE smtp_config SET host=?,port=?,email=?,password=?,use_tls=? WHERE user_id=?", data)
        else:
            db.execute("INSERT INTO smtp_config (host,port,email,password,use_tls,user_id) VALUES (?,?,?,?,?,?)", data)
        db.commit()
    flash("Configuración SMTP guardada.", "success")
    return redirect(url_for("dashboard"))

@app.route("/smtp/test", methods=["POST"])
@login_required
@csrf_protect
def test_smtp():
    uid = session["user_id"]
    with get_db() as db:
        cfg = db.execute("SELECT * FROM smtp_config WHERE user_id=?", (uid,)).fetchone()
    if not cfg:
        return jsonify({"ok": False, "msg": "No hay configuración SMTP guardada."})
    try:
        send_email(cfg, cfg["email"], "Test — Email Automation", "Conexión SMTP funcionando ✓")
        return jsonify({"ok": True, "msg": "Email de prueba enviado correctamente."})
    except Exception as e:
        return jsonify({"ok": False, "msg": str(e)})

# ── RECIPIENTS ───────────────────────────────────────────────────────────────

@app.route("/recipients/add", methods=["POST"])
@login_required
@csrf_protect
def add_recipient():
    uid   = session["user_id"]
    name  = request.form["name"].strip()
    email = request.form["email"].strip()
    token = secrets.token_hex(16)
    with get_db() as db:
        db.execute("INSERT INTO recipients (user_id,name,email,unsubscribe_token) VALUES (?,?,?,?)",
                   (uid, name, email, token))
        db.commit()
    flash(f"Destinatario {name} añadido.", "success")
    return redirect(url_for("dashboard"))

@app.route("/recipients/<int:rid>/toggle", methods=["POST"])
@login_required
@csrf_protect
def toggle_recipient(rid):
    uid = session["user_id"]
    with get_db() as db:
        db.execute("UPDATE recipients SET active=1-active WHERE id=? AND user_id=?", (rid, uid))
        db.commit()
    return redirect(url_for("dashboard"))

@app.route("/recipients/<int:rid>/update", methods=["POST"])
@login_required
@csrf_protect
def update_recipient(rid):
    uid   = session["user_id"]
    name  = request.form["name"].strip()
    email = request.form["email"].strip()
    with get_db() as db:
        db.execute("UPDATE recipients SET name=?,email=? WHERE id=? AND user_id=?",
                   (name, email, rid, uid))
        db.commit()
    flash("Destinatario actualizado.", "success")
    return redirect(url_for("dashboard"))

@app.route("/recipients/<int:rid>/delete", methods=["POST"])
@login_required
@csrf_protect
def delete_recipient(rid):
    uid = session["user_id"]
    with get_db() as db:
        db.execute("DELETE FROM recipients WHERE id=? AND user_id=?", (rid, uid))
        db.execute("DELETE FROM recipient_groups WHERE recipient_id=?", (rid,))
        db.commit()
    flash("Destinatario eliminado.", "success")
    return redirect(url_for("dashboard"))

@app.route("/recipients/upload", methods=["POST"])
@login_required
@csrf_protect
def upload_recipients():
    uid  = session["user_id"]
    file = request.files.get("file")
    if not file or file.filename == "":
        flash("No se seleccionó ningún archivo.", "error")
        return redirect(url_for("dashboard"))
    fname = file.filename.lower()
    rows  = []
    try:
        if fname.endswith(".csv"):
            content = file.read().decode("utf-8-sig")
            rows    = [dict(r) for r in csv.DictReader(io.StringIO(content))]
        elif fname.endswith(".xlsx"):
            wb = openpyxl.load_workbook(file, read_only=True, data_only=True)
            ws = wb.active
            headers = None
            for row in ws.iter_rows(values_only=True):
                if headers is None:
                    headers = [str(c).strip().lower() if c is not None else "" for c in row]
                else:
                    rows.append(dict(zip(headers, row)))
            wb.close()
        else:
            flash("Formato no soportado. Usa .csv o .xlsx.", "error")
            return redirect(url_for("dashboard"))
    except Exception as e:
        flash(f"Error al leer el archivo: {e}", "error")
        return redirect(url_for("dashboard"))

    NAME_KEYS  = {"name", "nombre", "nombres", "names"}
    EMAIL_KEYS = {"email", "correo", "mail", "emails", "correos"}
    added, skipped = 0, 0
    with get_db() as db:
        for row in rows:
            norm  = {str(k).strip().lower(): v for k, v in row.items() if k}
            name  = next((str(v).strip() for k, v in norm.items() if k in NAME_KEYS  and v), None)
            email = next((str(v).strip() for k, v in norm.items() if k in EMAIL_KEYS and v), None)
            if not name or not email or "@" not in email:
                skipped += 1
                continue
            try:
                db.execute("INSERT INTO recipients (user_id,name,email,unsubscribe_token) VALUES (?,?,?,?)",
                           (uid, name, email, secrets.token_hex(16)))
                added += 1
            except Exception:
                skipped += 1
        db.commit()
    msg = f"Importados {added} destinatarios."
    if skipped:
        msg += f" Omitidos: {skipped}."
    flash(msg, "success" if added else "error")
    return redirect(url_for("dashboard"))

# ── GRUPOS ───────────────────────────────────────────────────────────────────

@app.route("/groups/add", methods=["POST"])
@login_required
@csrf_protect
def add_group():
    uid  = session["user_id"]
    name = request.form["name"].strip()
    with get_db() as db:
        db.execute("INSERT INTO groups (user_id, name) VALUES (?,?)", (uid, name))
        db.commit()
    flash(f"Grupo '{name}' creado.", "success")
    return redirect(url_for("dashboard"))

@app.route("/groups/<int:gid>/delete", methods=["POST"])
@login_required
@csrf_protect
def delete_group(gid):
    uid = session["user_id"]
    with get_db() as db:
        db.execute("DELETE FROM groups WHERE id=? AND user_id=?", (gid, uid))
        db.execute("DELETE FROM recipient_groups WHERE group_id=?", (gid,))
        db.commit()
    flash("Grupo eliminado.", "success")
    return redirect(url_for("dashboard"))

@app.route("/groups/<int:gid>/recipients/<int:rid>/toggle", methods=["POST"])
@login_required
@csrf_protect
def toggle_recipient_group(gid, rid):
    uid = session["user_id"]
    with get_db() as db:
        owns_group = db.execute("SELECT id FROM groups WHERE id=? AND user_id=?", (gid, uid)).fetchone()
        owns_recip = db.execute("SELECT id FROM recipients WHERE id=? AND user_id=?", (rid, uid)).fetchone()
        if not owns_group or not owns_recip:
            return "No autorizado", 403
        exists = db.execute("SELECT 1 FROM recipient_groups WHERE recipient_id=? AND group_id=?",
                            (rid, gid)).fetchone()
        if exists:
            db.execute("DELETE FROM recipient_groups WHERE recipient_id=? AND group_id=?", (rid, gid))
        else:
            db.execute("INSERT INTO recipient_groups (recipient_id, group_id) VALUES (?,?)", (rid, gid))
        db.commit()
    return redirect(url_for("dashboard"))

# ── PLANTILLAS ────────────────────────────────────────────────────────────────

@app.route("/templates/add", methods=["POST"])
@login_required
@csrf_protect
def add_template():
    uid     = session["user_id"]
    name    = request.form["name"].strip()
    subject = request.form["subject"].strip()
    body    = request.form["body"].strip()
    with get_db() as db:
        db.execute("INSERT INTO templates (user_id,name,subject,body) VALUES (?,?,?,?)",
                   (uid, name, subject, body))
        db.commit()
    flash(f"Plantilla '{name}' guardada.", "success")
    return redirect(url_for("dashboard"))

@app.route("/templates/<int:tid>/delete", methods=["POST"])
@login_required
@csrf_protect
def delete_template(tid):
    uid = session["user_id"]
    with get_db() as db:
        db.execute("DELETE FROM templates WHERE id=? AND user_id=?", (tid, uid))
        db.commit()
    flash("Plantilla eliminada.", "success")
    return redirect(url_for("dashboard"))

@app.route("/templates/<int:tid>/get")
@login_required
def get_template(tid):
    uid = session["user_id"]
    with get_db() as db:
        t = db.execute("SELECT * FROM templates WHERE id=? AND user_id=?", (tid, uid)).fetchone()
    if not t:
        return jsonify({"ok": False})
    return jsonify({"ok": True, "subject": t["subject"], "body": t["body"]})

# ── BLACKLIST ─────────────────────────────────────────────────────────────────

@app.route("/blacklist/add", methods=["POST"])
@login_required
@csrf_protect
def add_blacklist():
    uid    = session["user_id"]
    email  = request.form["email"].strip()
    reason = request.form.get("reason", "").strip()
    with get_db() as db:
        try:
            db.execute("INSERT INTO blacklist (user_id,email,reason) VALUES (?,?,?)",
                       (uid, email, reason))
            db.commit()
            flash(f"{email} añadido a la blacklist.", "success")
        except sqlite3.IntegrityError:
            flash("Ese email ya está en la blacklist.", "error")
    return redirect(url_for("dashboard"))

@app.route("/blacklist/<int:bid>/delete", methods=["POST"])
@login_required
@csrf_protect
def delete_blacklist(bid):
    uid = session["user_id"]
    with get_db() as db:
        db.execute("DELETE FROM blacklist WHERE id=? AND user_id=?", (bid, uid))
        db.commit()
    flash("Email eliminado de la blacklist.", "success")
    return redirect(url_for("dashboard"))

# ── CAMPAIGNS ────────────────────────────────────────────────────────────────

@app.route("/campaigns/add", methods=["POST"])
@login_required
@csrf_protect
def add_campaign():
    uid        = session["user_id"]
    name       = request.form["name"].strip()
    subject    = request.form["subject"].strip()
    body       = request.form["body"].strip()
    hours      = int(request.form.get("interval_hours", 1))
    delay      = int(request.form.get("delay_seconds", 0))
    group_id   = request.form.get("group_id") or None
    is_oneshot = 1 if request.form.get("is_oneshot") else 0
    scheduled_at = request.form.get("scheduled_at", "").strip() or None

    attachment = ""
    file = request.files.get("attachment")
    if file and file.filename and allowed_file(file.filename):
        fname = secrets.token_hex(8) + "_" + secure_filename(file.filename)
        file.save(os.path.join(UPLOADS_DIR, fname))
        attachment = fname

    with get_db() as db:
        db.execute("""
            INSERT INTO campaigns
                (user_id, name, subject, body, interval_hours, delay_seconds,
                 group_id, is_oneshot, scheduled_at, attachment)
            VALUES (?,?,?,?,?,?,?,?,?,?)
        """, (uid, name, subject, body, hours, delay,
              group_id, is_oneshot, scheduled_at, attachment))
        db.commit()
    flash(f"Campaña '{name}' creada.", "success")
    return redirect(url_for("dashboard"))

@app.route("/campaigns/<int:cid>/toggle", methods=["POST"])
@login_required
@csrf_protect
def toggle_campaign(cid):
    uid = session["user_id"]
    with get_db() as db:
        camp = db.execute("SELECT * FROM campaigns WHERE id=? AND user_id=?", (cid, uid)).fetchone()
        if camp:
            new_active = 1 - camp["active"]
            if new_active:
                if camp["scheduled_at"]:
                    next_send = camp["scheduled_at"]
                else:
                    next_send = datetime.now().isoformat()
            else:
                next_send = None
            db.execute("UPDATE campaigns SET active=?,next_send=? WHERE id=?",
                       (new_active, next_send, cid))
            db.commit()
    return redirect(url_for("dashboard"))

@app.route("/campaigns/<int:cid>/delete", methods=["POST"])
@login_required
@csrf_protect
def delete_campaign(cid):
    uid = session["user_id"]
    with get_db() as db:
        camp = db.execute("SELECT attachment FROM campaigns WHERE id=? AND user_id=?", (cid, uid)).fetchone()
        if camp and camp["attachment"]:
            try:
                os.remove(os.path.join(UPLOADS_DIR, camp["attachment"]))
            except OSError:
                pass
        db.execute("DELETE FROM campaigns WHERE id=? AND user_id=?", (cid, uid))
        db.commit()
    flash("Campaña eliminada.", "success")
    return redirect(url_for("dashboard"))

@app.route("/campaigns/<int:cid>/duplicate", methods=["POST"])
@login_required
@csrf_protect
def duplicate_campaign(cid):
    uid = session["user_id"]
    with get_db() as db:
        camp = db.execute("SELECT * FROM campaigns WHERE id=? AND user_id=?", (cid, uid)).fetchone()
        if camp:
            db.execute("""
                INSERT INTO campaigns
                    (user_id, name, subject, body, interval_hours, delay_seconds,
                     group_id, is_oneshot, scheduled_at, attachment)
                VALUES (?,?,?,?,?,?,?,?,?,?)
            """, (uid, "Copia de " + camp["name"], camp["subject"], camp["body"],
                  camp["interval_hours"], camp["delay_seconds"],
                  camp["group_id"], camp["is_oneshot"], camp["scheduled_at"],
                  camp["attachment"]))
            db.commit()
    flash("Campaña duplicada.", "success")
    return redirect(url_for("dashboard"))

@app.route("/campaigns/<int:cid>/send_now", methods=["POST"])
@login_required
@csrf_protect
def send_now(cid):
    uid    = session["user_id"]
    result = run_campaign(cid, uid)
    return jsonify(result)

@app.route("/campaigns/<int:cid>/get")
@login_required
def get_campaign(cid):
    uid = session["user_id"]
    with get_db() as db:
        c = db.execute("SELECT * FROM campaigns WHERE id=? AND user_id=?", (cid, uid)).fetchone()
    if not c:
        return jsonify({"ok": False})
    return jsonify({"ok": True, "id": c["id"], "name": c["name"],
                    "subject": c["subject"], "body": c["body"],
                    "interval_hours": c["interval_hours"],
                    "delay_seconds": c["delay_seconds"],
                    "group_id": c["group_id"],
                    "is_oneshot": c["is_oneshot"],
                    "scheduled_at": c["scheduled_at"] or "",
                    "attachment": c["attachment"] or ""})

@app.route("/campaigns/<int:cid>/update", methods=["POST"])
@login_required
@csrf_protect
def update_campaign(cid):
    uid        = session["user_id"]
    name       = request.form["name"].strip()
    subject    = request.form["subject"].strip()
    body       = request.form["body"].strip()
    hours      = int(request.form.get("interval_hours", 1))
    delay      = int(request.form.get("delay_seconds", 0))
    group_id   = request.form.get("group_id") or None
    is_oneshot = 1 if request.form.get("is_oneshot") else 0
    scheduled_at = request.form.get("scheduled_at", "").strip() or None

    with get_db() as db:
        camp = db.execute("SELECT attachment FROM campaigns WHERE id=? AND user_id=?",
                          (cid, uid)).fetchone()
        attachment = camp["attachment"] if camp else ""

        file = request.files.get("attachment")
        if file and file.filename and allowed_file(file.filename):
            if attachment:
                try:
                    os.remove(os.path.join(UPLOADS_DIR, attachment))
                except OSError:
                    pass
            fname = secrets.token_hex(8) + "_" + secure_filename(file.filename)
            file.save(os.path.join(UPLOADS_DIR, fname))
            attachment = fname

        if request.form.get("remove_attachment") and attachment:
            try:
                os.remove(os.path.join(UPLOADS_DIR, attachment))
            except OSError:
                pass
            attachment = ""

        db.execute("""
            UPDATE campaigns
            SET name=?,subject=?,body=?,interval_hours=?,delay_seconds=?,
                group_id=?,is_oneshot=?,scheduled_at=?,attachment=?
            WHERE id=? AND user_id=?
        """, (name, subject, body, hours, delay,
              group_id, is_oneshot, scheduled_at, attachment, cid, uid))
        db.commit()
    flash(f"Campaña '{name}' actualizada.", "success")
    return redirect(url_for("dashboard"))

@app.route("/campaigns/<int:cid>/preview")
@login_required
def preview_campaign(cid):
    uid = session["user_id"]
    with get_db() as db:
        camp   = db.execute("SELECT * FROM campaigns WHERE id=? AND user_id=?", (cid, uid)).fetchone()
        sample = db.execute("SELECT * FROM recipients WHERE user_id=? AND active=1 LIMIT 1", (uid,)).fetchone()
    if not camp:
        return jsonify({"ok": False, "msg": "Campaña no encontrada"})
    nombre = sample["name"]  if sample else "Nombre Ejemplo"
    email  = sample["email"] if sample else "ejemplo@correo.com"
    token  = sample["unsubscribe_token"] if sample else "TOKEN"
    unsub  = f"{BASE_URL}/unsubscribe/{token}"
    subject = camp["subject"].replace("{{nombre}}", nombre).replace("{{email}}", email).replace("{{baja}}", unsub)
    body    = camp["body"].replace("{{nombre}}", nombre).replace("{{email}}", email).replace("{{baja}}", unsub)
    return jsonify({"ok": True, "subject": subject, "body": body,
                    "recipient": nombre, "attachment": camp["attachment"] or ""})

# ── UNSUBSCRIBE ───────────────────────────────────────────────────────────────

@app.route("/unsubscribe/<token>")
def unsubscribe(token):
    with get_db() as db:
        r = db.execute("SELECT * FROM recipients WHERE unsubscribe_token=?", (token,)).fetchone()
        if r:
            db.execute("UPDATE recipients SET active=0 WHERE unsubscribe_token=?", (token,))
            db.commit()
            return render_template("unsubscribe.html", email=r["email"], success=True)
    return render_template("unsubscribe.html", email="", success=False)

# ── LOG ───────────────────────────────────────────────────────────────────────

@app.route("/log/export")
@login_required
def export_log():
    uid = session["user_id"]
    with get_db() as db:
        logs = db.execute("""
            SELECT l.sent_at, c.name as campaign_name, l.recipient_email,
                   l.status, COALESCE(l.error,'') as error
            FROM send_log l
            JOIN campaigns c ON c.id=l.campaign_id
            WHERE c.user_id=? ORDER BY l.sent_at DESC
        """, (uid,)).fetchall()
    out = io.StringIO()
    w   = csv.writer(out)
    w.writerow(["Fecha", "Campaña", "Email", "Estado", "Error"])
    for l in logs:
        w.writerow([l["sent_at"], l["campaign_name"], l["recipient_email"],
                    l["status"], l["error"]])
    resp = make_response(out.getvalue())
    resp.headers["Content-Type"]        = "text/csv; charset=utf-8"
    resp.headers["Content-Disposition"] = "attachment; filename=log_envios.csv"
    return resp

# ── EMAIL SENDING ────────────────────────────────────────────────────────────

def send_email(cfg, to_email, subject, body, attachment_path=None):
    msg = MIMEMultipart("mixed")
    msg["From"]    = cfg["email"]
    msg["To"]      = to_email
    msg["Subject"] = subject
    msg.attach(MIMEText(body, "plain", "utf-8"))
    if attachment_path and os.path.isfile(attachment_path):
        with open(attachment_path, "rb") as f:
            part = MIMEBase("application", "octet-stream")
            part.set_payload(f.read())
        encoders.encode_base64(part)
        fname = os.path.basename(attachment_path)
        # Strip the random prefix (16 hex chars + underscore)
        display_name = fname[17:] if len(fname) > 17 else fname
        part.add_header("Content-Disposition", f'attachment; filename="{display_name}"')
        msg.attach(part)
    if cfg["use_tls"]:
        server = smtplib.SMTP(cfg["host"], cfg["port"])
        server.starttls()
    else:
        server = smtplib.SMTP_SSL(cfg["host"], cfg["port"])
    server.login(cfg["email"], cfg["password"])
    server.sendmail(cfg["email"], to_email, msg.as_string())
    server.quit()

def run_campaign(campaign_id, user_id=None):
    with get_db() as db:
        if user_id:
            camp = db.execute("SELECT * FROM campaigns WHERE id=? AND user_id=?",
                              (campaign_id, user_id)).fetchone()
        else:
            camp = db.execute("SELECT * FROM campaigns WHERE id=?",
                              (campaign_id,)).fetchone()
        if not camp:
            return {"ok": False, "msg": "Campaña no encontrada"}

        cfg = db.execute("SELECT * FROM smtp_config WHERE user_id=?",
                         (camp["user_id"],)).fetchone()
        if not cfg:
            return {"ok": False, "msg": "Sin configuración SMTP"}

        # Filtrar destinatarios por grupo si la campaña tiene uno asignado
        if camp["group_id"]:
            recipients = db.execute("""
                SELECT r.* FROM recipients r
                JOIN recipient_groups rg ON rg.recipient_id=r.id
                WHERE r.user_id=? AND r.active=1 AND rg.group_id=?
            """, (camp["user_id"], camp["group_id"])).fetchall()
        else:
            recipients = db.execute(
                "SELECT * FROM recipients WHERE user_id=? AND active=1",
                (camp["user_id"],)
            ).fetchall()

        # Eliminar emails en blacklist
        blacklisted = {r["email"].lower() for r in db.execute(
            "SELECT email FROM blacklist WHERE user_id=?", (camp["user_id"],)
        ).fetchall()}
        recipients = [r for r in recipients if r["email"].lower() not in blacklisted]

        if not recipients:
            return {"ok": False, "msg": "Sin destinatarios activos (o todos en blacklist)"}

        attachment_path = None
        if camp["attachment"]:
            attachment_path = os.path.join(UPLOADS_DIR, camp["attachment"])

        delay = int(camp["delay_seconds"] or 0)
        sent, errors = 0, 0

        for i, r in enumerate(recipients):
            if i > 0 and delay > 0:
                time.sleep(delay)
            try:
                token  = r["unsubscribe_token"] or ""
                unsub  = f"{BASE_URL}/unsubscribe/{token}" if token else ""
                subject = (camp["subject"]
                           .replace("{{nombre}}", r["name"])
                           .replace("{{email}}", r["email"])
                           .replace("{{baja}}", unsub))
                body    = (camp["body"]
                           .replace("{{nombre}}", r["name"])
                           .replace("{{email}}", r["email"])
                           .replace("{{baja}}", unsub))
                send_email(cfg, r["email"], subject, body, attachment_path)
                db.execute("INSERT INTO send_log (campaign_id,recipient_email,status) VALUES (?,?,?)",
                           (camp["id"], r["email"], "ok"))
                sent += 1
            except Exception as e:
                db.execute("INSERT INTO send_log (campaign_id,recipient_email,status,error) VALUES (?,?,?,?)",
                           (camp["id"], r["email"], "error", str(e)))
                errors += 1

        now = datetime.now().isoformat()
        db.execute("UPDATE campaigns SET last_sent=? WHERE id=?", (now, camp["id"]))
        db.commit()

        # Notificación al admin si todos los envíos fallaron
        if sent == 0 and errors > 0:
            try:
                send_email(cfg, cfg["email"],
                           f"[TAME] Campaña '{camp['name']}' falló completamente",
                           f"La campaña '{camp['name']}' intentó enviar {errors} emails y todos fallaron.\n"
                           f"Revisa la configuración SMTP o los destinatarios.")
            except Exception:
                pass

        return {"ok": True, "sent": sent, "errors": errors}

# ── SCHEDULER ───────────────────────────────────────────────────────────────

def scheduler_job():
    now = datetime.now()
    with get_db() as db:
        campaigns = db.execute("SELECT * FROM campaigns WHERE active=1").fetchall()
    for camp in campaigns:
        if not camp["next_send"]:
            continue
        next_dt = datetime.fromisoformat(camp["next_send"])
        if now < next_dt:
            continue
        run_campaign(camp["id"])
        with get_db() as db:
            if camp["is_oneshot"]:
                # Campaña puntual: desactivar tras el envío
                db.execute("UPDATE campaigns SET active=0,next_send=NULL WHERE id=?",
                           (camp["id"],))
            else:
                next_run = (now + timedelta(hours=camp["interval_hours"])).isoformat()
                db.execute("UPDATE campaigns SET next_send=? WHERE id=?",
                           (next_run, camp["id"]))
            db.commit()

# ── INIT ─────────────────────────────────────────────────────────────────────

init_db()

scheduler = BackgroundScheduler()
scheduler.add_job(scheduler_job, "interval", minutes=1)
scheduler.start()
atexit.register(lambda: scheduler.shutdown())

# ── MAIN ─────────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    app.run(debug=True, use_reloader=False)
