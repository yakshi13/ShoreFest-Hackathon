import os
import sqlite3
from io import BytesIO
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr
from detector.forensics import inspect_headers, inspect_domains, geolocate_public_ips
from html.parser import HTMLParser
from functools import wraps
from flask import Flask, render_template, request, redirect, url_for, session, flash, send_file
from werkzeug.security import generate_password_hash, check_password_hash
from detector.threat_analyzer import analyze_email

MAX_EMAIL_FILE_SIZE = 2 * 1024 * 1024  # 2 MB

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "change-this-secret-before-public-deployment")
DB_PATH = os.environ.get("DATABASE_PATH") or os.path.join(os.path.dirname(os.path.abspath(__file__)), "mailshield.db")
if not os.path.isabs(DB_PATH):
    DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), DB_PATH)
app.config["MAX_CONTENT_LENGTH"] = MAX_EMAIL_FILE_SIZE + 128 * 1024


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    with get_db() as db:
        db.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL
            )
        """)
        db.execute("""
            CREATE TABLE IF NOT EXISTS analyses (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                subject TEXT,
                risk_score INTEGER,
                level TEXT,
                findings TEXT,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY(user_id) REFERENCES users(id)
            )
        """)



class HTMLTextExtractor(HTMLParser):
    def __init__(self):
        super().__init__()
        self.parts = []

    def handle_data(self, data):
        self.parts.append(data)

    def get_text(self):
        return " ".join(self.parts)


def extract_eml(uploaded_file):
    """Parse an .eml file safely; inspect message text and headers, not attachments."""
    raw = uploaded_file.read(MAX_EMAIL_FILE_SIZE + 1)
    if len(raw) > MAX_EMAIL_FILE_SIZE:
        raise ValueError("Email file is too large. Maximum allowed size is 2 MB.")

    message = BytesParser(policy=policy.default).parsebytes(raw)
    subject = str(message.get("subject", "")).strip()
    body_parts = []

    parts = message.walk() if message.is_multipart() else [message]
    for part in parts:
        if part.is_multipart() or part.get_content_disposition() == "attachment":
            continue
        content_type = part.get_content_type()
        if content_type not in ("text/plain", "text/html"):
            continue
        try:
            content = part.get_content()
        except (LookupError, UnicodeDecodeError, AttributeError):
            payload = part.get_payload(decode=True) or b""
            content = payload.decode(part.get_content_charset() or "utf-8", errors="replace")
        if content_type == "text/html":
            parser = HTMLTextExtractor()
            parser.feed(content)
            content = parser.get_text()
        if content.strip():
            body_parts.append(content.strip())

    body = "\n\n".join(body_parts)
    if not subject and not body:
        raise ValueError("This .eml file does not contain readable subject or message text.")

    forensic = inspect_headers(message)
    return subject, body, forensic


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if "user_id" not in session:
            return redirect(url_for("login"))
        return view(*args, **kwargs)
    return wrapped


@app.route("/")
def home():
    if "user_id" in session:
        return redirect(url_for("dashboard"))
    return redirect(url_for("login"))


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        if len(username) < 3:
            flash("Username must contain at least 3 characters.")
            return render_template("register.html")

        if len(password) < 8:
            flash("Password must contain at least 8 characters.")
            return render_template("register.html")

        try:
            with get_db() as db:
                db.execute(
                    "INSERT INTO users (username, password_hash) VALUES (?, ?)",
                    (username, generate_password_hash(password))
                )

            # Registration does not create a login session.
            session.clear()
            return render_template("register_success.html", username=username)

        except sqlite3.IntegrityError:
            flash("This username is already registered. Please choose another.")

    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        with get_db() as db:
            user = db.execute(
                "SELECT id, username, password_hash FROM users WHERE username = ?",
                (username,)
            ).fetchone()

        if user and check_password_hash(user["password_hash"], password):
            session.clear()
            session["user_id"] = user["id"]
            session["username"] = user["username"]
            return redirect(url_for("dashboard"))

        flash("Incorrect username or password. Check your details and try again.")

    return render_template("login.html")


@app.route("/logout")
def logout():
    session.clear()
    flash("You have been logged out successfully.")
    return redirect(url_for("login"))


@app.route("/dashboard", methods=["GET", "POST"])
@login_required
def dashboard():
    result = None

    if request.method == "POST":
        subject = request.form.get("subject", "").strip()
        email_text = request.form.get("email_text", "").strip()
        uploaded_file = request.files.get("email_file")
        forensic = None

        try:
            if uploaded_file and uploaded_file.filename:
                if not uploaded_file.filename.lower().endswith(".eml"):
                    raise ValueError("Please upload an .eml email file. Other formats are not supported yet.")
                subject, email_text, forensic = extract_eml(uploaded_file)
            elif not email_text:
                raise ValueError("Please upload an .eml file or paste email content before analyzing.")

            result = analyze_email(subject, email_text, forensic)
            result["forensic"] = forensic
            result["geo_locations"] = geolocate_public_ips((forensic or {}).get("ips", [])) if forensic else []
            result["domain_checks"] = inspect_domains(result["urls"], (forensic or {}).get("from_domain", ""))
            with get_db() as db:
                cursor = db.execute(
                    """INSERT INTO analyses
                    (user_id, subject, risk_score, level, findings)
                    VALUES (?, ?, ?, ?, ?)""",
                    (
                        session["user_id"],
                        subject,
                        result["score"],
                        result["level"],
                        " | ".join(result["findings"])
                    )
                )
                result["analysis_id"] = cursor.lastrowid
        except ValueError as error:
            flash(str(error))

    with get_db() as db:
        history = db.execute(
            """SELECT * FROM analyses
            WHERE user_id = ?
            ORDER BY created_at DESC LIMIT 10""",
            (session["user_id"],)
        ).fetchall()

    return render_template("dashboard.html", result=result, history=history)


@app.route("/report/<int:analysis_id>")
@login_required
def report(analysis_id):
    with get_db() as db:
        item = db.execute(
            "SELECT * FROM analyses WHERE id = ? AND user_id = ?",
            (analysis_id, session["user_id"])
        ).fetchone()

    if not item:
        flash("Report not found.")
        return redirect(url_for("dashboard"))

    return render_template("report.html", item=item)



@app.route("/report/<int:analysis_id>/pdf")
@login_required
def download_report_pdf(analysis_id):
    """Generate a PDF from the saved investigation record for the signed-in owner."""
    with get_db() as db:
        item = db.execute(
            "SELECT * FROM analyses WHERE id = ? AND user_id = ?",
            (analysis_id, session["user_id"])
        ).fetchone()

    if not item:
        flash("Report not found.")
        return redirect(url_for("dashboard"))

    try:
        from reportlab.lib import colors
        from reportlab.lib.pagesizes import A4
        from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
        from reportlab.lib.units import mm
        from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, HRFlowable
        from xml.sax.saxutils import escape
    except ImportError:
        flash("PDF support is not installed. Run: pip install -r requirements.txt")
        return redirect(url_for("report", analysis_id=analysis_id))

    def safe(value):
        return escape(str(value if value is not None else "Not available"))

    buffer = BytesIO()
    doc = SimpleDocTemplate(
        buffer, pagesize=A4, rightMargin=18*mm, leftMargin=18*mm,
        topMargin=17*mm, bottomMargin=17*mm,
        title=f"MailShield Forensic Report #{item['id']}", author="MailShield"
    )
    styles = getSampleStyleSheet()
    styles.add(ParagraphStyle(
        name="MailShieldSmall", parent=styles["BodyText"], fontSize=8,
        leading=11, textColor=colors.HexColor("#64748b")
    ))
    styles.add(ParagraphStyle(
        name="MailShieldFinding", parent=styles["BodyText"], fontSize=9,
        leading=13, spaceAfter=5
    ))

    story = [
        Paragraph("MAILSHIELD", styles["Title"]),
        Paragraph("EMAIL SECURITY & FORENSIC INTELLIGENCE", styles["MailShieldSmall"]),
        Spacer(1, 7*mm),
        HRFlowable(width="100%", thickness=1, color=colors.HexColor("#cbd5e1")),
        Spacer(1, 5*mm),
        Paragraph("Forensic Investigation Report", styles["Heading1"]),
        Paragraph(f"Report ID: MS-{item['id']:06d}", styles["MailShieldSmall"]),
        Spacer(1, 4*mm),
    ]

    details = [
        [Paragraph("<b>Email subject</b>", styles["BodyText"]),
         Paragraph(safe(item["subject"] or "Untitled email"), styles["BodyText"])],
        [Paragraph("<b>Risk score</b>", styles["BodyText"]),
         Paragraph(f"<b>{item['risk_score']}/100 — {safe(item['level'])} risk</b>", styles["BodyText"])],
        [Paragraph("<b>Investigated</b>", styles["BodyText"]),
         Paragraph(safe(item["created_at"]), styles["BodyText"])],
        [Paragraph("<b>Account</b>", styles["BodyText"]),
         Paragraph(safe(session.get("username", "Authenticated user")), styles["BodyText"])],
    ]
    table = Table(details, colWidths=[38*mm, 125*mm], hAlign="LEFT")
    table.setStyle(TableStyle([
        ("BACKGROUND", (0,0), (0,-1), colors.HexColor("#f1f5f9")),
        ("BOX", (0,0), (-1,-1), .5, colors.HexColor("#cbd5e1")),
        ("INNERGRID", (0,0), (-1,-1), .35, colors.HexColor("#e2e8f0")),
        ("VALIGN", (0,0), (-1,-1), "TOP"),
        ("LEFTPADDING", (0,0), (-1,-1), 8),
        ("RIGHTPADDING", (0,0), (-1,-1), 8),
        ("TOPPADDING", (0,0), (-1,-1), 7),
        ("BOTTOMPADDING", (0,0), (-1,-1), 7),
    ]))
    story.extend([table, Spacer(1, 7*mm), Paragraph("Investigation findings", styles["Heading2"])])

    findings = [x.strip() for x in (item["findings"] or "").split(" | ") if x.strip()]
    if findings:
        for finding in findings:
            story.append(Paragraph("• " + safe(finding), styles["MailShieldFinding"]))
    else:
        story.append(Paragraph("No findings were saved for this investigation.", styles["BodyText"]))

    story.extend([
        Spacer(1, 5*mm),
        Paragraph("Scope and limitations", styles["Heading2"]),
        Paragraph(
            "This PDF is generated from the saved MailShield investigation record. "
            "It contains the subject, screening score, classification, timestamp and saved findings. "
            "Raw email content, complete message headers, detailed IP geolocation and external "
            "URL-reputation responses are not stored in this database record and therefore are "
            "not represented here. The score is a screening indicator, not a definitive verdict. "
            "A low score does not guarantee that an email is safe. Header information and IP "
            "geolocation may be incomplete, approximate or misleading.",
            styles["MailShieldSmall"]
        ),
        Spacer(1, 7*mm),
        HRFlowable(width="100%", thickness=.5, color=colors.HexColor("#cbd5e1")),
        Spacer(1, 2*mm),
        Paragraph("Generated by MailShield • Handle this report as potentially sensitive security information.",
                  styles["MailShieldSmall"])
    ])

    doc.build(story)
    buffer.seek(0)
    return send_file(
        buffer, mimetype="application/pdf", as_attachment=True,
        download_name=f"MailShield_Forensic_Report_{item['id']}.pdf"
    )

# Create tables when the app starts, including under Gunicorn.
init_db()

if __name__ == "__main__":
    app.run(
        host="127.0.0.1",
        port=int(os.environ.get("PORT", 5000)),
        debug=True
    )
