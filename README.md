# ShoreFest-Hackathon

## Email Threat Detection – MailShield

MailShield is an Email Threat Intelligence and Forensics application built using Python and Flask. It helps users analyze suspicious emails, identify potential phishing indicators, inspect email headers, and generate forensic reports.

### Features
- User registration and login with hashed passwords.
- Upload `.eml` files (maximum 2 MB) or paste email content.
- Rule-based threat scoring (Low / Medium / High).
- URL extraction and suspicious-domain detection.
- Email header inspection.
- SPF, DKIM and DMARC result inspection from supplied Authentication-Results headers.
- Public IP extraction from Received headers.
- Approximate IP geolocation.
- Lookalike-domain indicators.
- Per-user investigation history.
- Downloadable forensic PDF reports.

### Requirements
- Python 3.10 or newer
- pip

### Run on Windows

```powershell
python -m venv venv
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force
.\venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python app.py
```

Open http://127.0.0.1:5000 in your browser.

### Deployment

The application can be deployed using Render with Gunicorn.

Build command:

```bash
pip install -r requirements.txt
```

Start command:

```bash
gunicorn app:app
```

Configure a strong SECRET_KEY environment variable before public deployment.

### Database

MailShield uses SQLite to store user accounts and investigation history. For persistent production storage, configure a managed database or persistent storage.

### Security Limitations

- Threat scoring is rule-based, not a trained AI model.
- SPF, DKIM and DMARC are read from supplied email headers and are not independently verified.
- IP geolocation is approximate and does not identify a person's physical location.
- URLs are inspected as text; links are not opened.
- Attachments are not executed or scanned.

### Forensic Reports

Users can download PDF reports containing saved investigation details, risk scores, classifications, timestamps and findings.

---

**Project:** ShoreFest-Hackathon  
**Application:** MailShield – Email Threat Intelligence & Forensics  
**Technology:** Python, Flask, SQLite, HTML, CSS and Gunicorn