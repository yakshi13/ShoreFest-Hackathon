# MailShield – Email Threat Intelligence & Forensics

A beginner-friendly Flask prototype for screening `.eml` messages, reviewing suspicious indicators, and inspecting available email-header evidence.

## Features
- User registration and login with hashed passwords.
- Upload `.eml` files (maximum 2 MB) or paste email content.
- Explainable rule-based threat score (Low / Medium / High).
- URL extraction and basic suspicious-domain pattern checks.
- Header inspection for From, Reply-To, Return-Path, Received and Authentication-Results.
- SPF, DKIM and DMARC results are displayed only when present in the supplied Authentication-Results header.
- Public IP extraction from Received headers (no physical-origin verification).
- Approximate public-IP geolocation (country, region, city and network/ISP where available), with an OpenStreetMap link for the estimated area.
- Basic lookalike-domain indicators for selected well-known brands.
- Per-user investigation history and saved reports.

## Requirements
- Python 3.10 or newer
- pip

## Run on Windows PowerShell

```powershell
python -m venv venv
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force
.\venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python app.py
```

Open http://127.0.0.1:5000 in your browser and register your own account. There is no default account.

## Database
The SQLite database is stored beside `app.py` by default, so launching the app from a different working directory will not silently create a second database. To use another database, set `DATABASE_PATH` to an absolute path.

Keep your existing `mailshield.db` in the same folder as `app.py` when upgrading; the existing `users` and `analyses` tables are retained.

## Important limitations
- The threat score is based on transparent rules and keywords; it is not a trained AI model and can produce false positives or false negatives.
- SPF, DKIM and DMARC are not independently verified by this application. The app reads results already present in the uploaded email's `Authentication-Results` header. Header content can be forged in an exported or manually created message.
- IP addresses are extracted from `Received` headers only. Public IPs are looked up through the ipapi.co service for approximate location and network details; private, reserved and non-global IPs are excluded. Lookups require an internet connection and may be unavailable due to provider limits or network errors. Only the extracted public IP is sent to the lookup provider.
- Email routing headers may be incomplete or forged. IP geolocation estimates the network location of an IP, not a person or their physical location. VPNs, proxies, cloud mail services and mail gateways can affect results.
- URLs are inspected as text only; the application does not visit links, execute attachments, or scan attachment contents.
- The app does not open or execute attachments embedded in `.eml` files.

## Deployment note
Set a strong `SECRET_KEY` environment variable in production. SQLite on an ephemeral hosting filesystem may not persist across restarts or deployments; configure persistent storage or a managed database before relying on long-term records.


## Downloadable forensic PDF reports

After analyzing an email, use **Download forensic PDF report** beneath the result.
Previously saved investigations also have a PDF download link on their report page.
PDFs are generated from the authenticated user's saved investigation record.

The current database stores the subject, score, classification, timestamp and text
findings. It does not persist the full raw email, complete headers, geolocation
lookup response or detailed external URL-reputation response. The PDF therefore
does not claim to contain those unsaved details. Existing `mailshield.db` files
are compatible; no database reset is required.

Install dependencies with `pip install -r requirements.txt`.
