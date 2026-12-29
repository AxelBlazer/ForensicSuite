[README.md](https://github.com/user-attachments/files/36954783/README.md)
# Forensic Suite

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Python 3](https://img.shields.io/badge/python-3.10%2B-brightgreen)](https://www.python.org/)
[![GitHub repo](https://img.shields.io/badge/GitHub-Repository-blue)](https://github.com/AxelBlazer/forensicsuite)

Web edition for forensic evidence management (hosted under NSSM, http://report.audit.phoenixitpark.com:9292).
A generic framework for digital forensic tools - evidence type handling, hash verification,
report generation, and 2FA security can be adapted for FTK, Cellebrite, Oxygen Forensic,
Cellebrite UFED, or any other digital forensic toolkit.

**Repository:** [https://github.com/AxelBlazer/forensicsuite](https://github.com/AxelBlazer/forensicsuite)

---

## Table of Contents

1. [Quick Start](#quick-start)
2. [Prerequisites](#prerequisites)
3. [Installation](#installation)
4. [First Run](#first-run)
5. [How It Works](#how-it-works)
6. [Project Structure](#project-structure-required-files)
7. [Configuration](#configuration)
8. [Deployment](#deployment)
9. [Security](#security)
10. [License](#license)

---

## Quick Start

### Prerequisites

- **Python 3.10 or newer** (`python --version`)
- Flask (installed automatically on first run)
- PowerShell (for Windows service setup via NSSM)
- NSSM (Windows Service Manager, optional, for background operation)
- Microsoft IIS (optional, for reverse proxy)

### Installation

```bash
# 1. Clone the repository
git clone https://github.com/AxelBlazer/forensicsuite.git
cd git-forensicsuite

# 2. Install dependencies
pip install -r requirements.txt
# Or: pip install flask bcrypt

# 3. Start the application
python app.py
# Or as a service: install_nssm.ps1
```

The server will print:

```
Forensic Suite running at http://0.0.0.0:9292
```

Open your browser to `http://localhost:9292` or `http://<server-ip>:9292`.

### First Run

- On first run, the application creates the SQLite database automatically
- A master account is set up using `create_master_bcrypt.py`
- **Change the master credentials immediately** after logging in
- Default settings use built-in configuration for evidence handling
- Configure HTTPS via `install_https.ps1` for LAN deployment

---

## How It Works

### Application Structure

This is a Flask Python web application that provides a web UI for digital forensic evidence management.
The framework is designed to be tool-agnostic - the evidence type options, handling categories,
and report formats can be configured for FTK, Cellebrite, Oxygen Forensic, UFED, or any other
digital forensic toolkit. The DOCX engine and embedded templates provide exact-format export
capabilities that can be mapped to output from any forensic tool.

### Key Features (Tool-Agnostic)

- **Evidence type configuration**: Adaptable for Laptop, Desktop, Server, File/Folder, Email, Mobile
  - Or customize for your specific forensic tool's evidence categories
- **Handling options**: Seizure, Forensic Previewing, Imaging, Backup
  - Map to your tool's processing stages
- **Hash verification**: SHA-256 for evidence integrity
  - Configure hash algorithms per your tool's output format
- **DOCX exporters**: 4 exact-format exporters
  - Map FTK log parser output or adapt for other tool formats
- **Two-factor authentication**: bcrypt-hashed passwords with master account recovery
- **Evidence tracking**: Seizure, processing, and backup status tracking
- **Report generation**: Export case summaries and evidence summaries
  - Template-based, adaptable to any forensic tool's report format
- **Windows deployment**: NSSM service, IIS reverse proxy, HTTPS certificate management
- **2FA management**: Master account with forced password change at next sign-in

### Tool Adaptation

The framework includes configurable sections that can be mapped to any digital forensic tool:

| Forensic Tool | Evidence Types | Handling Options | Export Format |
|---|---|---|---|
| **FTK** | Laptop, Desktop, Server, File/Folder, Email, Mobile | Seizure, Preview, Imaging, Backup | FTK log parser + DOCX |
| **Cellebrite UFED** | Device types, Acquired data | Logical, File system, Physical | UFD report + DOCX |
| **Oxygen Forensic** | Mobile devices, Cloud accounts | Logical, Advanced physical | Forensic report + DOCX |
| **Custom/Other** | Configure per your tool | Configure per your workflow | Adapt DOCX templates |

### Default Access

- Access the web UI at `http://localhost:9292`
- Master account created on first run via `create_master_bcrypt.py`
- Credentials printed to console on first run
- **Change password immediately** using master account menu
- Configure HTTPS using `install_https.ps1` for LAN deployment

---

## Project Structure (Required Files)

| File/Folder | Description |
|---|---|
| `app.py` | Flask application entry point (generic forensic framework) |
| `package.json` | Dependencies (bcrypt for password hashing) |
| `.gitignore` | Excludes Python/cache, certificates, database, secrets |
| `README.md` | Usage documentation (this file) |
| `check_hash.py` | SHA-256 hash verification utility |
| `create_master_bcrypt.py` | Master account creation with bcrypt hashing |
| `update_master_hash.py` | Master hash update utility |
| `verify_hash.py` | Hash verification and validation tool |
| `demo.js` | Demo/client-side scripts |
| `install_https.ps1` | HTTPS certificate installation script |
| `install_iis.ps1` | IIS reverse proxy configuration |
| `install_nssm.ps1` | NSSM Windows service installation script |

### Excluded (via `.gitignore`):
- `__pycache__/` (Python bytecode cache - rebuild with `pip install`)
- `*.pyc` (compiled Python files)
- `forensic_portal.db` (SQLite database - created at runtime)
- `.flask_secret.key` (Flask session secret - generated on first run)
- `.forensic_db.key` (database encryption key - keep separate)
- `node_modules/` (not used - Python project)
- `logs/` (server logs - created at runtime)
- `*.cer`, `*.pfx`, `*.key`, `*.pem` (certificate files - generate your own)
- `.flask_secret.key`, `.forensic_db.key` (secret keys - never commit)

---

## Configuration

### Python Dependencies

Install the required packages:

```bash
pip install flask bcrypt
# Or: pip install -r requirements.txt (if created)
```

### Environment Variables

This project uses a `.flask_secret.key` file for Flask session security.
A template is provided - copy and customize:

```bash
# On first run, a secret key is generated automatically
# Or create .flask_secret.key with: python -c "import secrets; print(secrets.token_hex(16))"
```

### Certificate Configuration

#### Default Certificate

The project includes default certificate configuration that can be replaced.
The `install_https.ps1` script generates a self-signed certificate suitable for LAN deployment.

#### Generate Your Own Certificate

```powershell
# Generate a new self-signed certificate
powershell -ExecutionPolicy Bypass -File .\install_https.ps1 -Action Cert
# Or: python app.py --generate-cert
```

#### Distribute Certificate to Clients

- Copy the `.cer` file to each client PC
- Import via: `certmgr.msc` → Action → All Tasks → Import
- Or via Group Policy: `Computer Configuration → Windows Settings → Security Settings → Public Key Policies`

#### HTTPS Setup

```powershell
# Install the default certificate for HTTPS
powershell -ExecutionPolicy Bypass -File .\install_https.ps1 -Action Install

# Or configure custom certificate:
powershell -ExecutionPolicy Bypass -File .\install_https.ps1 -Action Cert -Force
# Then: python app.py --tls-enabled 1
```

### IIS Reverse Proxy (Optional)

For production LAN deployment:

```powershell
# 1. Install IIS with URL Rewrite module
# 2. Configure reverse proxy:
powershell -ExecutionPolicy Bypass -File .\install_iis.ps1

# 3. Set environment variables:
$env:TRUST_PROXY = "1"
$env:HOST = "127.0.0.1"
$env:PORT = "9292"

# 4. Restart the Flask app
python app.py
```

### NSSM Windows Service (Recommended)

```powershell
# Install NSSM service:
powershell -ExecutionPolicy Bypass -File .\install_nssm.ps1 -Action Install

# Start the service:
powershell -ExecutionPolicy Bypass -File .\install_nssm.ps1 -Action Start

# Check status:
pm2 status  # or: nssm status ForensicSuite

# Stop and restart:
powershell -ExecutionPolicy Bypass -File .\install_nssm.ps1 -Action Restart
```

The NSSM service will:
- Start on Windows boot
- Run on HTTPS port 9292
- Log to event viewer or custom log file
- Restart on failure
- Manage the Flask app process

---

## Deployment

### Simple (Development)

```bash
pip install flask bcrypt
python app.py
```

Open browser at `http://localhost:9292`.

### Production with NSSM (Windows - Recommended)

```powershell
# 1. Install NSSM if not already downloaded from nssm.cc
# 2. Install the service:
powershell -ExecutionPolicy Bypass -File .\install_nssm.ps1 -Action Install
# 3. Start the service:
powershell -ExecutionPolicy Bypass -File .\install_nssm.ps1 -Action Start
# 3. The service runs on HTTPS port 9292
# 4. Access via: https://<server-name>:9292
# 5. To stop/Restart:
powershell -ExecutionPolicy Bypass -File .\install_nssm.ps1 -Action Restart
```

The NSSM service will:
- Start on Windows boot
- Run on HTTPS port 9292
- Log to event viewer or custom log file
- Restart on failure
- Manage the Flask app process

### Behind IIS/Apache (LAN only)

- Run Flask app on internal port 9292
- Reverse-proxy to it with TLS termination
- **Do not forward ports from router to internet** — LAN only
- Import the `.cer` certificate to client Trusted Root CAs
- Configure `TRUST_PROXY=1` in IIS

### HTTPS Certificate Management

```powershell
# Generate/Install Certificate
powershell -ExecutionPolicy Bypass -File .\install_https.ps1 -Action Cert

# Install for production use
powershell -ExecutionPolicy Bypass -File .\install_https.ps1 -Action Install

# Renew/Force replacement
powershell -ExecutionPolicy Bypass -File .\install_https.ps1 -Action Cert -Force
```

### Evidence Type Configuration

The `app.py` includes configurable evidence categories that can be mapped to any forensic tool:

```python
# Configuration section in app.py - customize for your tool
EVIDENCE_TYPE_OPTIONS = (
    ("Laptop", "Laptop"),
    ("Desktop", "Desktop"),
    ("Server", "Server"),
    ("File/Folder", "File/Folder"),
    ("Email", "Email"),
    ("Mobile", "Mobile"),
    # Add your tool-specific types here
)

HANDLING_OPTIONS = (
    ("Seizure", "Seizure"),
    ("Forensic Previewing", "Forensic Previewing"),
    ("Imaging", "Imaging"),
    ("Backup", "Backup"),
    # Add your tool-specific handling options here
)
```

Update these tuples in `app.py` to match your forensic tool's evidence categories and processing stages.

### DOCX Exporter Templates

The framework includes 4 DOCX exporter templates that can be adapted:

1. **FTK Log Parser output** - Original format preserved
2. **Generic case summary** - Adaptable for any tool
3. **Evidence detail report** - Configurable fields
4. **Processing summary** - Per-evidence tracking

Each template uses placeholders that can be replaced with your tool's output format.
The DOCX engine maintains byte-identical output when mapped to your tool's native format.

---

## Security

### Essential Security Notes

- **HTTPS only** for LAN deployment (TLS 1.2+, HSTS, `Secure` cookies)
- **Passwords**: bcrypt-hashed (work factor adjustable, default rounds suitable for Python 3.10+)
- **Master account**: Created via `create_master_bcrypt.py` - never use default credentials
- **Hash verification**: SHA-256 for evidence integrity - configurable per tool
- **Database**: SQLite file - protect with OS disk encryption
- **Certificate management**: Use `install_https.ps1` - never commit real certificates to repo
- **Keep the `.flask_secret.key` separate** from the source code
- **Keep `.forensic_db.key` separate** from the database file
- **DNS-rebinding protection**: ALLOWED_HOSTS configuration recommended
- **Configuration is tool-agnostic** - adapt evidence types, handling options, and exports

### 2FA / Master Account Recovery

- Master account created with bcrypt hashing
- Password hashes stored in SQLite database
- **Password recovery**: `update_master_hash.py` for hash updates
- **Account reset**: `verify_hash.py` for validation
- **Forgotten master**: Run `create_master_bcrypt.py` with `--force` to recreate
- **Every change** writes audit-log entry to database

### Evidence Integrity

- SHA-256 hash verification for all evidence files
- `check_hash.py` validates hash integrity (configurable algorithm)
- `verify_hash.py` confirms hash algorithm and expected values
- Hashes recorded in evidence tracking database
- Tamper-evident: modified files fail hash check

### Backup & Recovery

- SQLite database backup: copy `forensic_portal.db` while service is stopped
- Export important reports and DOCX exports separately
- Keep `.flask_secret.key` and `.forensic_db.key` backed up separately
- **Never commit `.flask_secret.key` or `.forensic_db.key` to repository**
- **Recreate keys** on fresh install using `create_master_bcrypt.py`

---

## License

MIT

---

*Generated for GitHub repository: [AxelBlazer/forensicsuite](https://github.com/AxelBlazer/forensicsuite)*
