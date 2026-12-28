# Digital Evidence Integrity Checker

A small Flask web application that simulates a digital forensics evidence integrity workflow. Upload a file, record its cryptographic hashes and metadata, and check later whether it has changed.

This is a student portfolio project for learning purposes. It is not certified forensic software and must not be used for real casework.

![Evidence dashboard](docs/screenshots/dashboard.png)

![Verification warning](docs/screenshots/verification-warning.png)

## What it does

- Uploads evidence files (up to 50 MB) through the browser
- Records the evidence ID, original filename, extension, size and upload time (UTC)
- Calculates MD5 and SHA-256 hashes and stores them in SQLite
- Lists all evidence on a dashboard, searchable by filename or evidence ID
- Verifies a stored file against its recorded SHA-256 hash
- Keeps an audit history for each item

## Why hashing matters in digital forensics

Investigators need to show that evidence examined or presented later is the same as the evidence originally collected. A cryptographic hash is a fixed-length fingerprint of a file's contents. The same contents always produce the same hash, and changing even one byte produces a completely different one. Recording a hash when evidence is acquired gives a reference point: if a later hash matches it, the contents have not changed since.

A hash covers contents only. Renaming a file or changing its timestamps does not change its hash. A mismatch shows that something changed, but not what, when or who.

## MD5 and SHA-256

| | MD5 | SHA-256 |
|---|---|---|
| Output length | 128 bits (32 hex characters) | 256 bits (64 hex characters) |
| Published | 1992 | 2001 (part of the SHA-2 family) |
| Collision resistance | Broken | No practical attack known |

A collision is two different files with the same hash. Attackers can deliberately create MD5 collisions, so MD5 cannot prove that a file was not maliciously swapped. It is still widely recorded for compatibility with older tools and hash sets. This application records both, and uses only SHA-256 for verification.

## How integrity verification works

1. On upload, the file is saved as `<evidence ID>_<safe filename>` and both hashes are calculated from the saved copy, reading it in 64 KB chunks.
2. When **Verify integrity** is clicked, SHA-256 is calculated again from the stored file.
3. The new hash is compared with the recorded one.

| Result | Meaning |
|---|---|
| VERIFIED | The hashes match |
| WARNING | The hashes do not match |
| ERROR | The file cannot be found or read |

The originally recorded hashes are never updated. The record page shows the result of the most recent check and when it ran; it does not re-check the file on page load.

## What the audit log records

| Event | Recorded |
|---|---|
| Upload | Time, `RECORDED`, SHA-256 of the file |
| Verification | Time, result, SHA-256 calculated during that check (none if the file was unreadable) |

The application has no way to edit or delete audit entries.

## Installation

Requires Python 3.9 or newer.

```bash
python -m venv venv
```

Activate the environment:

```bash
venv\Scripts\activate
```

on Windows, or

```bash
source venv/bin/activate
```

on macOS and Linux. Then install and run:

```bash
pip install -r requirements.txt
python app.py
```

Open http://127.0.0.1:5000. The database `evidence.db` is created automatically.

## Demonstrating tamper detection

1. Upload a small text file and click **Verify integrity**. The result is VERIFIED.
2. Open its copy in `evidence_store/`, change one character, save, and verify again. The result is WARNING.
3. Move that file out of `evidence_store/` and verify again. The result is ERROR.

## Running the tests

```bash
python -m unittest discover -s tests
```

The tests use a temporary folder, so they do not add to your evidence records.

## Security measures

- Parameterised SQL queries
- Filenames sanitised with Werkzeug's `secure_filename`
- A unique prefix and exclusive file creation, so existing evidence is never overwritten
- Empty files, over-long names and oversized uploads are rejected
- Uploaded files are never executed, rendered or served back
- Output is escaped by Jinja templates
- The server listens on this computer only, with debug mode off

All file types are accepted, because evidence can be any kind of file.

## Limitations

- No user accounts, so the audit log does not record who performed an action
- No CSRF protection, so another website open in your browser could submit requests to the app while it is running
- The database and files sit on the same computer. Someone with access to both could change a file and its recorded hash, or edit the audit log
- Integrity is only proven from the moment of upload, not from the original source
- It does not replace write blockers, forensic imaging or chain of custody procedures

## Technologies

Python, Flask, SQLite, `hashlib`, HTML, CSS and a small amount of JavaScript.

## Project structure

```
app.py             Routes and upload handling
forensics.py       Hashing, evidence IDs and integrity checks
database.py        SQLite tables and queries
templates/         HTML pages
static/            Stylesheet and upload size check
evidence_store/    Uploaded files (ignored by Git)
tests/             Automated tests
```
