import secrets
import shutil
from pathlib import Path

from flask import Flask, abort, flash, redirect, render_template, request, url_for

import database
from forensics import (
    build_stored_filename,
    calculate_hashes,
    check_integrity,
    current_timestamp,
    generate_evidence_id,
)

BASE_DIRECTORY = Path(__file__).resolve().parent
MAX_UPLOAD_MEGABYTES = 50
MAX_FILENAME_LENGTH = 255

app = Flask(__name__)
app.config.update(
    SECRET_KEY=secrets.token_hex(32),
    MAX_CONTENT_LENGTH=MAX_UPLOAD_MEGABYTES * 1024 * 1024,
    EVIDENCE_FOLDER=BASE_DIRECTORY / "evidence_store",
    DATABASE=BASE_DIRECTORY / "evidence.db",
)


def initialise_storage():
    Path(app.config["EVIDENCE_FOLDER"]).mkdir(parents=True, exist_ok=True)
    database.create_tables(app.config["DATABASE"])


def get_evidence_path(stored_filename):
    return Path(app.config["EVIDENCE_FOLDER"]) / stored_filename


def get_evidence_or_404(evidence_id):
    evidence = database.get_evidence(app.config["DATABASE"], evidence_id)
    if evidence is None:
        abort(404)
    return evidence


def find_upload_problem(uploaded_file):
    if uploaded_file is None or not uploaded_file.filename:
        return "Choose a file to upload."
    if len(uploaded_file.filename) > MAX_FILENAME_LENGTH:
        return f"The filename is longer than {MAX_FILENAME_LENGTH} characters."
    if not uploaded_file.stream.read(1):
        return "The file is empty, so it was not recorded."
    uploaded_file.stream.seek(0)
    return None


def store_evidence(uploaded_file):
    evidence_id = generate_evidence_id()
    stored_filename = build_stored_filename(evidence_id, uploaded_file.filename)
    evidence_path = get_evidence_path(stored_filename)

    with open(evidence_path, "xb") as destination:
        shutil.copyfileobj(uploaded_file.stream, destination)

    try:
        database.add_evidence(
            app.config["DATABASE"],
            {
                "evidence_id": evidence_id,
                "original_filename": uploaded_file.filename,
                "stored_filename": stored_filename,
                "file_extension": Path(uploaded_file.filename).suffix.lower(),
                "file_size": evidence_path.stat().st_size,
                "uploaded_at": current_timestamp(),
                **calculate_hashes(evidence_path),
            },
        )
    except Exception:
        evidence_path.unlink()
        raise

    return evidence_id


@app.template_filter("file_size")
def format_file_size(size_in_bytes):
    if size_in_bytes < 1024:
        return f"{size_in_bytes} B"
    if size_in_bytes < 1024 * 1024:
        return f"{size_in_bytes / 1024:.1f} KB"
    return f"{size_in_bytes / (1024 * 1024):.1f} MB"


@app.context_processor
def inject_upload_limit():
    return {"max_upload_megabytes": MAX_UPLOAD_MEGABYTES}


@app.route("/")
def dashboard():
    search_term = request.args.get("search", "").strip()
    return render_template(
        "dashboard.html",
        evidence_items=database.find_evidence(app.config["DATABASE"], search_term),
        statistics=database.get_statistics(app.config["DATABASE"]),
        search_term=search_term,
    )


@app.route("/upload", methods=["GET", "POST"])
def upload():
    if request.method == "GET":
        return render_template("upload.html")

    uploaded_file = request.files.get("evidence_file")
    problem = find_upload_problem(uploaded_file)
    if problem:
        flash(problem)
        return redirect(url_for("upload"))

    evidence_id = store_evidence(uploaded_file)
    flash(f"Evidence recorded as {evidence_id}.")
    return redirect(url_for("evidence_record", evidence_id=evidence_id))


@app.route("/evidence/<evidence_id>")
def evidence_record(evidence_id):
    evidence = get_evidence_or_404(evidence_id)
    history = database.get_audit_history(app.config["DATABASE"], evidence_id)
    latest_check = next(
        (entry for entry in history if entry["action"] == "VERIFICATION"), None
    )
    return render_template(
        "evidence.html",
        evidence=evidence,
        history=history,
        latest_check=latest_check,
    )


@app.route("/evidence/<evidence_id>/verify", methods=["POST"])
def verify(evidence_id):
    evidence = get_evidence_or_404(evidence_id)
    result, observed_sha256 = check_integrity(
        get_evidence_path(evidence["stored_filename"]), evidence["sha256"]
    )
    database.record_verification(
        app.config["DATABASE"],
        evidence_id,
        result,
        observed_sha256,
        current_timestamp(),
    )
    return redirect(url_for("evidence_record", evidence_id=evidence_id))


@app.errorhandler(404)
def page_not_found(error):
    return render_template(
        "error.html",
        title="Record not found",
        message="There is no page or evidence record at this address.",
    ), 404


@app.errorhandler(413)
def file_too_large(error):
    return render_template(
        "error.html",
        title="File too large",
        message=f"Uploads are limited to {MAX_UPLOAD_MEGABYTES} MB.",
    ), 413


initialise_storage()

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000)
