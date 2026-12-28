import hashlib
import secrets
from datetime import datetime, timezone

from werkzeug.utils import secure_filename

CHUNK_SIZE = 64 * 1024


def current_timestamp():
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def generate_evidence_id():
    return f"EV-{secrets.token_hex(4).upper()}"


def build_stored_filename(evidence_id, original_filename):
    safe_name = secure_filename(original_filename)[-100:]
    return f"{evidence_id}_{safe_name}"


def calculate_hashes(file_path):
    md5_hash = hashlib.md5(usedforsecurity=False)
    sha256_hash = hashlib.sha256()
    with open(file_path, "rb") as evidence_file:
        while chunk := evidence_file.read(CHUNK_SIZE):
            md5_hash.update(chunk)
            sha256_hash.update(chunk)
    return {"md5": md5_hash.hexdigest(), "sha256": sha256_hash.hexdigest()}


def check_integrity(file_path, original_sha256):
    try:
        observed_sha256 = calculate_hashes(file_path)["sha256"]
    except OSError:
        return "ERROR", None
    if observed_sha256 == original_sha256:
        return "VERIFIED", observed_sha256
    return "WARNING", observed_sha256
