import hashlib
import io
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import database
from app import app

CONTENT = b"original evidence content"


class EvidenceCheckerTests(unittest.TestCase):
    def setUp(self):
        temporary_directory = tempfile.TemporaryDirectory()
        self.addCleanup(temporary_directory.cleanup)
        self.folder = Path(temporary_directory.name)
        self.database_path = self.folder / "test.db"
        app.config.update(
            TESTING=True,
            EVIDENCE_FOLDER=self.folder,
            DATABASE=self.database_path,
        )
        database.create_tables(self.database_path)
        self.client = app.test_client()

    def upload(self, filename="notes.txt", content=CONTENT):
        return self.client.post(
            "/upload",
            data={"evidence_file": (io.BytesIO(content), filename)},
            follow_redirects=True,
        )

    def records(self):
        return database.find_evidence(self.database_path)

    def verify(self, record):
        return self.client.post(
            f"/evidence/{record['evidence_id']}/verify", follow_redirects=True
        )

    def latest_result(self, record):
        history = database.get_audit_history(self.database_path, record["evidence_id"])
        return history[0]["result"]

    def test_upload_records_metadata_hashes_and_audit_entry(self):
        response = self.upload("Report.TXT")
        record = self.records()[0]
        self.assertEqual(response.status_code, 200)
        self.assertEqual(record["original_filename"], "Report.TXT")
        self.assertEqual(record["file_extension"], ".txt")
        self.assertEqual(record["file_size"], len(CONTENT))
        self.assertEqual(record["md5"], hashlib.md5(CONTENT).hexdigest())
        self.assertEqual(record["sha256"], hashlib.sha256(CONTENT).hexdigest())
        self.assertEqual(self.latest_result(record), "RECORDED")
        self.assertIn(record["sha256"].encode(), response.data)

    def test_same_filename_does_not_overwrite(self):
        self.upload(content=b"first")
        self.upload(content=b"second")
        records = self.records()
        contents = {(self.folder / r["stored_filename"]).read_bytes() for r in records}
        self.assertEqual(len(records), 2)
        self.assertEqual(contents, {b"first", b"second"})

    def test_existing_file_is_never_replaced_on_id_collision(self):
        with mock.patch("app.generate_evidence_id", return_value="EV-00000000"):
            self.upload(content=b"first")
            with self.assertRaises(FileExistsError):
                self.upload(content=b"second")
        record = self.records()[0]
        self.assertEqual((self.folder / record["stored_filename"]).read_bytes(), b"first")

    def test_path_traversal_name_stays_in_evidence_folder(self):
        self.upload("../../escape.txt")
        stored_filename = self.records()[0]["stored_filename"]
        self.assertNotIn("/", stored_filename)
        self.assertTrue((self.folder / stored_filename).is_file())

    def test_invalid_uploads_are_rejected(self):
        self.upload("empty.txt", b"")
        self.upload("", CONTENT)
        self.upload("a" * 300, CONTENT)
        self.client.post("/upload", data={})
        self.assertEqual(self.records(), [])

    def test_upload_over_size_limit_is_rejected(self):
        with mock.patch.dict(app.config, {"MAX_CONTENT_LENGTH": 1024}):
            response = self.upload(content=b"x" * 2048)
        self.assertEqual(response.status_code, 413)
        self.assertEqual(self.records(), [])

    def test_unchanged_file_is_verified(self):
        self.upload()
        record = self.records()[0]
        self.assertIn(b"VERIFIED", self.verify(record).data)
        self.assertEqual(self.latest_result(record), "VERIFIED")

    def test_changed_file_gives_warning_and_keeps_original_hash(self):
        self.upload()
        record = self.records()[0]
        (self.folder / record["stored_filename"]).write_bytes(b"tampered")
        self.assertIn(b"The hashes do not match", self.verify(record).data)
        self.assertEqual(self.latest_result(record), "WARNING")
        self.assertEqual(self.records()[0]["sha256"], record["sha256"])

    def test_missing_file_gives_error(self):
        self.upload()
        record = self.records()[0]
        (self.folder / record["stored_filename"]).unlink()
        self.assertIn(b"cannot be found", self.verify(record).data)
        self.assertEqual(self.latest_result(record), "ERROR")
        self.assertEqual(
            database.get_statistics(self.database_path)["needs_attention"], 1
        )

    def test_search_by_filename_and_evidence_id(self):
        self.upload("alpha.log")
        self.upload("beta_image.png")
        alpha = next(r for r in self.records() if r["original_filename"] == "alpha.log")
        by_name = self.client.get("/?search=BETA").data
        by_id = self.client.get(f"/?search={alpha['evidence_id'].lower()}").data
        self.assertIn(b"beta_image.png", by_name)
        self.assertNotIn(b"alpha.log", by_name)
        self.assertIn(b"alpha.log", by_id)
        self.assertNotIn(b"beta_image.png", by_id)

    def test_search_input_is_treated_as_text(self):
        self.upload("alpha.log")
        for term in ["%", "' OR '1'='1"]:
            self.assertEqual(database.find_evidence(self.database_path, term), [])

    def test_filename_is_escaped_in_pages(self):
        self.upload("<script>alert(1)</script>.txt")
        self.assertNotIn(b"<script>alert(1)", self.client.get("/").data)

    def test_unknown_record_returns_404(self):
        self.assertEqual(self.client.get("/evidence/EV-MISSING").status_code, 404)
        self.assertEqual(
            self.client.post("/evidence/EV-MISSING/verify").status_code, 404
        )


if __name__ == "__main__":
    unittest.main()
