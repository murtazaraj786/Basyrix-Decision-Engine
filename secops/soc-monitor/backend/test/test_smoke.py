import unittest

from fastapi.testclient import TestClient
from app.main import app
from app.services.sql_store import SqlStore


class BackendSmoke(unittest.TestCase):
    def test_health(self):
        response = TestClient(app).get("/health")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["status"], "ok")

    def test_upload_route_parses_multipart_and_rejects_missing_file(self):
        response = TestClient(app).post("/integrations/sandbox/submit-file")
        self.assertEqual(response.status_code, 422)

    def test_sqlite_schema_initializes_with_current_sqlalchemy(self):
        store = SqlStore("sqlite:///:memory:")
        try:
            self.assertIsNotNone(store.engine)
        finally:
            store.engine.dispose()


if __name__ == "__main__":
    unittest.main()
