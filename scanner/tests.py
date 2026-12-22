from django.test import TestCase


class AssessTargetTests(TestCase):
    def test_get_not_allowed(self):
        response = self.client.get("/api/assess/")
        self.assertEqual(response.status_code, 405)

    def test_missing_target(self):
        response = self.client.post("/api/assess/", {"target": ""})
        self.assertEqual(response.status_code, 400)

    def test_private_target_refused(self):
        response = self.client.post(
            "/api/assess/", {"target": "http://127.0.0.1:8000/"}
        )
        self.assertEqual(response.status_code, 400)
        self.assertIn("Refusing", response.json()["error"])

    def test_invalid_target(self):
        response = self.client.post("/api/assess/", {"target": "not a url"})
        self.assertEqual(response.status_code, 400)