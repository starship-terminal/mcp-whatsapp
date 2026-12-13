"""Tests for the bridge API token handling in whatsapp.py.

Run with: uv run python -m unittest test_bridge_auth
"""

import os
import tempfile
import unittest
from unittest import mock

import whatsapp

TOKEN = "test-token-0123456789abcdef"


class BridgeAuthTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.token_path = os.path.join(self.tmp.name, "api_token")
        patcher = mock.patch.object(whatsapp, "BRIDGE_TOKEN_PATH", self.token_path)
        patcher.start()
        self.addCleanup(patcher.stop)

    def write_token(self, text):
        with open(self.token_path, "w", encoding="utf-8") as f:
            f.write(text)

    def test_headers_carry_bearer_token(self):
        self.write_token(TOKEN + "\n")
        self.assertEqual(whatsapp._bridge_headers(), {"Authorization": f"Bearer {TOKEN}"})

    def test_missing_token_file_raises(self):
        with self.assertRaises(whatsapp.BridgeTokenError):
            whatsapp._bridge_headers()

    def test_empty_token_file_raises(self):
        self.write_token("  \n")
        with self.assertRaises(whatsapp.BridgeTokenError):
            whatsapp._bridge_headers()

    def test_send_message_posts_json_with_token(self):
        self.write_token(TOKEN)
        response = mock.Mock(status_code=200)
        response.json.return_value = {"success": True, "message": "ok"}
        with mock.patch.object(whatsapp.requests, "post", return_value=response) as post:
            self.assertEqual(whatsapp.send_message("123", "hi"), (True, "ok"))
        args, kwargs = post.call_args
        self.assertEqual(args[0], f"{whatsapp.WHATSAPP_API_BASE_URL}/send")
        self.assertEqual(kwargs["json"], {"recipient": "123", "message": "hi"})
        self.assertEqual(kwargs["headers"], {"Authorization": f"Bearer {TOKEN}"})

    def test_send_message_without_token_does_not_call_bridge(self):
        with mock.patch.object(whatsapp.requests, "post") as post:
            ok, message = whatsapp.send_message("123", "hi")
        self.assertFalse(ok)
        self.assertIn("token", message)
        post.assert_not_called()

    def test_download_media_posts_with_token(self):
        self.write_token(TOKEN)
        response = mock.Mock(status_code=200)
        response.json.return_value = {"success": True, "path": "/tmp/x.jpg"}
        with mock.patch.object(whatsapp.requests, "post", return_value=response) as post, \
                mock.patch("builtins.print"):
            self.assertEqual(whatsapp.download_media("id", "chat@s.whatsapp.net"), "/tmp/x.jpg")
        args, kwargs = post.call_args
        self.assertEqual(args[0], f"{whatsapp.WHATSAPP_API_BASE_URL}/download")
        self.assertEqual(kwargs["headers"], {"Authorization": f"Bearer {TOKEN}"})


if __name__ == "__main__":
    unittest.main()
