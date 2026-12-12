import base64
import unittest

from hookguard import (
    WebhookVerificationError,
    sign_standard_webhook,
    verify_standard_webhook,
)


class HookGuardPythonSDKTest(unittest.TestCase):
    def test_standard_webhook_sign_and_verify(self) -> None:
        secret = "whsec_" + base64.b64encode(b"0123456789abcdef0123456789abcdef").decode("ascii")
        payload = b'{"event":"invoice.paid","amount":4900}'
        now = 1750000000

        headers = sign_standard_webhook(payload, secret, webhook_id="msg_py_01", timestamp=now)
        verified = verify_standard_webhook(
            payload,
            headers,
            ["whsec_c2VjcmV0", secret],
            now_unix=now + 10,
        )
        self.assertEqual(verified.webhook_id, "msg_py_01")
        self.assertEqual(verified.timestamp, now)

        with self.assertRaises(WebhookVerificationError) as ctx:
            verify_standard_webhook(b'{"tampered":true}', headers, secret, now_unix=now)
        self.assertEqual(ctx.exception.code, "INVALID_SIGNATURE")

        with self.assertRaises(WebhookVerificationError) as exp_ctx:
            verify_standard_webhook(payload, headers, secret, now_unix=now + 600, tolerance_seconds=300)
        self.assertEqual(exp_ctx.exception.code, "TIMESTAMP_EXPIRED")


if __name__ == "__main__":
    unittest.main()
