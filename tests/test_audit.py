import unittest
from pathlib import Path
from unittest.mock import patch

import audit


FIXTURE = Path(__file__).parent / "fixtures" / "net_accounts.txt"


class NetAccountsCheckTests(unittest.TestCase):
    def setUp(self):
        self.output = FIXTURE.read_text(encoding="utf-8")

    def mocked_command(self, command):
        return self.output

    @patch("audit.run_command")
    def test_minimum_password_length_fails_for_zero(self, mock_run):
        mock_run.return_value = self.output
        result = audit.check_minimum_password_length()
        self.assertEqual(result["status"], "FAIL")
        self.assertIn("Current value: 0", result["evidence"])

    @patch("audit.run_command")
    def test_password_maximum_age_passes_for_42_days(self, mock_run):
        mock_run.return_value = self.output
        result = audit.check_password_maximum_age()
        self.assertEqual(result["status"], "PASS")

    @patch("audit.run_command")
    def test_lockout_threshold_passes_for_10_attempts(self, mock_run):
        mock_run.return_value = self.output
        result = audit.check_account_lockout_threshold()
        self.assertEqual(result["status"], "PASS")

    @patch("audit.run_command", side_effect=RuntimeError("permission denied"))
    def test_command_error_becomes_not_checked(self, mock_run):
        result = audit.check_minimum_password_length()
        self.assertEqual(result["status"], "NOT CHECKED")


if __name__ == "__main__":
    unittest.main()