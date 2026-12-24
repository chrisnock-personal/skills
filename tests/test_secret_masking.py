"""Secret masking in the incident report and the docker problem finder. Every value here is made up."""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "skills" / "incident-report" / "scripts"))
sys.path.insert(0, str(ROOT / "skills" / "docker-selfhost-problem-finder" / "scripts"))

import mask  # noqa: E402
from mask import hide_key_blocks  # noqa: E402
import redact  # noqa: E402

PEM = "-----BEGIN RSA PRIVATE KEY-----\nMIIBOgIBAAJBAKj34GkxFhD\n-----END RSA PRIVATE KEY-----"


def report(text):
    return mask.mask(text, share=False)


def docker(text):
    return redact.Redactor()(text)


class IncidentMaskTests(unittest.TestCase):
    def test_pass_setting_with_spaces_in_quotes(self):
        out = report("DB_PASS='two words here'")
        self.assertNotIn("two words", out)
        self.assertIn("[hidden]", out)

    def test_set_cookie_line(self):
        out = report("Set-Cookie: sessionid=Ab12Cd34Ef56")
        self.assertNotIn("Ab12Cd34Ef56", out)

    def test_mysql_dash_p_value(self):
        out = report("mysql -pExamplePw99 -h db.internal")
        self.assertNotIn("ExamplePw99", out)

    def test_curl_user_password(self):
        out = report("curl -u admin:ExamplePw99 https://api.example.net/status")
        self.assertNotIn("ExamplePw99", out)
        self.assertIn("admin:", out)

    def test_was_phrase_hides_value(self):
        out = report("the password was ExamplePw99")
        self.assertNotIn("ExamplePw99", out)

    def test_escaped_quote_inside_quoted_value(self):
        out = report('password="ab\\"cd-tail"')
        self.assertNotIn("cd-tail", out)

    def test_aws_access_key_id(self):
        out = report("key id AKIAABCD1234EFGH5678 in use")
        self.assertNotIn("AKIAABCD1234EFGH5678", out)

    def test_pem_private_key_block(self):
        out = report(PEM)
        self.assertNotIn("MIIBOg", out)
        self.assertNotIn("BEGIN RSA", out)

    def test_slack_webhook_path(self):
        out = report("posted to https://hooks.slack.com/services/T000/B000/exampleSecretPath")
        self.assertNotIn("exampleSecretPath", out)

    def test_quoted_mysql_password_with_spaces(self):
        out = report("mysql -p'two words zz' -h db.internal")
        self.assertNotIn("words", out)
        self.assertNotIn("zz", out)

    def test_quoted_curl_password_with_spaces(self):
        out = report("curl -u admin:'pw with space' https://api.example.net")
        self.assertNotIn("space", out)

    def test_quoted_curl_argument_with_spaces_single_quotes(self):
        out = report("curl -u 'admin:two words zz' https://api.example.net")
        self.assertNotIn("words", out)
        self.assertNotIn("zz'", out)

    def test_quoted_curl_argument_with_spaces_double_quotes(self):
        out = report('curl -u "admin:two words zz" https://api.example.net')
        self.assertNotIn("words", out)
        self.assertNotIn("zz\"", out)

    def test_quoted_curl_argument_keeps_its_quotes(self):
        self.assertEqual(report("curl -u 'admin:two words zz' https://api.example.net"),
                         "curl -u 'admin:[hidden]' https://api.example.net")
        self.assertEqual(report('curl -u "admin:two words zz" https://api.example.net'),
                         'curl -u "admin:[hidden]" https://api.example.net')

    def test_url_password_with_question_mark_or_hash_is_hidden(self):
        self.assertNotIn("sszz", mask.mask("postgres://u:pa?sszz@db/x", share=False))
        self.assertNotIn("sszz", mask.mask("postgres://u:pa#sszz@db/x", share=False))
        self.assertNotIn("7zz", mask.mask("redis://:Qx?7zz@host.example.net:6379", share=False))

    def test_url_password_with_at_sign_is_hidden_in_share_mode(self):
        out = mask.mask("postgres://u:p@sszz/wordzz@db/x", share=True)
        self.assertNotIn("sszz", out)
        self.assertNotIn("wordzz", out)

    def test_key_block_with_timestamp_on_every_line(self):
        text = ("Jan 1 10:00:00 host app: -----BEGIN RSA PRIVATE KEY-----\n"
                "Jan 1 10:00:01 host app: MIIBOgIBAAJBAKj34GkxFhD\n"
                "Jan 1 10:00:02 host app: -----END RSA PRIVATE KEY-----\n"
                "Jan 1 10:00:03 host app: service restarted")
        out = hide_key_blocks(text)
        self.assertNotIn("MIIBOg", out)
        self.assertNotIn("END RSA", out)
        self.assertIn("service restarted", out)

    def test_pass_in_ordinary_prose_is_kept(self):
        self.assertEqual(report("Please pass the test suite"), "Please pass the test suite")


class DockerRedactTests(unittest.TestCase):
    def test_mysql_dash_p_value(self):
        out = docker("mysql -pExamplePw99 -h db")
        self.assertNotIn("ExamplePw99", out)

    def test_curl_user_password(self):
        out = docker("curl -u admin:ExamplePw99 https://api.example.net")
        self.assertNotIn("ExamplePw99", out)

    def test_was_phrase_hides_value(self):
        out = docker("the password was ExamplePw99")
        self.assertNotIn("ExamplePw99", out)

    def test_arrow_separator_hides_value(self):
        out = docker("secret => ExamplePw99")
        self.assertEqual(out, "secret => [hidden]")

    def test_url_password_containing_at_sign(self):
        out = docker("postgres://app:p@ss/word@db.example.net/x")
        self.assertNotIn("ss/word", out)
        self.assertNotIn("p@ss", out)

    def test_pem_private_key_block(self):
        out = docker(PEM)
        self.assertNotIn("MIIBOg", out)
        self.assertNotIn("BEGIN RSA", out)

    def test_aws_access_key_id(self):
        out = docker("key id AKIAABCD1234EFGH5678 in use")
        self.assertNotIn("AKIAABCD1234EFGH5678", out)

    def test_slack_webhook_path(self):
        out = docker("https://hooks.slack.com/services/T000/B000/exampleSecretPath")
        self.assertNotIn("exampleSecretPath", out)

    def test_quoted_mysql_password_with_spaces(self):
        out = docker("mysql -p'two words zz' -h db")
        self.assertNotIn("words", out)
        self.assertNotIn("zz'", out)

    def test_quoted_curl_argument_keeps_its_quotes(self):
        self.assertEqual(docker("curl -u 'admin:two words zz' https://api.example.net"),
                         "curl -u 'admin:[hidden]' https://api.example.net")

    def test_url_password_with_question_mark_is_hidden(self):
        out = docker("postgres://u:pa?sszz@db/x")
        self.assertNotIn("sszz", out)

    def test_url_password_with_hash_is_hidden(self):
        out = docker("postgres://u:pa#sszz@db/x")
        self.assertNotIn("sszz", out)

    def test_redis_password_with_question_mark_is_hidden(self):
        out = docker("redis://:Qx?7zz@host.example.net:6379")
        self.assertNotIn("7zz", out)
        self.assertNotIn("Qx", out)

    def test_quoted_curl_argument_with_spaces_single_quotes(self):
        out = docker("curl -u 'admin:two words zz' https://api.example.net")
        self.assertNotIn("words", out)
        self.assertNotIn("zz'", out)

    def test_quoted_curl_argument_with_spaces_double_quotes(self):
        out = docker('curl -u "admin:two words zz" https://api.example.net')
        self.assertNotIn("words", out)
        self.assertNotIn("zz\"", out)

    def test_url_password_with_at_sign_and_query(self):
        out = docker("postgres://u:p@sszz/wordzz@db/x?sslmode=require")
        self.assertNotIn("sszz", out)
        self.assertNotIn("wordzz", out)


if __name__ == "__main__":
    unittest.main()
