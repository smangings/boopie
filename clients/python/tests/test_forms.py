import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from boopie_client import PageForm, Payload, form_fields, forms  # noqa: E402

PAGE = """<!doctype html><html><head><style>form{display:inline}</style></head><body>
<!-- <form action="/commented"><input type="hidden" name="csrf" value="no"></form> -->
<form method="post" action="/sessions/s1/revoke"><input type="hidden" name="csrf" value="t1"><input type="hidden" name="service" value="up"><input type="hidden" name="tool" value=""><button>Revoke</button></form>
<form method="post" action="/sessions/s1/revoke"><input type="hidden" name="csrf" value="t2"><input type="hidden" name="service" value="down"><input type="hidden" name="tool" value="read"></form>
<form method=post action='/r/a&amp;b/approve'><input type=hidden name=csrf value="x&quot;y&#39;&#x41;"><input type="radio" name="mode" value="once"><input name="minutes" value="15"></form>
<script>document.write('<form action="/scripted">')</script>
<form action="/unclosed"><INPUT TYPE="HIDDEN" NAME="csrf" VALUE="last">
</body></html>"""


class Forms(unittest.TestCase):
    def test_reads_every_form_and_hidden_fields_only(self):
        self.assertEqual(
            forms(PAGE),
            [
                PageForm("/sessions/s1/revoke", "post", {"csrf": "t1", "service": "up", "tool": ""}),
                PageForm("/sessions/s1/revoke", "post", {"csrf": "t2", "service": "down", "tool": "read"}),
                PageForm("/r/a&b/approve", "post", {"csrf": "x\"y'A"}),
                PageForm("/unclosed", "get", {"csrf": "last"}),
            ],
        )

    def test_reads_a_payload(self):
        self.assertEqual(len(forms(Payload(PAGE.encode(), "text/html; charset=utf-8"))), 4)

    def test_picks_by_action_and_fields(self):
        self.assertEqual(form_fields(PAGE, "/sessions/s1/revoke"), {"csrf": "t1", "service": "up", "tool": ""})
        self.assertEqual(form_fields(PAGE, "/sessions/s1/revoke", {"service": "down"})["csrf"], "t2")
        for action, match in (("/sessions/s1/revoke", {"service": "gone"}), ("/commented", None), ("/scripted", None)):
            with self.assertRaisesRegex(LookupError, "no form posts to"):
                form_fields(PAGE, action, match)

    def test_returns_a_copy(self):
        fields = form_fields(PAGE, "/r/a&b/approve")
        fields["mode"] = "once"
        self.assertNotIn("mode", form_fields(PAGE, "/r/a&b/approve"))


if __name__ == "__main__":
    unittest.main()
