import assert from "node:assert/strict";
import { describe, it } from "node:test";

import { formFields, forms, Payload } from "../src/index.ts";

const PAGE = `<!doctype html><html><head><style>form{display:inline}</style></head><body>
<!-- <form action="/commented"><input type="hidden" name="csrf" value="no"></form> -->
<form method="post" action="/sessions/s1/revoke"><input type="hidden" name="csrf" value="t1"><input type="hidden" name="service" value="up"><input type="hidden" name="tool" value=""><button>Revoke</button></form>
<form method="post" action="/sessions/s1/revoke"><input type="hidden" name="csrf" value="t2"><input type="hidden" name="service" value="down"><input type="hidden" name="tool" value="read"></form>
<form method=post action='/r/a&amp;b/approve'><input type=hidden name=csrf value="x&quot;y&#39;&#x41;"><input type="radio" name="mode" value="once"><input name="minutes" value="15"></form>
<script>document.write('<form action="/scripted">')</script>
<form action="/unclosed"><INPUT TYPE="HIDDEN" NAME="csrf" VALUE="last">
</body></html>`;

describe("forms", () => {
  it("reads every form's action, method and hidden fields only", () => {
    assert.deepEqual(forms(PAGE), [
      { action: "/sessions/s1/revoke", method: "post", fields: { csrf: "t1", service: "up", tool: "" } },
      { action: "/sessions/s1/revoke", method: "post", fields: { csrf: "t2", service: "down", tool: "read" } },
      { action: "/r/a&b/approve", method: "post", fields: { csrf: "x\"y'A" } },
      { action: "/unclosed", method: "get", fields: { csrf: "last" } },
    ]);
  });

  it("reads a Payload", () => {
    const page = new Payload(new TextEncoder().encode(PAGE), "text/html; charset=utf-8");
    assert.equal(forms(page).length, 4);
  });

  it("picks a form by action and hidden fields", () => {
    assert.deepEqual(formFields(PAGE, "/sessions/s1/revoke"), { csrf: "t1", service: "up", tool: "" });
    assert.equal(formFields(PAGE, "/sessions/s1/revoke", { service: "down" })["csrf"], "t2");
    assert.throws(() => formFields(PAGE, "/sessions/s1/revoke", { service: "gone" }), /no form posts to/);
    assert.throws(() => formFields(PAGE, "/commented"), /no form posts to/);
    assert.throws(() => formFields(PAGE, "/scripted"), /no form posts to/);
  });

  it("returns a copy the caller can extend", () => {
    const fields = formFields(PAGE, "/r/a&b/approve");
    fields["mode"] = "once";
    assert.equal(formFields(PAGE, "/r/a&b/approve")["mode"], undefined);
  });
});
