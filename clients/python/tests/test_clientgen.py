"""scripts/clientgen: what it accepts, what it refuses, and the code it writes."""

import copy
import email.message
import importlib.machinery
import importlib.util
import io
import json
import shutil
import sys
import tempfile
import unittest
import urllib.response
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent.parent
sys.path.insert(0, str(HERE.parent))

import boopie_client  # noqa: E402,F401  (the package generated modules import from)

loader = importlib.machinery.SourceFileLoader("clientgen", str(ROOT / "scripts" / "clientgen"))
spec = importlib.util.spec_from_loader("clientgen", loader)
clientgen = importlib.util.module_from_spec(spec)
loader.exec_module(clientgen)

S = "smithy.api#"
NS = "example.things#"

MODEL = {
    "smithy": "2.0",
    "shapes": {
        NS + "ThingService": {
            "type": "service",
            "version": "2026-01-01",
            "operations": [{"target": NS + "GetThing"}, {"target": NS + "PutThing"}],
            "errors": [{"target": NS + "Oops"}],
            "traits": {"aws.protocols#restJson1": {}, S + "documentation": "Things."},
        },
        NS + "GetThing": {
            "type": "operation",
            "input": {"target": NS + "GetThingInput"},
            "output": {"target": NS + "GetThingOutput"},
            "errors": [{"target": NS + "Missing"}],
            "traits": {S + "http": {"method": "GET", "uri": "/things/{id}/{rest+}?fixed=1&flag"}, S + "readonly": {}},
        },
        NS + "GetThingInput": {
            "type": "structure",
            "members": {
                "id": {"target": S + "String", "traits": {S + "httpLabel": {}, S + "required": {}}},
                "rest": {"target": S + "String", "traits": {S + "httpLabel": {}, S + "required": {}}},
                "q": {"target": S + "String", "traits": {S + "httpQuery": "q"}},
                "trace": {"target": S + "String", "traits": {S + "httpHeader": "X-Trace"}},
            },
        },
        NS + "GetThingOutput": {
            "type": "structure",
            "members": {
                "etag": {"target": S + "String", "traits": {S + "httpHeader": "ETag"}},
                "text": {"target": S + "String", "traits": {S + "httpPayload": {}, S + "required": {}}},
            },
        },
        NS + "PutThing": {
            "type": "operation",
            "input": {"target": NS + "PutThingInput"},
            "output": {"target": S + "Unit"},
            "traits": {S + "http": {"method": "PUT", "uri": "/things", "code": 204}},
        },
        NS + "PutThingInput": {
            "type": "structure",
            "members": {"data": {"target": NS + "Data", "traits": {S + "httpPayload": {}}}},
        },
        NS + "Data": {"type": "blob", "traits": {S + "mediaType": "application/x-thing"}},
        NS + "Missing": {
            "type": "structure",
            "members": {"message": {"target": S + "String"}},
            "traits": {S + "error": "client", S + "httpError": 404},
        },
        NS + "Oops": {
            "type": "structure",
            "members": {"message": {"target": S + "String"}},
            "traits": {S + "error": "server"},
        },
    },
}


def services(model, forms=()):
    return clientgen.read_services(clientgen.Model(model), set(forms))


class Accepts(unittest.TestCase):
    def test_reads_bindings_errors_and_uri(self):
        (svc,) = services(MODEL)
        self.assertEqual((svc.module, svc.client_name), ("thing", "ThingServiceClient"))
        get, put = svc.operations
        self.assertEqual(get.path, ["/things/", ("label", "id", False), "/", ("label", "rest", True)])
        self.assertEqual(get.query, [("fixed", "1"), ("flag", "")])
        self.assertEqual(svc.get_routes, [["things", None, None]])
        self.assertEqual([e.name for e in get.errors], ["Missing", "Oops"])
        self.assertEqual(svc.errors[NS + "Oops"].status, 500)
        self.assertEqual((put.code, put.inputs[0].content_type), (204, "application/x-thing"))

    def test_typescript_names_and_shape(self):
        (svc,) = services(MODEL)
        text = clientgen.ts_module(svc, "d" * 64)
        self.assertTrue(text.startswith(clientgen.TS_HEADER + "\n"))
        self.assertIn("// Inputs: sha256:" + "d" * 64, text)
        self.assertIn("getThing(input: GetThingInput, options?: CallOptions): Promise<GetThingOutput>", text)
        self.assertIn("putThing(input: PutThingInput = {}, options?: CallOptions)", text)
        self.assertIn('{ kind: "query", member: "q", name: "q", required: false }', text)
        self.assertIn("export type PutThingOutput = Record<string, never>;", text)
        self.assertNotIn("FormInput", text, "only the types it uses are imported")

    def test_python_module_runs(self):
        (svc,) = services(MODEL)
        text = clientgen.py_module(svc, "d" * 64)
        self.assertTrue(text.startswith(clientgen.PY_HEADER + "\n"))
        module = load(text)
        seen = []

        def reply(request):
            seen.append(request)
            return 200, {"ETag": '"v1"', "Content-Type": "text/plain"}, b"hello"

        client = module.ThingServiceClient("https://things.example.com/base", opener=FakeOpener(reply))
        out = client.get_thing(id="a b", rest="x/y z", q="1&2", trace="t-1")
        req = seen[0]
        self.assertEqual(
            req.full_url, "https://things.example.com/base/things/a%20b/x/y%20z?fixed=1&flag&q=1%262"
        )
        self.assertEqual(req.get_header("X-trace"), "t-1")
        self.assertEqual((out.etag, out.text.text()), ('"v1"', "hello"))

        def missing(request):
            return 404, {"Content-Type": "text/html"}, b"<p>gone</p>"

        client = module.ThingServiceClient("https://things.example.com", opener=FakeOpener(missing))
        with self.assertRaises(module.Missing) as ctx:
            client.get_thing(id="a", rest="b")
        self.assertEqual(ctx.exception.server_message(), "gone")

        def empty(request):
            seen.append(request)
            return 204, {}, b""

        client = module.ThingServiceClient("https://things.example.com", opener=FakeOpener(empty))
        client.put_thing(data=b"\x00\x01")
        self.assertEqual(seen[-1].get_method(), "PUT")
        self.assertEqual(seen[-1].get_header("Content-type"), "application/x-thing")
        self.assertEqual(seen[-1].get_header("Origin"), "https://things.example.com")

    def test_names(self):
        self.assertEqual(clientgen.snake("DenyListRemovePsk"), "deny_list_remove_psk")
        self.assertEqual(clientgen.snake("GetHTTPThing"), "get_http_thing")
        self.assertEqual(clientgen.py_ident("from"), "from_")
        self.assertEqual(clientgen.lower_camel("GetIndex"), "getIndex")


class Refuses(unittest.TestCase):
    def assert_refused(self, model, pattern, forms=()):
        with self.assertRaisesRegex(clientgen.GenError, pattern):
            services(model, forms)

    def test_a_json_body_member(self):
        model = copy.deepcopy(MODEL)
        model["shapes"][NS + "GetThingInput"]["members"]["body"] = {"target": S + "String"}
        self.assert_refused(model, "bound to the JSON body")

    def test_unsupported_traits(self):
        model = copy.deepcopy(MODEL)
        model["shapes"][NS + "GetThingInput"]["members"]["all"] = {
            "target": S + "String",
            "traits": {S + "httpQueryParams": {}},
        }
        self.assert_refused(model, "httpQueryParams is not supported")
        model = copy.deepcopy(MODEL)
        model["shapes"][NS + "ThingService"]["traits"][S + "httpBearerAuth"] = {}
        self.assert_refused(model, "httpBearerAuth is not supported")
        model = copy.deepcopy(MODEL)
        model["shapes"][NS + "Data"]["traits"][S + "streaming"] = {}
        self.assert_refused(model, "streaming is not supported")

    def test_a_label_without_a_member(self):
        model = copy.deepcopy(MODEL)
        model["shapes"][NS + "PutThing"]["traits"][S + "http"]["uri"] = "/things/{nope}"
        self.assert_refused(model, r"URI label \{nope\} has no @httpLabel member")

    def test_an_error_with_more_than_a_message(self):
        model = copy.deepcopy(MODEL)
        model["shapes"][NS + "Oops"]["members"]["code"] = {"target": S + "String"}
        self.assert_refused(model, "carry only a string `message` member")

    def test_no_restjson1_service(self):
        model = copy.deepcopy(MODEL)
        del model["shapes"][NS + "ThingService"]["traits"]["aws.protocols#restJson1"]
        self.assert_refused(model, "no aws.protocols#restJson1 service")

    def test_an_unknown_form_payload(self):
        self.assert_refused(MODEL, "no operation sends as a payload", forms=[NS + "Nope"])
        self.assert_refused(MODEL, "no operation sends as a payload", forms=[S + "String"])
        model = copy.deepcopy(MODEL)
        model["shapes"][NS + "Data"]["type"] = "string"
        self.assert_refused(model, "must be a blob", forms=[NS + "Data"])


class Digest(unittest.TestCase):
    def test_covers_config_script_and_model_sources(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "scripts").mkdir()
            shutil.copy(ROOT / "scripts" / "clientgen", root / "scripts" / "clientgen")
            (root / "model").mkdir()
            (root / "model" / "a.smithy").write_text("namespace a\n")
            (root / "model" / "notes.txt").write_text("ignored")
            (root / "smithy-build.json").write_text(json.dumps({"version": "1.0", "sources": ["model"]}))
            self.assertEqual(
                clientgen.input_files(root), ["model/a.smithy", "scripts/clientgen", "smithy-build.json"]
            )
            first = clientgen.inputs_digest(root)
            (root / "model" / "notes.txt").write_text("still ignored")
            self.assertEqual(clientgen.inputs_digest(root), first)
            (root / "model" / "a.smithy").write_text("namespace b\n")
            self.assertNotEqual(clientgen.inputs_digest(root), first)


# ---- helpers ----


def load(text):
    """Import generated text as a module of boopie_client, as regen-server installs it."""
    tmp = tempfile.mkdtemp()
    path = Path(tmp) / "thing.py"
    path.write_text(text)
    spec = importlib.util.spec_from_file_location("boopie_client._clientgen_thing", path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    shutil.rmtree(tmp)
    return module


class FakeOpener:
    def __init__(self, reply):
        self.reply = reply

    def open(self, request, timeout=None):
        status, headers, body = self.reply(request)
        message = email.message.Message()
        for key, value in headers.items():
            message[key] = value
        return urllib.response.addinfourl(io.BytesIO(body), message, request.full_url, status)


if __name__ == "__main__":
    unittest.main()
