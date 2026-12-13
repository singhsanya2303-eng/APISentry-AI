import hashlib,json, tempfile,time,unittest
from pathlib import Path
from unittest.mock import patch

try:
    from fastapi.testclient import TestClient
    import psycopg
    from hosted import build
    from review_gateway import ROUTES,prepare
    from test_operations import fixtures
except ImportError:
    TestClient=None


@unittest.skipUnless(TestClient,"requires optional hosted dependencies")
class ReviewTests(unittest.TestCase):
    def setUp(self):
        folder=tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.keys,c=fixtures()
        c["one"].pop("simulation")
        c["one"].update(dsn="host=example.invalid dbname=first",models={"origin":"https://model.invalid","api_key":"upstream-test-marker"})
        self.client=TestClient(build(c,Path(folder.name),False))
        self.addCleanup(self.client.close)
        self.body={"minutes":60,"end":int(time.time()*1000)}
    def request(self,check="bola",body=None,who=0):
        return self.client.post("/review/"+check,json=self.body if body is None else body,headers={"X-Studio-Key":self.keys[who]})

    @patch("review_gateway.send_http")
    def test_viewer_and_workspace_boundaries(self,send):
        self.assertEqual(self.request(who=1).status_code,403)
        self.assertEqual(self.request(who=2).status_code,404)
        self.assertEqual(self.request("other").status_code,404)
        self.assertFalse(send.called)

    @patch("review_gateway.send_http")
    def test_sanitized_result(self,send):
        send.return_value={"analyzed_event_count":1,"missing_actor_count":0,"evidences":[{"actor_id":"private-marker","request_ids":["private-marker"],"distinct_object_count":4}],"other":"private-marker"}
        res=self.request()
        self.assertEqual(res.status_code,200)
        self.assertNotIn("marker",res.text)
        self.assertNotIn(self.keys[0],res.text)
        self.assertEqual(res.json()["evidences"][0]["distinct_object_count"],4)
        self.assertTrue(send.call_args.args[0].startswith("https://model.invalid/api/v1/security/bola/window?"))
        self.assertEqual(send.call_args.args[2]["X-API-Key"],"upstream-test-marker")

    @patch("review_gateway.send_http")
    def test_all_contracts(self,send):
        send.return_value={"summary":{},"limits":{},"detection":{"total_events_analyzed":1},"mitigation":{"outcomes":[{"status":"persisted","decision":{"decision":"monitor"}}]}}
        for key in ROUTES:
            body={"cluster":{"feature_vectors":[[1],[2],[3]]},"payload":{"payloads":["sample"]},"token":{"features":{"count":1}}}.get(key,self.body)
            self.assertEqual(self.request(key,body).status_code,200,key)
            call=send.call_args.args
            self.assertTrue(call[0].startswith("https://model.invalid/api/v1/security/"))
            self.assertEqual(call[1],"POST" if key in {"cluster","payload","token"} else "GET")
        self.assertEqual(send.call_count,10)

    @patch("review_gateway.send_http")
    def test_invalid_input_does_not_dispatch(self,send):
        for name,body in [("trend",{"minutes":1,"end":0}),("token",{"features":{"unknown":"text"}}),("cluster",{"feature_vectors":[[1],[2],[]]}),("payload",{"payloads":[""]}),("bola",[]) ]:
            self.assertEqual(self.request(name,body).status_code,422)
        self.assertEqual(self.request("payload",{"payloads":["x"*270000]}).status_code,413)
        self.assertFalse(send.called)

    @patch("review_gateway.send_http")
    def test_rate_limit_and_no_error_echo(self,send):
        send.side_effect=RuntimeError("private-marker")
        res=self.request()
        self.assertEqual(res.status_code,502)
        self.assertNotIn("private-marker",res.text)
        self.assertEqual(self.request().status_code,429)
        self.assertEqual(send.call_count,1)

    @patch("review_gateway.send_http")
    def test_untrusted_fields_removed(self,send):
        send.return_value={"results":[{"label":"benign","raw":"private-marker"}]}
        res=self.request("payload",{"payloads":["ok"],"url":"private-marker","include_raw":True})
        self.assertEqual(res.status_code,200)
        self.assertNotIn("private-marker",str(send.call_args))
        self.assertNotIn("private-marker",res.text)

    @patch("review_gateway.send_http")
    def test_model_outage_does_not_leak_errors(self,send):
        failure=ValueError("private-marker")
        failure.upstream_status=503
        send.side_effect=failure
        for check,body in [("cluster",{"feature_vectors":[[1],[2],[3]]}),("token",{"features":{"count":1}}),("payload",{"payloads":["sample"]})]:
            result=self.request(check,body)
            self.assertEqual(result.status_code,503)
            self.assertNotIn("private-marker",result.text)
