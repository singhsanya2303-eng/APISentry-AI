from pathlib import Path
import secrets
import tempfile
import time
import unittest
from unittest.mock import Mock, patch
from fastapi.testclient import TestClient
from operations import deliver
from push_receiver import build
from push_adapter import PushAdapter, NOTICE


class Ingress(unittest.TestCase):
    def setUp(self):
        tmp = self.enterContext(tempfile.TemporaryDirectory())
        path = Path(tmp)/"receipts.sqlite3"
        self.keys = {name: secrets.token_hex(32) for name in ("alpha","beta")}
        self.provider = Mock(return_value="accepted")
        self.client = self.enterContext(TestClient(build(path,self.keys,self.provider),
                                                   base_url="https://testserver"))
        self.adapter = PushAdapter(path,self.keys,self.provider)
        self.device = secrets.token_hex(16)
        self.event = secrets.token_hex(32)
        now = int(time.time())
        self.adapter.consent("alpha", self.device, True, now-10)
        with patch("operations.send_http") as send:
            deliver("webhook",dict(url="https://testserver/v1/alerts/alpha",signing_key=self.keys["alpha"]),
                    dict(event=self.event,workspace="alpha",at=now,rules=["private"]))
        self.url,_,self.headers,self.body = send.call_args.args

    def test_scope_replay_and_projection(self):
        for url, code in ((self.url.replace("alpha","beta"),403),(self.url,200),(self.url,200)):
            response = self.client.post(url, headers=self.headers,content=self.body)
            self.assertEqual(response.status_code,code)
            self.assertNotIn("private",response.text)
        self.provider.assert_called_once_with(self.device, NOTICE, self.event)

    def test_revoke_before_delivery(self):
        self.adapter.consent("alpha",self.device,False,int(time.time()))
        self.assertEqual(self.client.post(self.url,headers=self.headers,content=self.body).status_code,200)
        self.provider.assert_not_called()

    def test_bad_envelope(self):
        for url, body, code in ((self.url,b"x"*16385,413),(self.url,self.body+b" ",403),
                                (self.url.replace("https","http"),self.body,400)):
            self.assertEqual(self.client.post(url,headers=self.headers,content=body).status_code,code)
        self.provider.assert_not_called()
