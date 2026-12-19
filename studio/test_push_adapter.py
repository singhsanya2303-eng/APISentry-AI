from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import Mock, patch
from operations import deliver
from push_adapter import PushAdapter, NOTICE


class PushTests(TestCase):
    def setUp(self):
        tmp=TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path=Path(tmp.name)/"push.db"
        self.secrets={"alpha":"x"*40,"beta":"y"*40}
        self.device="a"*32
        self.provider=Mock(return_value="accepted")
        self.broker=PushAdapter(self.path,self.secrets,self.provider)

    def emit(self, workspace="alpha", code="1", now=120, changed=False):
        record=dict(workspace=workspace,at=110,event=code*64,rules=["private-label"])
        with patch("operations.send_http") as send:
            deliver("webhook",dict(url="https://fixture.invalid",signing_key=self.secrets[workspace]),record)
        _,_,headers,body=send.call_args.args
        return self.broker.receive(workspace,body+(b" " if changed else b""),headers,now)

    def test_consent_scope_and_restart(self):
        self.assertEqual(self.emit(),[])
        self.broker.consent("alpha",self.device,True,100)
        self.assertEqual(self.emit("beta"),[])
        with self.assertRaises(ValueError):
            self.broker.consent("beta",self.device,True,100)
        self.assertEqual(self.emit(),["accepted"])
        self.broker=PushAdapter(self.path,self.secrets,self.provider)
        self.assertEqual(self.emit(),[])
        self.provider.assert_called_once_with(self.device,NOTICE,"1"*64)
        self.assertNotIn(b"private-label",self.path.read_bytes())
        self.broker.consent("alpha",self.device,False,120)
        self.assertEqual(self.emit(code="2"),[])

    def test_denied_or_late_consent(self):
        self.broker.consent("alpha",self.device,True,111)
        self.assertEqual(self.emit(),[])
        with self.assertRaises(ValueError):
            self.broker.consent("alpha",self.device,1,110)
        self.provider.assert_not_called()

    def test_invalid_token_revoked(self):
        self.provider.return_value="invalid"
        self.broker.consent("alpha",self.device,True,100)
        self.assertEqual(self.emit(),["invalid"])
        self.assertEqual(self.emit(code="2"),[])

    def test_uncertain_not_replayed(self):
        self.provider.side_effect=TimeoutError()
        self.broker.consent("alpha",self.device,True,100)
        self.assertEqual(self.emit(),["uncertain"])
        self.assertEqual(self.emit(),[])
        self.assertEqual(self.provider.call_count,1)

    def test_bad_signature_time_and_configuration(self):
        with self.assertRaises(ValueError):
            PushAdapter(self.path,{"alpha":"x"*40,"beta":"x"*40},self.provider)
        for options in (dict(changed=True),dict(now=100),dict(now=2000)):
            with self.assertRaises(ValueError):
                self.emit(**options)
        self.provider.assert_not_called()
