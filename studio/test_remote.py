import json
import secrets
import sqlite3
import tempfile
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient
from remote_collector import receiver, location, sha, flush, LIMIT
from studio_capture import initialize


def sample(i):
    return [f"{i:032x}",time.time(),"GET","/orders/42","e"*20,200,1.25,"a"*20,1]


class Remote(unittest.TestCase):
    def setUp(self):
        tmp = self.enterContext(tempfile.TemporaryDirectory())
        self.enterContext(patch.object(Path,"home",return_value=Path(tmp)))
        self.tokens = [secrets.token_hex(32) for _ in range(2)]
        self.cfg = [dict(project=name,channel=secrets.token_hex(16),sha256=sha(self.tokens[i].encode()),
                         trust=bool(i)) for i,name in enumerate(("alpha","beta"))]
        self.start()

    def start(self):
        self.client = self.enterContext(TestClient(receiver(self.cfg),base_url="https://testserver"))

    def send(self,rows,i=0,token=None):
        return self.client.post("/v1/events",json=[self.cfg[i]["channel"],rows],
                                headers={"Authorization":"Bearer "+(token or self.tokens[i])}).status_code

    def stored(self,name="alpha"):
        with closing(sqlite3.connect(location(name))) as db:
            return db.execute("SELECT path,actor,policy FROM events").fetchall()

    def test_revoke_and_routing(self):
        self.assertEqual(self.send([sample(1)],token=self.tokens[1]),403)
        self.assertEqual(self.send([sample(1)],token="b"*64),401)
        self.cfg[0]["sha256"]=sha(("d"*64).encode())
        self.start()
        self.assertEqual(self.send([sample(1)]),401)
        self.assertEqual(self.stored(),[])
        self.assertEqual(self.stored("beta"),[])

    def test_atomic_conflict(self):
        a=sample(1)
        self.assertEqual(self.send([a]),200)
        self.start()
        self.assertEqual(self.send([a]),200)
        a[5]=401
        self.assertEqual(self.send([sample(2),a]),409)
        self.assertEqual(self.stored(),[("/orders/42",None,None)])
        self.assertEqual(self.send([a],1),200)
        self.assertEqual(self.stored("beta"),[("/orders/42","a"*20,1)])

    def test_capacity(self):
        self.cfg[0]["capacity"]=1
        self.start()
        self.assertEqual(self.send([sample(1),sample(2)]),429)
        self.assertEqual(self.stored(),[])
        a=sample(3)
        self.assertEqual(self.send([a]),200)
        self.assertEqual(self.send([a]),200)
        self.assertEqual(self.send([sample(4)]),429)
        self.assertEqual(self.send([sample(4)],1),200)

    def test_quota(self):
        self.cfg[0]["budget"]=1
        self.start()
        with patch("remote_collector.time.time",return_value=time.time()):
            a=sample(1)
            self.assertEqual(self.send([a]),200)
            self.start()
            self.assertEqual(self.send([a]),429)
            self.assertEqual(self.send([a],1),200)

    def test_validation(self):
        for idx,value in [(1,time.time()-3700),(1,time.time()+60),(2,"SECRET"),
                          (3,"/orders?key=x"),(3,"/custom"),(4,"raw"),(5,True),
                          (6,-1),(7,"raw"),(8,True)]:
            row=sample(1)
            row[idx]=value
            self.assertEqual(self.send([sample(2),row]),422)
        self.assertEqual(self.send([sample(1)]*101),422)
        self.assertEqual(self.stored(),[])
        headers={"Authorization":"Bearer "+self.tokens[0],"Content-Type":"application/json"}
        for data,status in [(b"[",400),(b" "* (LIMIT+1),413)]:
            self.assertEqual(self.client.post("/v1/events",content=data,headers=headers).status_code,status)
        self.assertEqual(self.client.post("http://testserver/v1/events",headers=headers).status_code,400)

    def test_config(self):
        for key in ["project","channel","sha256"]:
            with self.assertRaises(ValueError):
                receiver([self.cfg[0],dict(self.cfg[1],**{key:self.cfg[0][key]})])
        with self.assertRaises(ValueError):
            receiver([dict(self.cfg[0],channel="c"*32)])

    def test_sender_retry(self):
        path=location("sender")
        initialize(path)
        with closing(sqlite3.connect(path)) as db,db:
            db.execute("INSERT INTO events VALUES(?,?,?,?,?,?,?,?)",sample(1)[1:])
        args=["sender","http://example.invalid",self.cfg[0]["channel"],self.tokens[0]]
        with self.assertRaises(ValueError):
            flush(*args)
        args[1]="https://example.invalid"
        with patch("remote_collector.http.client.HTTPSConnection") as factory:
            conn=factory.return_value
            reply=conn.getresponse.return_value
            reply.status=200
            reply.read.return_value=b'{}'
            with self.assertRaises(OSError):
                flush(*args)
            data=conn.request.call_args.args[2]
            self.assertNotIn(args[-1].encode(),data)
            with self.assertRaises(PermissionError):
                flush("sender","https://different.invalid",*args[2:])
            reply.read.return_value=json.dumps({"accepted":sha(data)}).encode()
            self.assertEqual(flush(*args)["sent"],1)
            self.assertEqual(conn.request.call_args.args[2],data)
            self.assertEqual(flush(*args)["sent"],0)

    def test_concurrent(self):
        batches=[([sample(i*100+j) for j in range(100)],i%2) for i in range(24)]
        before=time.perf_counter()
        with ThreadPoolExecutor(max_workers=8) as pool:
            results=list(pool.map(lambda args:self.send(*args),batches*2))
        self.assertEqual(results,[200]*48)
        for project in ("alpha","beta"):
            self.assertEqual(len(self.stored(project)),1200)
        print("Relay fixture 8 workers, 4800 submitted, 2400 unique, 1200 each, seconds",
              round(time.perf_counter()-before,3))

    def test_secret_file(self):
        import os
        from remote_collector import configured
        file = Path.home()/"receivers.json"
        file.write_text(json.dumps(self.cfg))
        with patch.dict(os.environ,{"APISENTRY_RECEIVER_FILE":str(file)},clear=True):
            self.assertIsNotNone(configured())
            os.environ["APISENTRY_RECEIVERS"]="[]"
            with self.assertRaises(ValueError):
                configured()

    def test_shrinking_after_pressure(self):
        from remote_collector import Backpressure
        path=location("sender")
        initialize(path)
        with closing(sqlite3.connect(path)) as db,db:
            db.executemany("INSERT INTO events VALUES(?,?,?,?,?,?,?,?)",[sample(i)[1:] for i in range(3)])
        args=["sender","https://example.invalid",self.cfg[0]["channel"],self.tokens[0]]
        with patch("remote_collector.http.client.HTTPSConnection") as factory:
            conn=factory.return_value
            reply=conn.getresponse.return_value
            reply.status=429
            with self.assertRaises(Backpressure):
                flush(*args)
            reply.status=200
            reply.read.side_effect=lambda n: json.dumps({"accepted":sha(conn.request.call_args.args[2])}).encode()
            self.assertEqual(flush(*args,limit=1)["pending"],2)
            self.assertEqual(flush(*args,limit=2)["pending"],0)
