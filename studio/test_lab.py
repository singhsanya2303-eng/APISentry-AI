import unittest
from lab_check import check, unique


class Lab(unittest.TestCase):
    def setUp(self):
        self.workspace = dict(capture_project="orders",keys={"f"*64:"viewer"},
                              dsn="host=localhost dbname=fixture")
        self.route = dict(project="orders",sha256="a"*64,channel="c"*32)

    def test_isolated(self):
        self.assertEqual(check({"trial":self.workspace},[self.route]),
                         dict(workspaces=1,trusted=0,network_tested=False))

    def test_cross_scope_and_unmapped(self):
        for override in (dict(sha256="f"*64),dict(project="unknown")):
            with self.assertRaises(ValueError):
                check({"trial":self.workspace},[dict(self.route,**override)])
        with self.assertRaises(ValueError):
            unique([("project","a"),("project","b")])
