"""Required native Windows NTFS trusted launcher fixture (never silently skips)."""
import argparse,json,os,socket,subprocess,sys,tempfile,unittest
from pathlib import Path
from windows_directory import LocalDirectory,Unknown
from trusted_launch import launch,AUTH,UNKNOWN,exclusive_server_class

class Native(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(prefix="ap-trusted-native-")
        self.addCleanup(self.tmp.cleanup)
        self.path=Path(self.tmp.name)
        self.one=self.path/'a';self.two=self.path/'b'
        for root in (self.one,self.two):
            root.mkdir()
            subprocess.run([GIT,'init','--template=','-q',str(root)],check=True,timeout=10,capture_output=True)
    def status(self,out,expected):
        self.assertEqual(out['worktree_status'],'unknown')
        self.assertEqual(out['evidence_kind'],'trusted_cooperative_child_context')
        self.assertEqual(out['attestation_status'],expected)
        self.assertEqual(set(out),{'diagnostic_schema_version','evidence_kind','worktree_status','attestation_status','reason'})
        raw=json.dumps(out)
        self.assertNotIn(str(self.path),raw)
    def test_physical_identity(self):
        with LocalDirectory(str(self.one)) as a,LocalDirectory(str(self.one)) as b,LocalDirectory(str(self.two)) as c:
            self.assertEqual(a.identity,b.identity)
            self.assertNotEqual(a.identity,c.identity)
            a.recheck()
    def test_ipv4_ipv6_trusted_child(self):
        for address in ('127.0.0.1','::1'):
            with self.subTest(address=address): self.status(launch(str(self.one),GIT,address),AUTH)
    def test_wrong_cwd_and_not_git_root(self):
        self.status(launch(str(self.one),GIT,fixture_cwd=str(self.two)),UNKNOWN)
        nested=self.one/'nested';nested.mkdir()
        self.status(launch(str(nested),GIT),UNKNOWN)
        plain=self.path/'plain';plain.mkdir()
        self.status(launch(str(plain),GIT),UNKNOWN)
    def test_exclusive_listener_rejects_competing_bind(self):
        for address,family in (('127.0.0.1',socket.AF_INET),('::1',socket.AF_INET6)):
            with self.subTest(address=address),exclusive_server_class(address)((address,0),None) as server:
                self.assertEqual(server.socket.getsockopt(socket.SOL_SOCKET,socket.SO_EXCLUSIVEADDRUSE),1)
                with socket.socket(family,socket.SOCK_STREAM) as contender:
                    contender.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
                    with self.assertRaises(OSError): contender.bind((address,server.server_port))
    def test_child_terminated(self):
        self.status(launch(str(self.one),GIT,fixture_kill_after_ready=True),UNKNOWN)
    def test_replaced_path(self):
        path=self.path/'replace';path.mkdir();old=self.path/'old'
        with LocalDirectory(str(path)) as original:
            path.rename(old);path.mkdir()
            with self.assertRaises(Unknown): original.recheck()
    def test_junction_rejected(self):
        link=self.path/'junction'
        shell=str(Path(os.environ['SystemRoot'])/'System32'/'cmd.exe')
        subprocess.run([shell,'/d','/c','mklink','/J',str(link),str(self.one)],check=True,capture_output=True,timeout=5)
        try:
            with self.assertRaises(Unknown):
                with LocalDirectory(str(link)): pass
            self.status(launch(str(link),GIT),UNKNOWN)
        finally:
            link.rmdir()
    def test_cli_contract(self):
        path=Path(__file__).with_name('trusted_launch.py')
        p=subprocess.run([sys.executable,'-E','-s','-S','-B',str(path),'--project',str(self.one),'--git',GIT],capture_output=True,timeout=20)
        self.assertEqual(p.returncode,4,p.stderr)
        self.status(json.loads(p.stdout),AUTH)
        p=subprocess.run([sys.executable,'-E','-s','-S','-B',str(path),'--project',str(self.path),'--git',GIT],capture_output=True,timeout=20)
        self.assertEqual(p.returncode,2,p.stderr)
        self.status(json.loads(p.stdout),UNKNOWN)

if __name__=='__main__':
    if os.name!='nt': raise SystemExit('Native Windows execution required; not skipped')
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--git',required=True,help='absolute path to trusted git.exe')
    GIT=str(Path(p.parse_args().git).resolve(strict=True))
    suite=unittest.defaultTestLoader.loadTestsFromTestCase(Native)
    run=unittest.TextTestRunner(verbosity=2).run(suite)
    raise SystemExit(0 if run.wasSuccessful() and run.testsRun==8 and not run.skipped else 1)
