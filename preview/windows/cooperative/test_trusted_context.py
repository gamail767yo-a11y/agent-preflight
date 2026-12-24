import json,os,secrets,subprocess,unittest
from unittest import mock
from windows_directory import LocalDirectory,Unknown,components
from trusted_launch import label,registration_payload,parse_payload,result,AUTH,GuardedRegistration,launch,close_child,exclusive_server_class
from cooperative_http import Registration
from cooperative_protocol import new_challenge

class TestTrustedPortable(unittest.TestCase):
    def test_strict_paths(self):
        for p in (r'C:\\x',r'C:\project\child','c:\\'):
            if p==r'C:\\x':
                with self.assertRaises(Unknown): components(p)
            else: self.assertEqual(components(p)[0].lower(),'c:\\')
        for p in ('relative',r'\\server\share',r'\\?\C:\x',r'C:x',r'C:\a\..\b',r'C:\a\.',r'C:\con.txt',r'C:\LPT²',r'C:\a:stream',r'C:\a.',r'C:\a ',r'C:/a','C:\\a\\'):
            with self.subTest(path=p),self.assertRaises(Unknown): components(p)
    def test_label_binding(self):
        key=secrets.token_bytes(32);first=secrets.token_bytes(24);second=secrets.token_bytes(24)
        self.assertEqual(label(key,first),label(key,first))
        self.assertNotEqual(label(key,first),label(key,second))
        self.assertNotEqual(label(key,first),label(secrets.token_bytes(32),first))
    def test_payload(self):
        key=secrets.token_bytes(32);identity=secrets.token_bytes(24);instance=secrets.token_hex(16)
        raw=registration_payload(key,identity,instance,'::1')
        self.assertEqual(parse_payload(raw),(key,identity,instance,'::1'))
        for bad in (b'{}',b'x'*2049,raw.replace(b'::1',b'localhost'),raw[:-1]+b',"address":"::1"}'):
            with self.subTest(),self.assertRaises(ValueError): parse_payload(bad)
    def test_guard_before_and_after(self):
        key=secrets.token_bytes(32);r=Registration(key,'::1',3210,secrets.token_hex(16),secrets.token_hex(16))
        calls=[]
        wrapper=GuardedRegistration(r,lambda:calls.append(1))
        c=new_challenge();raw=wrapper.proof(c)
        self.assertEqual(len(calls),2)
        self.assertEqual(r.check(raw,c)['attestation_status'],'registered_instance_response_authenticated')
        def fail():
            calls.append(1)
            if len(calls)==4: raise Unknown('changed')
        with self.assertRaises(Unknown): GuardedRegistration(r,fail).proof(c)
    def test_no_legacy_status(self):
        for status in (AUTH,'unknown'):
            d=result(status)
            self.assertEqual(d['worktree_status'],'unknown')
            self.assertEqual(d['evidence_kind'],'trusted_cooperative_child_context')
            self.assertEqual(len(d),5)
    def test_cleanup_failure_bounded_reader(self):
        proc=mock.Mock();proc.poll.return_value=None
        proc.kill.side_effect=OSError('private failed kill')
        proc.wait.side_effect=subprocess.TimeoutExpired('private child',5)
        proc.stdin.close.side_effect=OSError('private failed close')
        reader=mock.Mock();reader.is_alive.return_value=True
        self.assertFalse(close_child(proc,[reader]))
        proc.kill.assert_called_once_with()
        proc.wait.assert_called_once_with(timeout=5)
        reader.join.assert_called_once_with(timeout=.2)
        proc.stdin.close.assert_called_once_with()
        proc.stdout.close.assert_not_called()
    def test_cleanup_result_is_typed_unknown(self):
        import trusted_launch
        proc=mock.Mock()
        ctx=mock.MagicMock();ctx.__enter__.return_value.identity=b'1'*24
        with mock.patch.object(trusted_launch.os,'name','nt'),mock.patch.object(trusted_launch,'LocalDirectory',return_value=ctx),mock.patch.object(trusted_launch,'git_root',return_value=r'C:\repo'),mock.patch.object(trusted_launch,'Path') as path,mock.patch.object(trusted_launch.subprocess,'Popen',return_value=proc),mock.patch.object(trusted_launch,'readline_deadline',side_effect=Unknown('private error')),mock.patch.object(trusted_launch,'close_child',return_value=False):
            path.return_value.resolve.return_value='trusted_script'
            out=trusted_launch.launch(r'C:\repo',r'C:\bin\git.exe')
        self.assertEqual(out, result(reason='child_cleanup_unknown'))
        self.assertNotIn('private',json.dumps(out))
    def test_exclusive_server_defines_no_reuse(self):
        for address in ('127.0.0.1','::1'):
            cls=exclusive_server_class(address)
            self.assertIs(cls.allow_reuse_address,False)
            self.assertIs(cls.allow_reuse_port,False)
    def test_non_windows_fails_closed(self):
        if os.name!='nt':
            self.assertEqual(launch(r'C:\a',r'C:\Git\git.exe')['attestation_status'],'unknown')
            with self.assertRaises(Unknown):
                with LocalDirectory(r'C:\a'): pass
        else:
            with self.assertRaises(Unknown):
                with LocalDirectory(r'\\server\share'): pass

if __name__=='__main__': unittest.main()
