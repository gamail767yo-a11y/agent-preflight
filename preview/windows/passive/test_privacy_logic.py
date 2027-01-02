"""Portable parser/PE/redaction regression; no claim of native execution."""
import json,struct,subprocess,unittest
from native_privacy_loader_test import pe,assert_positive,assert_invalid,assert_redacted,USAGE

class Tests(unittest.TestCase):
    def process(self,data,rc=2,stderr=b''):
        return subprocess.CompletedProcess([],rc,data,stderr)
    def report(self):
        return {'diagnostic_schema_version':1,'evidence_kind':'windows_tcp_table_observation','worktree_status':'unknown','reason':'binding_context_observed','endpoint':'127.0.0.1:3000'}
    def test_exact_positive(self):
        assert_positive(self.process(json.dumps(self.report()).encode()),'127.0.0.1',3000)
        for key,val in [('worktree_status','match'),('endpoint','127.0.0.1:3001'),('diagnostic_schema_version',True),('pid',1234),('path','private')]:
            with self.subTest(key=key),self.assertRaises(ValueError):
                r=self.report();r[key]=val
                assert_positive(self.process(json.dumps(r).encode()),'127.0.0.1',3000)
    def test_bad_framing_or_code(self):
        raw=json.dumps(self.report()).encode()
        for proc in (self.process(raw,0),self.process(raw,stderr=b'private'),self.process(raw+b'\nextra'),self.process(b'{"endpoint":"private",'+raw[1:])):
            with self.assertRaises(ValueError): assert_positive(proc,'127.0.0.1',3000)
    def test_redaction(self):
        assert_invalid(self.process(b'',stderr=(USAGE+'\r\n').encode()))
        assert_redacted(self.process(b'public'),('PRIVATE_CANARY',))
        for proc in (self.process(b'private_canary'),self.process(b'',stderr=b'PRIVATE_CANARY')):
            with self.assertRaises(ValueError): assert_redacted(proc,('PRIVATE_CANARY',))
        with self.assertRaises(ValueError): assert_invalid(self.process(b'',stderr=b'private'))
    def test_pe_header_kind_arch(self):
        for arch,machine in [('amd64',0x8664),('arm64',0xaa64)]:
            b=bytearray(128);b[:2]=b'MZ';struct.pack_into('<I',b,60,64);b[64:68]=b'PE\0\0';struct.pack_into('<H',b,68,machine);struct.pack_into('<H',b,88,0x20b)
            pe(b,arch,False)
            with self.assertRaises(ValueError):pe(b,arch,True)
            struct.pack_into('<H',b,86,0x2000);pe(b,arch,True)
            with self.assertRaises(ValueError):pe(b,'arm64' if arch=='amd64' else 'amd64',True)
if __name__=='__main__':unittest.main()
