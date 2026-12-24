import json
import secrets
import unittest
from cooperative_protocol import new_challenge, respond, verify

class TestProtocol(unittest.TestCase):
    def setUp(self):
        self.key=secrets.token_bytes(32)
        self.context=("127.0.0.1",3000,secrets.token_hex(16),secrets.token_hex(16),new_challenge())
        self.response=respond(self.key,*self.context)

    def check(self, raw, key=None, context=None, authenticated=False):
        actual=verify(raw,self.key if key is None else key,*(self.context if context is None else context))
        self.assertEqual(actual["worktree_status"],"unknown")
        self.assertEqual(actual["attestation_status"],(
            "registered_instance_response_authenticated" if authenticated else "unknown"))
        # Never expose private registration IDs, challenge, raw payload, key or tag.
        self.assertEqual(set(actual),{"diagnostic_schema_version","evidence_kind","worktree_status","attestation_status","reason"})
        for s in self.context[2:]:
            self.assertNotIn(s,json.dumps(actual))
        self.assertNotIn(self.key.hex(),json.dumps(actual))
        return actual

    def test_valid(self):
        self.check(self.response,authenticated=True)

    def test_stateless_low_level_reason_does_not_assert_freshness(self):
        for _ in range(2):
            result=self.check(self.response,authenticated=True)
            self.assertEqual(result["reason"],"valid_expected_challenge_response")

    def test_wrong_key(self):
        self.check(self.response,key=secrets.token_bytes(32))

    def test_replay_new_challenge(self):
        self.check(self.response,context=(*self.context[:-1],new_challenge()))

    def test_same_checkout_old_instance(self):
        self.check(self.response,context=(*self.context[:3],secrets.token_hex(16),self.context[-1]))

    def test_other_checkout(self):
        self.check(self.response,context=(*self.context[:2],secrets.token_hex(16),*self.context[3:]))

    def test_wrong_port(self):
        self.check(self.response,context=(self.context[0],3001,*self.context[2:]))

    def test_wrong_address(self):
        self.check(self.response,context=("::1",*self.context[1:]))

    def test_tampered_body(self):
        obj=json.loads(self.response); obj["port"]=3001
        self.check(json.dumps(obj).encode())

    def test_invalid_extra_and_duplicate(self):
        self.check(self.response[:-1]+b',"unknown":"x"}')
        self.check(b'{"schema_version":1,'+self.response[1:])

    def test_invalid_and_oversized(self):
        for bad in (b'\xff',b'null',b'[]',b'{}',b'{"port":true}',b'x'*2049):
            with self.subTest(bad=bad[:20]): self.check(bad)
    def test_invalid_configuration(self):
        self.assertEqual(self.check(self.response,key=b"x")["reason"],"invalid_expected_context")
        self.assertEqual(self.check(self.response,context=("localhost",*self.context[1:]))["reason"],"invalid_expected_context")
        self.assertEqual(self.check(self.response,context=(self.context[0],True,*self.context[2:]))["reason"],"invalid_expected_context")
        with self.assertRaises(ValueError):
            respond(self.key,"localhost",*self.context[1:])

if __name__ == "__main__": unittest.main()
