# Regression test: dns_txt must not raise IndexError on empty TXT answers.
import unittest
import spf


class EmptyAnswerQuery(spf.query):
    def dns(self, name, qtype, cnames=None, ignore_void=False):
        return self.fake


class TestDnsTxtEmpty(unittest.TestCase):
    def make(self, fake):
        q = EmptyAnswerQuery('192.0.2.1', 'user@example.com', 'example.com')
        q.fake = fake
        return q

    def test_only_empty_answers(self):
        self.assertEqual(self.make([[]]).dns_txt('example.com'), [])
        self.assertEqual(self.make([[], []]).dns_txt('example.com'), [])

    def test_normal_answer(self):
        q = self.make([[b'v=spf1 -all']])
        self.assertEqual(q.dns_txt('example.com'), [b'v=spf1 -all'])


if __name__ == '__main__':
    unittest.main()
