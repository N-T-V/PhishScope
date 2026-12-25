import unittest
from unittest.mock import patch
from mailevidence.content import extract_content
from mailevidence.engine import analyze_email
from mailevidence.review import assess
from mailevidence.config import MAX_URLS

class ContextChecks(unittest.TestCase):
    def codes(self,html='',plain=''):
        self.links,self.body,fs,self.info=extract_content(plain,html)
        return {f['code']:f['points'] for f in fs}
    def test_duplicate(self):
        self.assertIn('alternate_link_label',self.codes('<a href="https://other.invalid">https://bank.example</a><a href="https://other.invalid">more</a>'))
    def test_relative(self):
        self.assertIn('alternate_link_label',self.codes('<a href="//other.invalid">https://bank.example</a>'))
        self.assertIn('other.invalid',[i['domain'] for i in self.links])
    def test_not_bare(self):
        self.assertNotIn('alternate_link_label',self.codes('<a href="//other.invalid">bank.example</a>'))
    def test_matching(self):
        self.assertNotIn('alternate_link_label',self.codes('<a href="//BANK.example/path">https://bank.example</a>'))
    def test_unclosed(self):
        self.assertIn('alternate_link_label',self.codes('<a href="//other.invalid">https://bank.example'))
    def test_meta(self):
        self.assertEqual(self.codes('<meta http-equiv="Refresh" content="0;URL=//next.invalid">')['auto_redirect'],0)
    def test_nested(self):
        html='<a href="https://sign.example?next=https%3A%2F%2Fother.invalid%2Ftoken">link</a>'
        self.assertEqual(self.codes(html)['redirect_parameter'],0)
        self.assertNotIn('other.invalid',[i['domain'] for i in self.links])
    def test_relative_form(self):
        self.codes('<form action="//other.invalid"><input type=password></form>')
        self.assertIn('other.invalid',[i['domain'] for i in self.links])
    def test_invisible(self):
        self.assertIn('secret_solicitation', self.codes(plain='Reply with your pass\u200bword'))
    def test_negation(self):
        for t in ["We will never ask you to send us your password","Do not reply with your password","Nie podaj nam hasła","Never share your OTP","Send me your password policy"]:
            self.assertNotIn('secret_solicitation',self.codes(plain=t))
    def test_polish(self):
        self.assertIn('secret_solicitation',self.codes(plain='Wyślij nam kod BLIK'))
    def test_pressure(self):
        self.assertEqual(self.codes(plain='Potwierdź konto natychmiast https://test.invalid/')['pressured_action'],0)
    def test_image_alone(self):
        self.assertNotIn('pressured_action',self.codes('<img src="https://test.invalid/image">Verify account immediately'))
    def test_no_fetch(self):
        with patch('socket.socket',side_effect=AssertionError('unexpected socket')):
            self.codes('<form action="//other.invalid"><a href="javascript:void(0)">x</a>')
    def test_bounded(self):
        self.codes('<a href="//other.invalid">x</a>'*(MAX_URLS+3))
        self.assertTrue(self.info['inspection_limited'])
        self.assertLessEqual(len(self.links),MAX_URLS)
    def test_case(self):
        r=analyze_email(b'From: test@example.org\r\nSubject: Notice\r\n\r\nReply with your password',deep=False,verify_dkim=False)
        self.assertIn('secret_solicitation',r['html_indicators']['supplementary_checks'])
        self.assertIn('Additional message evidence requires review',assess(r)['reasons'])
    def test_existing_alert(self):
        self.assertEqual(self.codes('<a href="https://other.invalid">https://bank.example</a>')['link_mismatch'],25)
    def test_tracking_alone(self):
        self.assertEqual(self.codes('<a href="//other.invalid">https://bank.example</a>')['alternate_link_label'],0)
    def test_no_link_scam(self):
        self.assertEqual(self.codes(plain='Please purchase two gift cards and send me the codes.')['gift_code_request'],25)
    def test_no_link_warning(self):
        self.assertNotIn('gift_code_request',self.codes(plain='Never buy gift cards and send the codes.'))
        self.assertNotIn('gift_code_request',self.codes(plain='Buy gift cards. Do not send anyone the codes.'))
    def test_pl(self):
        self.assertIn('gift_code_request',self.codes(plain='Kup karty podarunkowe i prześlij mi kody'))
    def test_payroll(self):
        self.assertEqual(self.codes(plain='Change my direct deposit to a new bank account. Keep this confidential.')['payroll_destination'],25)
    def test_payroll_review(self):
        self.assertEqual(self.codes(plain='Change my direct deposit to a new bank account.')['payroll_destination'],0)
    def test_no_extra_review(self):
        r=analyze_email(b'From: test@example.org\r\nContent-Type: text/html\r\n\r\n<a href="//other.invalid">https://bank.example</a>',deep=False,verify_dkim=False)
        self.assertNotIn('Additional message evidence requires review',assess(r)['reasons'])
