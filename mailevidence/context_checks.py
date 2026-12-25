"""Bounded supplementary evidence. No network or rendering."""
import re
import unicodedata
import ipaddress
from urllib.parse import urlsplit, parse_qsl
from .utils import canonical_url, host_of, defang, finding
from .config import MAX_URLS, MAX_TEXT

INVISIBLE = re.compile(r'[\u00ad\u200b-\u200d\u2060\ufeff]')
SECRET = re.compile(r'\b(?:(?:reply|respond) (?:to (?:this|the) (?:message|email) )?with (?:your |the )?(?:password|passcode|otp|one[- ]time (?:password|code)|verification code|security code|card pin|seed phrase)|(?:email|send|share|provide) (?:me |us )?(?:your |the )(?:password|passcode|otp|one[- ]time (?:password|code)|verification code|card pin|seed phrase)|(?:wyślij|prześlij|podaj) (?:nam |mi )?(?:swoje |swój )?(?:hasło|kod sms|kod blik|kod weryfikacyjny))\b')
NEG = re.compile(r"\b(?:never|not|no|don['’]?t|won['’]?t|avoid|beware|scam|example|phishing|nigdy|nie|oszustwo)\b")
ACTION = re.compile(r'\b(?:verify|reactivate|unlock|confirm|validate|restore|zweryfikuj|potwierdź|odblokuj|przywróć)\b.{0,45}?\b(?:account|mailbox|identity|credentials|password|konto|konta|tożsamość|hasło|dostęp)\b')
PRESSURE = re.compile(r'\b(?:suspend(?:ed)?|deactivat(?:ed|ion)|locked|within (?:24|48) hours|immediately|natychmiast|zablokowane|zablokowany|zablokujemy|w ciągu 24 godzin)\b')

# Require both a financial action and the specific outcome requested.
GIFT = re.compile(r"\b(?:buy|purchase|get|kup|zakup)\b.{0,65}?\b(?:gift cards?|karty podarunkowe|kartę podarunkową)\b")
CODES = re.compile(r"\b(?:send|email|reply with|text|share|wyślij|prześlij)\b.{0,55}?\b(?:codes?|pins?|pictures? of the back|kody|kod|zdjęcie)\b")
PAYROLL = re.compile(r"\b(?:change|update|redirect|switch|zmień|zmienić|przekieruj)\b.{0,65}?\b(?:direct deposit|payroll|salary|wynagrodzeni[ae]|wypłat[ayę])\b")
ACCOUNT = re.compile(r"\b(?:new|different|updated|nowe|nowy|inny) (?:bank |account |numer )?(?:account|iban|routing number|details|konto|rachunek|konta)\b")
CHANNEL = re.compile(r"\b(?:do not call|don't call|keep (?:it|this) (?:secret|confidential)|nie dzwoń|zachowaj dyskrecję)\b")
def pair(text,first,second):
    for m in first.finditer(text):
        chunk=text[max(0,m.start()-100):m.start()]
        if NEG.search(chunk):continue
        following=text[m.end():m.end()+190]
        req=second.search(following)
        if req and not NEG.search(following[:req.start()]):return True
    return False

def web(raw):
    s=(raw or '').strip()
    if s.startswith('//') and not s.startswith('///'):
        s='https:'+s
    val=canonical_url(s)
    if not val:return None
    try:
        host=host_of(val)
        if not host or re.search(r'[\s\\]',host):return None
        urlsplit(val).port
        return val
    except (UnicodeError,ValueError):
        return None

def supplemental(parser,unique,findings,plain):
    existing={f['code'] for f in findings}
    emitted=set()
    def flag(code,title,evidence,points=0):
        if code in emitted or code in existing:return
        emitted.add(code)
        findings.append(finding(code,'content','high' if points else 'low',points,title,evidence,
            'Verify through a known channel. Do not submit credentials or follow email links.'))
    def retain(url,label,source):
        if url and url not in unique and len(unique)<MAX_URLS:
            unique[url]=dict(url=url,domain=host_of(url),display=defang(url),label=label,source=source)
        elif url and url not in unique:parser.limited=True

    destinations=set()
    for raw,label,source in parser.actions:
        url=web(raw)
        if not url:continue
        host=host_of(url)
        retain(url,label,source)
        destinations.add(host)
        if source=='html:refresh':
            flag('auto_redirect','HTML requests an automatic redirect',defang(host))
        try:ipaddress.ip_address(host); literal=True
        except ValueError:literal=False
        if literal or urlsplit(url).username is not None:
            flag('unusual_target','An action uses an IP address or URL user information',defang(host))
        shown=web(INVISIBLE.sub('',label))
        if shown and host_of(shown)!=host:
            flag('alternate_link_label','Additional link label names a different host',
                 defang(host_of(shown))+' → '+defang(host)+' (forwarding and tracking are possible)')
        q=urlsplit(url).query
        if not q:continue
        try:params=parse_qsl(q,max_num_fields=40)
        except ValueError:
            parser.limited=True
            continue
        for k,v in params:
            if k.casefold() not in ('url','redirect','redirect_uri','next','target','returnurl','destination','dest','continue'):continue
            inner=web(v)
            if inner and host_of(inner)!=host:
                flag('redirect_parameter','Link contains a different destination host',
                     defang(host)+' → '+defang(host_of(inner))+' (parameter only, redirect unverified)')
                break
    if parser.limited or parser.failed:
        flag('content_partial','Link or markup inspection incomplete','A parser or inspection limit was reached.')
    if not destinations:
        destinations.update(item['domain'] for item in unique.values() if item['source']=='plain' and item['domain'])
    for raw in (plain[:MAX_TEXT],' '.join(parser.text)[:MAX_TEXT]):
        text=' '.join(INVISIBLE.sub('',unicodedata.normalize('NFKC',raw)).casefold().split())
        for match in SECRET.finditer(text):
            if NEG.search(text[max(0,match.start()-110):match.start()]):continue
            if re.match(r' (?:reset|policy|requirements|manager|strength|hint|rules|expiry|expiration)\b',text[match.end():]):continue
            flag('secret_solicitation','Request to send a password or verification secret',
                 'Explicit request language detected. Review for quotes or training examples.',25)
            break
        if pair(text,GIFT,CODES):
            flag('gift_code_request','Gift card purchase followed by a request for codes',
                 'Both instructions appear together. Confirm the request by phone.',25)
        if pair(text,PAYROLL,ACCOUNT):
            flag('payroll_destination','Payroll change with a new bank destination',
                 'Verify the change through the payroll office.',25 if CHANNEL.search(text) else 0)
        if destinations and PRESSURE.search(text) and ACTION.search(text):
            flag('pressured_action','Account action with pressure language and a web destination',
                 'Check whether the requested account action is expected.',0)
    return {'action_hosts':len(destinations),'supplementary_checks':sorted(emitted),
            'inspection_limited':parser.limited or parser.failed}
