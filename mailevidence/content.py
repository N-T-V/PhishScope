"""Inert extraction: no browser rendering, network requests or script execution."""
import re
from html.parser import HTMLParser
from urllib.parse import urlsplit
from .utils import *
from .config import MAX_URLS, MAX_TEXT

class InertHTML(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.links, self.text, self.open_anchors = [], [], []
        self.forms = 0
        self.password_inputs = 0
        self.remote_images = 0
        self.hidden = 0
        self.skip = 0
        self.actions = []
        self.limited = self.failed = False

    def action(self, raw, label, source):
        if not raw:return
        if len(self.actions)>=MAX_URLS or len(raw)>4096:
            self.limited=True
            return
        self.actions.append((raw,label[:400],source))

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag in ("script", "style"):
            self.skip += 1
        if tag == "a":
            self.open_anchors.append([a.get("href") or "", ""])
        if tag in ("form","area","button","input"):
            attr={"form":"action","area":"href"}.get(tag,"formaction")
            self.action(a.get(attr), "", "html:"+tag+":"+attr)
        if tag=="meta" and (a.get("http-equiv") or "").strip().lower()=="refresh":
            m=re.match(r"""(?i)^\s*\d+(?:\.\d+)?\s*;\s*url\s*=\s*(.+)""",(a.get("content") or "")[:4096])
            if m:self.action(m.group(1).strip(" '\""),"","html:refresh")
        if tag == "form":
            self.forms += 1
        if tag == "input" and (a.get("type") or "").lower() == "password":
            self.password_inputs += 1
        if tag == "img" and canonical_url(a.get("src") or ""):
            self.remote_images += 1
        if tag in ("a", "form", "iframe", "img", "link", "script", "source"):
            for k in ("href", "action", "src"):
                v = a.get(k) or ""
                if canonical_url(v) and len(self.links) < MAX_URLS:
                    self.links.append((v, "", f"html:{tag}:{k}"))
        if (a.get("style") or "").lower().replace(" ", "").find("display:none") != -1:
            self.hidden += 1

    def handle_endtag(self, tag):
        if tag in ("script", "style"):
            self.skip = max(0, self.skip - 1)
        if tag == "a":self.finish_anchor()

    def finish_anchor(self):
        if self.open_anchors:
            v, label = self.open_anchors.pop()
            self.action(v,label,"html:anchor")
            if canonical_url(v) and len(self.links) < MAX_URLS:
                self.links.append((v, label[:400], "html:anchor"))

    def handle_data(self, s):
        if not self.skip:
            self.text.append(s)
            if self.open_anchors:
                self.open_anchors[-1][1] += s[:400-len(self.open_anchors[-1][1])]

def extract_content(plain, html, section_parts=None):
    parser = InertHTML()
    try:
        parser.feed(html[:MAX_TEXT])
    except Exception:
        parser.failed=True
    for raw,label in parser.open_anchors[:MAX_URLS]:
        parser.action(raw,label,"html:anchor")
    if len(parser.open_anchors)>MAX_URLS:parser.limited=True
    parser.limited |= len(html)>MAX_TEXT or len(parser.links)>=MAX_URLS
    if section_parts is not None and parser.text:
        section_parts.append(("HTML", " ".join(parser.text)[:MAX_TEXT]))
    text = (plain + "\n" + " ".join(parser.text))[:MAX_TEXT]
    links = parser.links + [(x, "", "plain") for x in URL_RE.findall(text[:MAX_TEXT])]
    unique = {}
    for url, label, source in links:
        val = canonical_url(url)
        if not val:
            continue
        old = unique.get(val)
        if old is None or label:
            unique[val] = {"url": val, "display": defang(val), "domain": host_of(val),
                           "label": clean(label, 400), "source": source}
        if len(unique) >= MAX_URLS:
            break
    findings = []
    def add(*a): findings.append(finding(*a))
    for item in unique.values():
        u = item["url"]
        h = item["domain"]
        if not h:
            continue
        shown = canonical_url(item["label"])
        if shown and host_of(shown) != h:
            add("link_mismatch", "url", "high", 25, "Displayed URL differs from destination",
                defang(shown) + " → " + defang(u), "Confirm the destination independently; do not follow the link.")
        if "xn--" in h or any(ord(c) > 127 for c in urlsplit(u).netloc):
            add("idn_domain", "url", "medium", 10, "Internationalized domain", defang(h), "Review the domain for lookalike characters.")
        try:
            p = ipaddress.ip_address(h)
            add("ip_url", "url", "medium", 12, "IP-literal URL", defang(u), "Investigate the destination address.")
        except ValueError:
            pass
        if urlsplit(u).username is not None:
            add("url_userinfo", "url", "high", 20, "URL contains user-info", defang(u), "Inspect the actual hostname rather than displayed text.")
        if h in {"bit.ly","tinyurl.com","t.co","is.gd","cutt.ly","ow.ly","rebrand.ly"}:
            add("shortener", "url", "low", 7, "URL shortening service", defang(h), "Use approved passive intelligence; do not automatically expand.")
        if urlsplit(u).scheme == "http":
            add("cleartext_url", "url", "low", 4, "Unencrypted URL", defang(u), "Verify the link is expected.")
    if parser.password_inputs:
        add("credential_form", "content", "high", 25, "Password field embedded in email", str(parser.password_inputs), "Do not enter credentials; contact the service independently.")
    elif parser.forms:
        add("embedded_form", "content", "medium", 10, "HTML form embedded in email", str(parser.forms), "Verify the form's origin.")
    patterns = [
        ("urgency", r"\b(urgent|immediately|final warning|within 24 hours|account suspended|act now)\b", 8, "Urgency or pressure language"),
        ("credential_request", r"\b(verify your account|reset your password|confirm your identity|enter your password|verify your credentials)\b", 15, "Credential-related request"),
        ("payment_request", r"\b(wire transfer|bank details|gift cards?|invoice payment|payment instructions|new bank account)\b", 12, "Payment or bank-change language")]
    for code, p, points, title in patterns:
        match = re.search(p, text, re.I)
        if match:
            add(code, "social engineering", "medium" if points >= 12 else "low", points, title, match.group(), "Validate requests using a known independent channel.")
    from .context_checks import supplemental
    details=supplemental(parser,unique,findings,plain)
    return list(unique.values()), text, findings, {**details, "forms": parser.forms, "password_fields": parser.password_inputs,
           "remote_images": parser.remote_images, "hidden_elements": parser.hidden}
