"""Opt-in DNS snapshot. Not retrospective SPF/DMARC verification."""
from .intelligence import normalize

def snapshot(domain):
    d=normalize("domain",domain)
    if not d: raise ValueError("Invalid domain.")
    try:
        import dns.resolver
    except ImportError:
        return {"status":"unavailable","detail":"Install dnspython."}
    resolver=dns.resolver.Resolver(); resolver.lifetime=4; resolver.timeout=2
    records={}
    for name,typ in [(d,"TXT"),(d,"MX"),("_dmarc."+d,"TXT")]:
        try: records[name+" "+typ]=[str(x) for x in resolver.resolve(name,typ)][:30]
        except Exception as e: records[name+" "+typ]={"status":type(e).__name__}
    return {"status":"completed","domain":d,"records":records,"note":"Current DNS only; records may have changed since message delivery."}
