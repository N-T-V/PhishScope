"""Optional static parser subprocess. Invoked with a local evidence copy, never an executable."""
import json
import sys
from pathlib import Path

def main():
    path=Path(sys.argv[1]); kind=sys.argv[2]
    result={}
    try:
        import resource
        resource.setrlimit(resource.RLIMIT_CPU,(10,10))
        resource.setrlimit(resource.RLIMIT_AS,(512*1024*1024,512*1024*1024))
    except (ImportError,ValueError,OSError):
        pass
    try:
        import magic
        result["libmagic"]=str(magic.from_file(str(path),mime=True))[:200]
    except ImportError:
        pass
    except Exception:
        result["libmagic_status"]="error"
    try:
        if kind=="pdf":
            from pypdf import PdfReader
            reader=PdfReader(path,strict=False)
            result["encrypted"]=reader.is_encrypted
            if not reader.is_encrypted:
                from .pdfcheck import inspect_actions
                result["actions"], result["action_walk_complete"] = inspect_actions(reader)
                result["pages"]=len(reader.pages)
                result["metadata"]={str(k)[:100]:str(v)[:500] for k,v in (reader.metadata or {}).items() if k and v}
                # Extract only first 3 pages, and cap returned text.
                result["text"]="\n".join((p.extract_text() or "")[:5000] for p in reader.pages[:3])[:12000]
        if kind=="pe":
            import pefile
            pe=pefile.PE(str(path),fast_load=True)
            result["machine"]=hex(pe.FILE_HEADER.Machine)
            result["sections"]=[{"name":s.Name.rstrip(b"\x00").decode(errors="replace"),"raw_size":s.SizeOfRawData,"entropy":round(s.get_entropy(),2)} for s in pe.sections[:50]]
            result["timestamp"]=pe.FILE_HEADER.TimeDateStamp
            result["entry_point"]=hex(pe.OPTIONAL_HEADER.AddressOfEntryPoint)
            result["writable_executable_sections"]=[s.Name.rstrip(b"\0").decode(errors="replace") for s in pe.sections[:50] if s.Characteristics & 0xa0000000 == 0xa0000000]
            pe.close()
        if kind in {"jpeg","png","gif"}:
            from PIL import Image
            Image.MAX_IMAGE_PIXELS=25_000_000
            with Image.open(path) as img:
                result["dimensions"]=[img.width,img.height]
                result["format"]=img.format
    except ImportError as exc:
        result["parser_status"]="unavailable: "+str(exc)[:200]
    except Exception as exc:
        result["parser_status"]="error: "+type(exc).__name__
    print(json.dumps(result,ensure_ascii=False))
if __name__=="__main__":main()
