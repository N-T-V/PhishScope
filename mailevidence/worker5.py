"""Process-local CPU worker. Reuse a verified encoder during bursts only."""
import atexit,hashlib,json,os,sys,threading,subprocess,queue
from pathlib import Path
from .v5 import HOME
_lock=threading.Lock()
_process=None
_timer=None
_serial=0

def close(token=None):
    global _process,_timer
    with _lock:
        if token is not None and token!=_serial:return
        if _timer:_timer.cancel()
        _timer=None
        stop()

def stop():
    global _process
    p,_process=_process,None
    if p:
        if p.poll() is None:p.kill()
        p.wait()
        p.stdin.close()
        p.stdout.close()

atexit.register(close)

def infer(r):
    global _process,_timer,_serial
    if not (HOME/'head.json').is_file():raise RuntimeError('No V5 runtime')
    if not _lock.acquire(timeout=65):raise TimeoutError()
    try:
        _serial+=1
        if _timer:_timer.cancel()
        if not _process or _process.poll() is not None:
            stop()
            env={k:v for k,v in os.environ.items() if k in ('HOME','PATH','LANG','MAILEVIDENCE_HOME','LC_ALL')}
            env.update(OPENBLAS_NUM_THREADS='1',OMP_NUM_THREADS='1',TOKENIZERS_PARALLELISM='false',PYTHONNOUSERSITE='1')
            _process=subprocess.Popen([sys.executable,'-B','-u','-m','mailevidence.worker5'],
                cwd=Path(__file__).resolve().parent.parent,env=env,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL)
        child=_process
        subset={k:r[k] for k in ('message','links','risk','classifier','findings')}
        subset['attachments']=[None]*len(r.get('attachments',[]))
        payload=json.dumps(subset).encode()+b'\n'
        result=queue.Queue()
        def exchange():
            try:
                child.stdin.write(payload)
                child.stdin.flush()
                result.put(json.loads(child.stdout.readline(8192)))
            except Exception:result.put(None)
        threading.Thread(target=exchange,daemon=True).start()
        answer=result.get(timeout=60)
        if not isinstance(answer,dict) or 'flag' not in answer:raise RuntimeError('No prediction')
        _timer=threading.Timer(75,close,args=(_serial,))
        _timer.daemon=True
        _timer.start()
        return answer
    except BaseException:
        stop()
        raise
    finally:_lock.release()

if __name__=='__main__':
    from .v5run import score,load_encoder
    from .v5pin import PIN
    data=(HOME/'head.json').read_bytes()
    if hashlib.sha256(data).hexdigest()!=PIN:raise ValueError('Unexpected model')
    head=json.loads(data)
    predict=load_encoder(HOME)
    for line in sys.stdin.buffer:
        try:print(json.dumps(score(head,json.loads(line),predict)),flush=True)
        except Exception:print('null',flush=True)
