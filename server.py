from fastapi import FastAPI
from urllib.parse import unquote
import subprocess, uuid, os, threading, time

app = FastAPI()

TOKEN = os.environ.get("SANDBOX_TOKEN", "")
if not TOKEN or len(TOKEN) < 32:
    raise SystemExit("SANDBOX_TOKEN no configurado o muy corto (mín. 32 chars)")

SESSIONS = {}          # sid -> Popen
LOCK = threading.Lock()
CMD_TIMEOUT = 120      # segundos máx por comando


def get_shell(sid: str) -> subprocess.Popen:
    with LOCK:
        proc = SESSIONS.get(sid)
        if proc is None or proc.poll() is not None:
            proc = subprocess.Popen(
                ["bash", "-i"],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                bufsize=1,
                cwd=os.path.expanduser("~"),
                env={**os.environ, "TERM": "dumb", "PS1": "", "PS2": ""},
            )
            SESSIONS[sid] = proc
        return proc


def kill_all():
    with LOCK:
        for p in SESSIONS.values():
            try:
                p.kill()
            except Exception:
                pass
        SESSIONS.clear()


@app.get("/{token}/session/{sid}/cmd/{cmd}")
def run(token: str, sid: str, cmd: str):
    if token != TOKEN:
        return {"error": "unauthorized"}

    command = unquote(cmd)
    proc = get_shell(sid)
    marker = f"__END_{uuid.uuid4().hex}__"

    try:
        proc.stdin.write(f"{command}\necho {marker}\n")
        proc.stdin.flush()
    except Exception as e:
        return {"error": f"shell muerta: {e}"}

    out = []
    start = time.time()
    while True:
        if time.time() - start > CMD_TIMEOUT:
            out.append(f"\n[timeout {CMD_TIMEOUT}s]\n")
            break
        line = proc.stdout.readline()
        if not line:
            break
        if marker in line:
            break
        out.append(line)

    return {"output": "".join(out)}


@app.get("/{token}/kill")
def kill(token: str):
    if token != TOKEN:
        return {"error": "unauthorized"}
    kill_all()
    return {"status": "shells killed"}


@app.get("/{token}/ping")
def ping(token: str):
    if token != TOKEN:
        return {"error": "unauthorized"}
    return {"status": "ok", "sessions": list(SESSIONS.keys())}