import base64, hmac, os, re, select, subprocess, threading, time, uuid
from collections import deque
from datetime import datetime, timezone

from fastapi import FastAPI, Query, Request, Response
from fastapi.concurrency import run_in_threadpool

app = FastAPI(title="sandbox-vm")

TOKEN = os.environ.get("SANDBOX_TOKEN", "")
if len(TOKEN) < 32:
    raise SystemExit("SANDBOX_TOKEN no configurado o muy corto (mín. 32 chars)")

HOME = os.path.expanduser("~")
DEFAULT_T = 120
MAX_T = 600
MAX_BODY = 50 * 1024 * 1024   # subida/descarga
MAX_OUT = 10 * 1024 * 1024    # salida por comando

REG = threading.Lock()
SESSIONS: dict[str, dict] = {}   # sid -> {"proc", "lock", "history"}


def _auth(token: str) -> bool:
    return hmac.compare_digest(token, TOKEN)


def _new_shell() -> subprocess.Popen:
    return subprocess.Popen(
        ["bash"],                                # NO interactivo: sin eco, mismo estado persistente
        stdin=subprocess.PIPE, stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        start_new_session=True,                  # grupo de procesos propio -> killpg mata hijos
        cwd=HOME,
        env={**os.environ, "TERM": "dumb", "HISTFILE": "/dev/null", "PS1": "", "PS2": ""},
    )


def _kill_proc(proc: subprocess.Popen) -> None:
    try:
        os.killpg(os.getpgid(proc.pid), 9)
    except Exception:
        try:
            proc.kill()
        except Exception:
            pass
    for c in (proc.stdin.close, proc.stdout.close):
        try:
            c()
        except Exception:
            pass
    try:
        proc.wait(timeout=2)
    except Exception:
        pass


def _get(sid: str) -> dict:
    with REG:
        sess = SESSIONS.get(sid)
        if sess is not None and sess["proc"].poll() is None:
            return sess
        if sess is not None:
            _kill_proc(sess["proc"])
        sess = {"proc": _new_shell(), "lock": threading.Lock(),
                "history": sess["history"] if sess else deque(maxlen=200)}
        SESSIONS[sid] = sess
        return sess


def _drop(sid: str) -> None:
    with REG:
        sess = SESSIONS.pop(sid, None)
    if sess:
        _kill_proc(sess["proc"])


def _drain(fd: int, seconds: float = 0.2) -> None:
    """Descarta restos de output de procesos en background de comandos anteriores."""
    end = time.time() + seconds
    while True:
        left = end - time.time()
        if left <= 0:
            return
        r, _, _ = select.select([fd], [], [], left)
        if not r or not os.read(fd, 65536):
            return


def _exec(sid: str, command: str, timeout: int) -> dict:
    sess = _get(sid)
    with sess["lock"]:                            # serializa comandos sobre la misma sesión
        proc = sess["proc"]
        if proc.poll() is not None:               # murió entre peticiones
            with REG:
                sess = SESSIONS[sid] = {"proc": _new_shell(), "lock": sess["lock"],
                                        "history": sess["history"]}
            proc = sess["proc"]

        fd = proc.stdout.fileno()
        _drain(fd)

        marker = f"__END_{uuid.uuid4().hex}__"
        started = time.time()
        try:
            proc.stdin.write(f"{command}\necho {marker} $?\n".encode())
            proc.stdin.flush()
        except Exception as e:
            _drop(sid)
            return {"output": "", "error": f"shell muerta: {e}", "exit_code": None,
                    "duration_ms": 0, "timed_out": False, "session_reset": True}

        buf = bytearray()
        timed_out = dead = False
        while True:
            remaining = timeout - (time.time() - started)
            if remaining <= 0:
                timed_out = True
                break
            r, _, _ = select.select([fd], [], [], remaining)   # NO bloqueante: el timeout SÍ funciona
            if not r:
                continue
            chunk = os.read(fd, 65536)
            if not chunk:
                dead = True
                break
            buf += chunk
            if marker.encode() in buf:
                break
            if len(buf) > MAX_OUT:
                buf += b"\n[output truncado]\n"
                timed_out = True
                break

        if timed_out or dead:
            _drop(sid)                            # reset: evita sesión envenenada/colgada

        out = bytes(buf)
        exit_code = None
        i = out.find(marker.encode())
        if i >= 0:
            m = re.search(re.escape(marker.encode()) + rb"[ \t]+(\d+)", out)
            if m:
                exit_code = int(m.group(1))
            out = out[:i]
        text = out.decode("utf-8", "replace").rstrip("\n")
        dur = int((time.time() - started) * 1000)

        sess["history"].append({"ts": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                                "cmd": command[:300], "exit_code": exit_code,
                                "ms": dur, "timed_out": timed_out})

        return {"output": text, "exit_code": exit_code, "duration_ms": dur,
                "timed_out": timed_out, "session_reset": bool(timed_out or dead)}


def _b64(s: str) -> bytes:
    s = s.strip().replace("-", "+").replace("_", "/")
    return base64.b64decode(s + "=" * (-len(s) % 4))


@app.get("/{token}/ping")
def ping(token: str):
    if not _auth(token):
        return {"error": "unauthorized"}
    with REG:
        sids = list(SESSIONS.keys())
    return {"ok": True, "status": "ok", "sessions": sids}


@app.get("/{token}/kill")
def kill_all_ep(token: str):
    if not _auth(token):
        return {"error": "unauthorized"}
    with REG:
        sessions = list(SESSIONS.values())
        SESSIONS.clear()
    for s in sessions:
        _kill_proc(s["proc"])
    return {"status": "shells killed"}


@app.get("/{token}/session/{sid}/kill")
def kill_session_ep(token: str, sid: str):
    if not _auth(token):
        return {"error": "unauthorized"}
    _drop(sid)
    return {"status": f"session {sid} killed"}


@app.get("/{token}/session/{sid}/cmd/{cmd:path}")
def run_get(token: str, sid: str, cmd: str, t: int = Query(DEFAULT_T, ge=1, le=MAX_T)):
    if not _auth(token):
        return {"error": "unauthorized"}
    if not cmd.strip():
        return {"error": "comando vacío"}
    return _exec(sid, cmd, t)


@app.get("/{token}/session/{sid}/b64/{payload:path}")
def run_b64(token: str, sid: str, payload: str, t: int = Query(DEFAULT_T, ge=1, le=MAX_T)):
    """Comando en base64 (urlsafe o estándar, padding opcional): cero problemas de encoding."""
    if not _auth(token):
        return {"error": "unauthorized"}
    try:
        command = _b64(payload).decode("utf-8")
    except Exception as e:
        return {"error": f"base64 inválido: {e}"}
    return _exec(sid, command, t)


@app.post("/{token}/session/{sid}/cmd")
async def run_post(token: str, sid: str, request: Request,
                   t: int = Query(DEFAULT_T, ge=1, le=MAX_T)):
    """Body = comando raw (multilínea, heredocs, comillas... sin encoding)."""
    if not _auth(token):
        return {"error": "unauthorized"}
    body = await request.body()
    if len(body) > MAX_BODY:
        return {"error": "body demasiado grande"}
    command = body.decode("utf-8", "replace").rstrip("\n")
    if not command.strip():
        return {"error": "comando vacío"}
    return await run_in_threadpool(_exec, sid, command, t)


@app.get("/{token}/session/{sid}/history")
def history_ep(token: str, sid: str):
    if not _auth(token):
        return {"error": "unauthorized"}
    sess = SESSIONS.get(sid)
    return {"sid": sid, "alive": bool(sess and sess["proc"].poll() is None),
            "history": list(sess["history"]) if sess else []}


@app.get("/{token}/session/{sid}/read")
def read_ep(token: str, sid: str, path: str, b64: bool = False):
    if not _auth(token):
        return {"error": "unauthorized"}
    path = os.path.normpath(path)
    if not os.path.isfile(path):
        return {"error": "no existe", "path": path}
    if os.path.getsize(path) > MAX_BODY:
        return {"error": "archivo demasiado grande"}
    with open(path, "rb") as f:
        data = f.read()
    if b64:
        return {"path": path, "size": len(data), "b64": base64.b64encode(data).decode()}
    return Response(data, media_type="application/octet-stream")


@app.get("/{token}/session/{sid}/write")
def write_ep(token: str, sid: str, path: str, data: str, append: bool = False):
    """data = contenido en base64 urlsafe. Escribe directo, sin pasar por el shell."""
    if not _auth(token):
        return {"error": "unauthorized"}
    try:
        raw = _b64(data)
    except Exception as e:
        return {"error": f"data base64 inválida: {e}"}
    path = os.path.normpath(path)
    d = os.path.dirname(path)
    if d:
        os.makedirs(d, exist_ok=True)
    with open(path, "ab" if append else "wb") as f:
        f.write(raw)
    return {"path": path, "size": len(raw), "append": append}


@app.post("/{token}/session/{sid}/upload")
async def upload_ep(token: str, sid: str, request: Request, path: str):
    """Body binario crudo -> archivo. Ideal para ficheros grandes."""
    if not _auth(token):
        return {"error": "unauthorized"}
    body = await request.body()
    if len(body) > MAX_BODY:
        return {"error": "body demasiado grande"}
    path = os.path.normpath(path)
    d = os.path.dirname(path)
    if d:
        os.makedirs(d, exist_ok=True)
    with open(path, "wb") as f:
        f.write(body)
    return {"path": path, "size": len(body)}


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=int(os.environ.get("PORT", "8000")))