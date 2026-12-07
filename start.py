"""Decrypt the job bundle and run it."""
import base64, io, json, os, signal, subprocess, sys, tarfile, tempfile, time

sys.excepthook = lambda *a: (print("error: init"), sys.exit(1))


def _aes():
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    return AESGCM(base64.b64decode(os.environ["K"]))


def unseal(blob, aad):
    return _aes().decrypt(blob[:12], blob[12:], aad)


def seal(raw, aad):
    n = os.urandom(12)
    return n + _aes().encrypt(n, raw, aad)


def pack(src, dst):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as t:
        t.add(src, arcname=".")
    os.makedirs(dst, exist_ok=True)
    with open(os.path.join(dst, "o.bin"), "wb") as fh:
        fh.write(seal(buf.getvalue(), b"o"))


def main():
    t0 = time.time()
    limit = int(os.environ.get("LIMIT_MIN", "114")) * 60
    ws = os.getcwd()
    base = os.environ.get("RUNNER_TEMP") or tempfile.gettempdir()
    work, out = tempfile.mkdtemp(dir=base), tempfile.mkdtemp(dir=base)
    with open(os.path.join(ws, "payload.bin"), "rb") as fh:
        raw = unseal(fh.read(), b"p")
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as t:
        t.extractall(work, filter="data")
    del raw
    extra = json.loads(os.environ.get("C") or "{}")
    for v in list(extra.values()) + [os.environ.get("A", "")]:
        if v and "\n" not in v and len(v) >= 4:
            sys.stdout.write("::add-mask::" + v + "\n")
    sys.stdout.flush()
    env = {k: v for k, v in os.environ.items() if k not in ("K", "C")}
    env.update({k: str(v) for k, v in extra.items()})
    env["OUT_DIR"] = out
    p = subprocess.Popen(["bash", os.path.join(work, "run.sh")], cwd=work, env=env,
                         stdin=subprocess.DEVNULL, start_new_session=True)
    stop = {"why": ""}

    def halt(why):
        stop["why"] = stop["why"] or why
        for sig, wait in ((signal.SIGTERM, 20), (signal.SIGKILL, 5)):
            try:
                os.killpg(p.pid, sig)
            except ProcessLookupError:
                return
            try:
                p.wait(timeout=wait)
                return
            except subprocess.TimeoutExpired:
                pass

    signal.signal(signal.SIGTERM, lambda *a: halt("stopped"))
    signal.signal(signal.SIGINT, lambda *a: halt("stopped"))
    while p.poll() is None:
        if time.time() - t0 > limit:
            halt("time limit")
            break
        time.sleep(5)
    rc = p.wait()
    if stop["why"]:
        print(f"error: {stop['why']}")
        rc = rc if rc > 0 else 1
    try:
        pack(out, os.path.join(ws, "o"))
    except Exception:
        print("error: pack")
    sys.exit(rc if rc >= 0 else 1)


if __name__ == "__main__":
    try:
        main()
    except SystemExit:
        raise
    except BaseException:
        print("error: init")
        sys.exit(1)
