# -*- coding: utf-8 -*-
import builtins
import ctypes
import getpass
import hashlib
import hmac as _hmac
import importlib
import importlib.abc
import importlib.machinery
import importlib.util
import io
import os
import queue
import re
import runpy
import shutil
import signal
import ssl
import struct
import sys
import threading
import time
import traceback
import zipfile
import zlib

try:
    import certifi
except Exception:
    certifi = None


_LOCK = threading.Lock()
_ACTIVE_SESSION = None


_PRESERVE_STATE_NAMES = {
    "accounts.json",
    "accounts.txt",
    "sessions.json",
    "cookies.json",
    "tokens.json",
    "state.json",
    "data.json",
    "users.json",
    "db.json",
    "config.json",
}
_PRESERVE_STATE_EXTS = {
    ".session",
    ".session-journal",
    ".db",
    ".sqlite",
    ".sqlite3",
    ".leveldb",
}


def _is_nonempty_state_file(path: str) -> bool:
    try:
        if not os.path.isfile(path) or os.path.getsize(path) == 0:
            return False
        with open(path, "rb") as f:
            head = f.read(64).strip()
        return head not in (b"", b"{}", b"[]", b"null", b"None")
    except Exception:
        return False


def _configure_ssl_and_env():
    os.environ["PYTHONUNBUFFERED"] = "1"
    os.environ["TERM"] = "xterm-256color"
    os.environ["COLORTERM"] = "truecolor"
    os.environ["COLUMNS"] = "80"
    os.environ["LINES"] = "24"
    os.environ["TZ"] = "Asia/Dhaka"
    if hasattr(time, "tzset"):
        try:
            time.tzset()
        except Exception:
            pass
    if certifi is not None:
        try:
            ca_path = certifi.where()
            if ca_path and os.path.isfile(ca_path):
                os.environ.setdefault("SSL_CERT_FILE", ca_path)
                os.environ.setdefault("REQUESTS_CA_BUNDLE", ca_path)
                os.environ.setdefault("CURL_CA_BUNDLE", ca_path)
        except Exception:
            pass


def apply_proxy_env(route_mode: str, proxy_url: str):
    mode = (route_mode or "DIRECT_ASIA").strip().upper()
    proxy = (proxy_url or "").strip()
    os.environ["AR_ROUTE_MODE"] = mode
    if mode == "CUSTOM_PROXY" and proxy:
        for k in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy", "ALL_PROXY", "all_proxy"):
            os.environ[k] = proxy
    else:
        for k in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy", "ALL_PROXY", "all_proxy"):
            os.environ.pop(k, None)


def _h256(k: bytes, m: bytes) -> bytes:
    return _hmac.new(k, m, hashlib.sha256).digest()


def _whitening_stream(key_bytes: bytes, length: int) -> bytes:
    if length <= 0:
        return b""
    blocks = [_h256(key_bytes, c.to_bytes(8, "big")) for c in range((length + 31) // 32)]
    return b"".join(blocks)[:length]


# --- Evolved A9X V9 + legacy helpers for nested zip items ---
def _v9_rotl(v: int, n: int) -> int:
    return ((v << n) | (v >> (8 - n))) & 0xFF


def _v9_rotr(v: int, n: int) -> int:
    return ((v >> n) | (v << (8 - n))) & 0xFF


def _v9_keyed_sbox(wh_key: bytes):
    inv = list(range(256))
    # Fisher-Yates seeded deterministically from wh_key
    seed_stream = _whitening_stream(_h256(wh_key, b"SBOX9|"), 512)
    sbox = list(range(256))
    j = 0
    for i in range(255, 0, -1):
        val = (seed_stream[i * 2] << 8) | seed_stream[i * 2 + 1]
        j = (j + val) % (i + 1)
        sbox[i], sbox[j] = sbox[j], sbox[i]
    for i, v in enumerate(sbox):
        inv[v] = i
    return sbox, inv


def _is_a9x_v9(raw: bytes, mk: bytes) -> bool:
    return bool(
        raw
        and len(raw) >= 53
        and mk
        and len(mk) == 32
        and _hmac.compare_digest(raw[:8], _h256(mk, b"A9X_HDR_V9|" + raw[8:24])[:8])
    )


def _unlock_a9x_v9(raw: bytes, mk: bytes, now_ms: int = 0):
    if not _is_a9x_v9(raw, mk):
        return ("NOT_A9X", raw, "")
    try:
        from Crypto.Cipher import AES

        masked_tag, salt, iv, whitened = raw[:8], raw[8:24], raw[24:36], raw[36:]
        aes_key = _h256(mk, b"A9X_AES_V9|" + salt + masked_tag)
        wh_key = _h256(mk, b"A9X_WH_V9|" + iv + masked_tag + salt)
        w_stream = _whitening_stream(wh_key, len(whitened))
        _sbox, inv_sbox = _v9_keyed_sbox(wh_key)
        gcm_out = bytearray(len(whitened))
        for i, b in enumerate(whitened):
            u = inv_sbox[b]
            tw = (i * 73 + iv[i % 12] * 11 + salt[i % 16] * 5 + masked_tag[i % 8]) & 0xFF
            rot_bits = (i % 5) + 2
            mid = _v9_rotr((u - tw) & 0xFF, rot_bits)
            gcm_out[i] = mid ^ w_stream[i]
        cipher = AES.new(aes_key, AES.MODE_GCM, nonce=iv)
        cipher.update(salt + masked_tag + b"A9X_V9")
        envelope = zlib.decompress(cipher.decrypt_and_verify(bytes(gcm_out[:-16]), bytes(gcm_out[-16:])))
        first_u16 = struct.unpack(">H", envelope[:2])[0]
        if first_u16 != 0xE919 or len(envelope) < 24:
            return ("AUTH_ERROR", None, "")
        _cm, expires_ms, _dy, nl = struct.unpack(">qqIH", envelope[2:24])
        eff_now = int(now_ms) if now_ms and int(now_ms) > 0 else int(time.time() * 1000)
        if expires_ms > 0 and eff_now >= expires_ms:
            return ("EXPIRED", None, "")
        return ("OK", envelope[24 + nl :], envelope[24 : 24 + nl].decode("utf-8", errors="replace"))
    except Exception:
        return ("AUTH_ERROR", None, "")


def _is_a9xbd_v5(raw: bytes, mk: bytes) -> bool:
    return bool(
        raw
        and len(raw) >= 53
        and mk
        and len(mk) == 32
        and _hmac.compare_digest(raw[:8], _h256(mk, b"A9XBD_HDR_V5|" + raw[8:24])[:8])
    )


def _unlock_a9xbd_v5(raw: bytes, mk: bytes):
    try:
        from Crypto.Cipher import AES

        masked_tag, salt, iv, whitened = raw[:8], raw[8:24], raw[24:36], raw[36:]
        w_stream = _whitening_stream(_h256(mk, b"A9XBD_WH_V5|" + iv), len(whitened))
        gcm_out = bytearray(len(whitened))
        for i, b in enumerate(whitened):
            u = ((b & 0x0F) << 4) | (b >> 4)
            gcm_out[i] = ((u - (i * 29 + iv[i % 12])) & 0xFF) ^ w_stream[i]
        cipher = AES.new(_h256(mk, b"A9XBD_AES_V5|" + salt), AES.MODE_GCM, nonce=iv)
        cipher.update(salt + masked_tag + b"A9XBD_V5")
        env = zlib.decompress(cipher.decrypt_and_verify(bytes(gcm_out[:-16]), bytes(gcm_out[-16:])))
        nl = struct.unpack(">H", env[:2])[0]
        return ("OK", env[2 + nl :], env[2 : 2 + nl].decode("utf-8", errors="replace"))
    except Exception:
        return ("AUTH_ERROR", None, "")


_STEALTH_VARS_RE = re.compile(
    r"_([0-9a-f]{4})_S1\s*=\s*['\"]([0-9a-fA-F]{32})['\"][\s\S]*?"
    r"_\1_S2\s*=\s*['\"]([0-9a-fA-F]{32})['\"][\s\S]*?"
    r"_\1_IV\s*=\s*['\"]([0-9a-fA-F]{24})['\"][\s\S]*?"
    r"_\1_HT\s*=\s*['\"]([0-9a-fA-F]{24})['\"][\s\S]*?"
    r"_\1_IT\s*=\s*(\d+)[\s\S]*?"
    r"_\1_BIN\s*=\s*['\"]([A-Za-z0-9+/=]+)['\"]"
)


def _unlock_stealth_py_v9(text: str, shield_pwd: str, secret: str, now_ms: int = 0):
    m = _STEALTH_VARS_RE.search(text)
    if not m or "_A9X_V9" not in text:
        return ("NOT_STEALTH", None, "")
    import base64
    from Crypto.Cipher import AES

    s1, s2, iv, ht = (
        bytes.fromhex(m.group(2)),
        bytes.fromhex(m.group(3)),
        bytes.fromhex(m.group(4)),
        m.group(5).lower(),
    )
    iters = max(1000, min(1000000, int(m.group(6))))
    try:
        whitened = base64.b64decode(m.group(7))
    except Exception:
        return ("AUTH_ERROR", None, "")
    pwds = [p for p in dict.fromkeys([shield_pwd, secret]) if p and len(p) >= 4]
    for pwd in pwds:
        try:
            kp = hashlib.pbkdf2_hmac("sha256", pwd.encode("utf-8"), s1, iters, dklen=32)
            if not _hmac.compare_digest(_h256(kp, b"K_H9|" + s1 + s2)[:12].hex(), ht):
                continue
            ak = _h256(kp, b"K_A9|" + s2 + s1[:4])
            wk = _h256(kp, b"K_W9|" + iv + s1 + s2)
            ws = _whitening_stream(wk, len(whitened))
            _sbox, inv_sbox = _v9_keyed_sbox(wk)
            g = bytearray(len(whitened))
            for i, bv in enumerate(whitened):
                u = inv_sbox[bv]
                tw = (i * 73 + iv[i % 12] * 11 + s1[i % 16] * 5 + s2[i % 16]) & 0xFF
                rot_bits = (i % 5) + 2
                mid = _v9_rotr((u - tw) & 0xFF, rot_bits)
                g[i] = mid ^ ws[i]
            cp = AES.new(ak, AES.MODE_GCM, nonce=iv)
            cp.update(s1 + s2 + b"K_ENV9")
            env = zlib.decompress(cp.decrypt_and_verify(bytes(g[:-16]), bytes(g[-16:])))
            sg, _cr, ex, _dy, nl = struct.unpack(">HqqIH", env[:24])
            if sg != 0xA99E:
                return ("AUTH_ERROR", None, "")
            eff_now = int(now_ms) if now_ms and int(now_ms) > 0 else int(time.time() * 1000)
            if ex > 0 and eff_now >= ex:
                return ("EXPIRED", None, "")
            return ("OK", env[24 + nl :], env[24 : 24 + nl].decode("utf-8", errors="replace"))
        except Exception:
            continue
    return ("AUTH_ERROR", None, "")


def _unwrap_layers(data: bytes, name: str, secret: str, shield_pwd: str, app_key: bytes, now_ms: int):
    cur, cur_name = data, name
    for _ in range(5):
        changed = False
        if _is_a9x_v9(cur, app_key):
            st, dec, oname = _unlock_a9x_v9(cur, app_key, now_ms)
            if st != "OK" or dec is None:
                return (st, None, cur_name)
            cur, cur_name, changed = dec, (oname or cur_name), True
        elif _is_a9xbd_v5(cur, app_key):
            st, dec, oname = _unlock_a9xbd_v5(cur, app_key)
            if st != "OK" or dec is None:
                return (st, None, cur_name)
            cur, cur_name, changed = dec, (oname or cur_name), True
        elif b"PYLOCK01" in cur[:4096]:
            # Defer to standard python execution or decoded inner layer
            pass
        else:
            txt = cur.decode("utf-8", errors="ignore")
            if "_A9X_V9" in txt and _STEALTH_VARS_RE.search(txt):
                st, dec, oname = _unlock_stealth_py_v9(txt, shield_pwd, secret, now_ms)
                if st != "OK" or dec is None:
                    return (st, None, cur_name)
                cur, cur_name, changed = dec, (oname or cur_name), True
        if not changed:
            break
    if cur.startswith(b"\xef\xbb\xbf") and str(cur_name).lower().endswith(".py"):
        cur = cur[3:]
    return ("OK", cur, cur_name)


class _RamLoader(importlib.abc.Loader):
    def __init__(self, mod_map: dict, key: str, virtual_path: str, is_pkg: bool, package_name: str):
        self.mod_map = mod_map
        self.key = key
        self.virtual_path = virtual_path
        self.is_pkg = is_pkg
        self.package_name = package_name

    def create_module(self, spec):
        return None

    def exec_module(self, module):
        module.__file__ = self.virtual_path
        module.__package__ = self.package_name
        if self.is_pkg:
            module.__path__ = [os.path.dirname(self.virtual_path)]
        src = self.mod_map[self.key].decode("utf-8", errors="replace")
        code = compile(src, self.virtual_path, "exec")
        exec(code, module.__dict__)


class _A9xRamModuleFinder(importlib.abc.MetaPathFinder):
    def __init__(self, mod_map: dict, workdir: str, extra_root: str = ""):
        self.mod_map = mod_map
        self.workdir = workdir
        self.extra_root = extra_root.strip("/")

    def find_spec(self, fullname: str, path=None, target=None):
        parts = fullname.split(".")
        candidates = []
        rel_pkg = "/".join(parts) + "/__init__.py"
        rel_mod = "/".join(parts) + ".py"
        if self.extra_root:
            candidates.append((f"{self.extra_root}/{rel_pkg}", True, fullname))
            candidates.append((f"{self.extra_root}/{rel_mod}", False, ".".join(parts[:-1])))
        candidates.append((rel_pkg, True, fullname))
        candidates.append((rel_mod, False, ".".join(parts[:-1])))

        for key, is_pkg, pkg_name in candidates:
            if key in self.mod_map:
                vpath = os.path.join(self.workdir, key)
                loader = _RamLoader(self.mod_map, key, vpath, is_pkg, pkg_name)
                return importlib.machinery.ModuleSpec(
                    name=fullname,
                    loader=loader,
                    origin=vpath,
                    is_package=is_pkg,
                )
        return None


class _StreamForwarder(io.TextIOBase):
    def __init__(self, sink, lock: threading.Lock):
        super().__init__()
        self._sink = sink
        self._lock = lock

    @property
    def encoding(self) -> str:
        return "utf-8"

    @property
    def errors(self) -> str:
        return "replace"

    def writable(self) -> bool:
        return True

    def isatty(self) -> bool:
        return True

    def fileno(self) -> int:
        raise io.UnsupportedOperation("virtual tty")

    def write(self, s):
        if not s:
            return 0
        text = str(s)
        with self._lock:
            try:
                self._sink.onOutput(text)
            except Exception:
                pass
        return len(text)

    def writelines(self, lines):
        buf = "".join(str(ln) for ln in lines)
        if buf:
            self.write(buf)

    def flush(self):
        pass


class _QueueStdin(io.TextIOBase):
    def __init__(self, q: queue.Queue, stop_ev: threading.Event):
        super().__init__()
        self._q = q
        self._stop_ev = stop_ev
        self._buf = ""

    @property
    def encoding(self) -> str:
        return "utf-8"

    @property
    def errors(self) -> str:
        return "replace"

    def readable(self) -> bool:
        return True

    def isatty(self) -> bool:
        return True

    def readline(self, size: int = -1) -> str:
        while "\n" not in self._buf:
            if self._stop_ev.is_set():
                raise KeyboardInterrupt("Stopped by user")
            try:
                item = self._q.get(timeout=0.15)
            except queue.Empty:
                continue
            if item is None or self._stop_ev.is_set():
                raise KeyboardInterrupt("Stopped by user")
            self._buf += item
        idx = self._buf.index("\n") + 1
        if size is not None and size >= 0:
            idx = min(idx, size)
        line = self._buf[:idx]
        self._buf = self._buf[idx:]
        return line

    def read(self, size: int = -1) -> str:
        if size is None or size < 0:
            return self.readline()
        while len(self._buf) < size:
            if self._stop_ev.is_set():
                raise KeyboardInterrupt("Stopped by user")
            try:
                item = self._q.get(timeout=0.15)
            except queue.Empty:
                if self._buf:
                    break
                continue
            if item is None or self._stop_ev.is_set():
                raise KeyboardInterrupt("Stopped by user")
            self._buf += item
        out = self._buf[:size]
        self._buf = self._buf[size:]
        return out


class _SessionHandle:
    def __init__(self, token: int, stdin_q: queue.Queue, stop_ev: threading.Event):
        self.token = token
        self.stdin_q = stdin_q
        self.stop_ev = stop_ev
        self.tid = None


def feed_input(raw_line: str) -> bool:
    with _LOCK:
        sess = _ACTIVE_SESSION
    if sess is None:
        return False
    text = (raw_line or "")
    if not text.endswith("\n"):
        text += "\n"
    sess.stdin_q.put(text)
    return True


def request_stop():
    with _LOCK:
        sess = _ACTIVE_SESSION
    if sess is None:
        return
    sess.stop_ev.set()
    try:
        sess.stdin_q.put_nowait(None)
    except Exception:
        pass
    tid = sess.tid
    if tid:
        try:
            ctypes.pythonapi.PyThreadState_SetAsyncExc(
                ctypes.c_ulong(tid),
                ctypes.py_object(KeyboardInterrupt),
            )
        except Exception:
            pass


def _pick_entry_in_ram(mod_map: dict) -> str:
    if not mod_map:
        return ""
    priority = ("main.py", "main3.py", "app.py", "run.py", "start.py", "bot.py")
    for p in priority:
        if p in mod_map:
            return p
    sorted_keys = sorted(mod_map.keys(), key=lambda x: (x.count("/"), len(x), x))
    for p in priority:
        for k in sorted_keys:
            if os.path.basename(k) == p:
                return k
    usable = [k for k in sorted_keys if os.path.basename(k) not in ("__init__.py", "setup.py")]
    return usable[0] if usable else sorted_keys[0]


def _write_data_file(target: str, data: bytes):
    parent = os.path.dirname(target)
    if parent:
        os.makedirs(parent, exist_ok=True)
    name_lower = os.path.basename(target).lower()
    ext_lower = os.path.splitext(target)[1].lower()
    if ext_lower != ".py" and (name_lower in _PRESERVE_STATE_NAMES or ext_lower in _PRESERVE_STATE_EXTS):
        if _is_nonempty_state_file(target):
            return
    with open(target, "wb") as f:
        f.write(data)


def _unpack_in_ram(
    workdir: str,
    payload_bytes: bytes,
    orig_name: str,
    secret: str,
    shield_pwd: str,
    app_key: bytes,
    now_ms: int,
    mod_map: dict,
    depth: int = 0,
):
    cur_name = orig_name or "main.py"
    st, cur, cur_name = _unwrap_layers(payload_bytes, cur_name, secret, shield_pwd, app_key, now_ms)
    if st != "OK" or cur is None:
        return st, ""

    if cur.startswith(b"PK\x03\x04"):
        if depth > 3:
            return "AUTH_ERROR", ""
        pwd_candidates = [p.encode("utf-8") for p in dict.fromkeys([secret, shield_pwd]) if p] + [None]
        with zipfile.ZipFile(io.BytesIO(cur)) as zf:
            for info in zf.infolist():
                if info.is_dir():
                    continue
                rel = info.filename.replace("\\", "/").lstrip("/")
                if not rel or rel.startswith("__MACOSX/") or ".." in rel.split("/"):
                    continue
                data = None
                for cand in pwd_candidates:
                    try:
                        data = zf.read(info, pwd=cand)
                        break
                    except Exception:
                        continue
                if data is None:
                    return "AUTH_ERROR", ""
                st2, dec2, oname2 = _unwrap_layers(
                    data,
                    os.path.basename(rel),
                    secret,
                    shield_pwd,
                    app_key,
                    now_ms,
                )
                if st2 != "OK" or dec2 is None:
                    return st2, ""
                rel_dir = os.path.dirname(rel)
                effective_base = os.path.basename(oname2) if oname2 else os.path.basename(rel)
                effective_rel = f"{rel_dir}/{effective_base}" if rel_dir else effective_base
                if dec2.startswith(b"PK\x03\x04") and depth < 3 and (effective_rel.lower().endswith(".zip") or "." not in effective_base):
                    sub_st, _ = _unpack_in_ram(
                        workdir=workdir,
                        payload_bytes=dec2,
                        orig_name=effective_base,
                        secret=secret,
                        shield_pwd=shield_pwd,
                        app_key=app_key,
                        now_ms=now_ms,
                        mod_map=mod_map,
                        depth=depth + 1,
                    )
                    if sub_st != "OK":
                        return sub_st, ""
                    continue
                if effective_rel.lower().endswith(".py"):
                    if dec2.startswith(b"\xef\xbb\xbf"):
                        dec2 = dec2[3:]
                    mod_map[effective_rel] = dec2
                else:
                    _write_data_file(os.path.join(workdir, effective_rel), dec2)
        return "OK", _pick_entry_in_ram(mod_map)

    if cur_name.lower().endswith(".py") or b"def " in cur[:2048] or b"import " in cur[:2048]:
        if cur.startswith(b"\xef\xbb\xbf"):
            cur = cur[3:]
        entry = os.path.basename(cur_name)
        if not entry.lower().endswith(".py"):
            entry = "main.py"
        mod_map[entry] = cur
        return "OK", entry

    _write_data_file(os.path.join(workdir, os.path.basename(cur_name)), cur)
    return "NOT_PYTHON", ""


def execute_in_memory(
    token: int,
    workdir: str,
    payload_bytes,
    orig_filename: str,
    secret: str,
    shield_pwd: str,
    app_key_bytes,
    route_mode: str,
    proxy_url: str,
    extra_args,
    sink,
):
    global _ACTIVE_SESSION
    _configure_ssl_and_env()
    apply_proxy_env(route_mode, proxy_url)

    raw_bytes = bytes(payload_bytes)
    app_key = bytes(app_key_bytes) if app_key_bytes else b""
    now_ms = int(time.time() * 1000)

    os.makedirs(workdir, exist_ok=True)
    nomedia = os.path.join(workdir, ".nomedia")
    if not os.path.exists(nomedia):
        try:
            with open(nomedia, "wb"):
                pass
        except Exception:
            pass

    mod_map = {}
    st, entry_key = _unpack_in_ram(
        workdir=workdir,
        payload_bytes=raw_bytes,
        orig_name=orig_filename or "main.py",
        secret=secret or "",
        shield_pwd=shield_pwd or "",
        app_key=app_key,
        now_ms=now_ms,
        mod_map=mod_map,
    )
    if st == "EXPIRED":
        return "EXPIRED:1"
    if st == "AUTH_ERROR":
        return "AUTH_ERROR:1"
    if st != "OK" or not entry_key or entry_key not in mod_map:
        return "ERROR:No runnable Python script found in payload."

    stdin_q = queue.Queue()
    stop_ev = threading.Event()
    sess = _SessionHandle(token=token, stdin_q=stdin_q, stop_ev=stop_ev)
    sess.tid = threading.get_ident()

    io_lock = threading.Lock()
    out_stream = _StreamForwarder(sink, io_lock)
    in_stream = _QueueStdin(stdin_q, stop_ev)

    old_stdout, old_stderr, old_stdin = sys.stdout, sys.stderr, sys.stdin
    old_argv = list(sys.argv)
    old_cwd = os.getcwd()
    old_getpass = getpass.getpass
    old_input = builtins.input
    old_term_size = shutil.get_terminal_size
    old_os_term_size = getattr(os, "get_terminal_size", None)
    old_meta = list(sys.meta_path)
    old_sys_path = list(sys.path)
    entry_dir = os.path.dirname(entry_key).strip("/")
    finder = _A9xRamModuleFinder(mod_map, workdir, extra_root=entry_dir)
    loaded_prefixes = set()

    with _LOCK:
        _ACTIVE_SESSION = sess

    exit_code = 0
    try:
        os.chdir(workdir)
        sys.path.insert(0, workdir)
        sys.meta_path.insert(0, finder)
        sys.stdout = out_stream
        sys.stderr = out_stream
        sys.stdin = in_stream
        virtual_entry = os.path.join(workdir, entry_key)
        sys.argv = [virtual_entry] + [str(a) for a in (extra_args or [])]

        def _virtual_input(prompt=""):
            if prompt:
                out_stream.write(str(prompt))
                out_stream.flush()
            if stop_ev.is_set():
                raise KeyboardInterrupt("Stopped by user")
            line = in_stream.readline()
            return line.rstrip("\r\n")

        def _virtual_getpass(prompt="Password: ", stream=None):
            return _virtual_input(prompt)

        def _virtual_term_size(*_a, **_kw):
            return os.terminal_size((80, 24))

        builtins.input = _virtual_input
        getpass.getpass = _virtual_getpass
        shutil.get_terminal_size = _virtual_term_size
        os.get_terminal_size = _virtual_term_size

        # Snapshot pre-existing sys.modules keys so imported script modules are cleaned in RAM
        before_mods = set(sys.modules.keys())

        src_text = mod_map[entry_key].decode("utf-8", errors="replace")
        code_obj = compile(src_text, virtual_entry, "exec")
        globs = {
            "__name__": "__main__",
            "__file__": virtual_entry,
            "__package__": "",
            "__builtins__": builtins,
        }
        try:
            sink.onStarted()
        except Exception:
            pass
        exec(code_obj, globs)
    except SystemExit as e:
        code = e.code
        exit_code = code if isinstance(code, int) else (0 if code is None else 1)
    except KeyboardInterrupt:
        exit_code = 130
        out_stream.write("\n[!] Execution stopped.\n")
    except Exception:
        exit_code = 1
        out_stream.write(traceback.format_exc())
    finally:
        with _LOCK:
            if _ACTIVE_SESSION is sess:
                _ACTIVE_SESSION = None
        after_mods = set(sys.modules.keys()) - before_mods
        loaded_prefixes.update(after_mods)
        for mod_name in loaded_prefixes:
            mod = sys.modules.get(mod_name)
            if mod is not None and isinstance(getattr(mod, "__loader__", None), _RamLoader):
                sys.modules.pop(mod_name, None)
        sys.meta_path[:] = old_meta
        sys.path[:] = old_sys_path
        sys.stdout = old_stdout
        sys.stderr = old_stderr
        sys.stdin = old_stdin
        sys.argv = old_argv
        builtins.input = old_input
        getpass.getpass = old_getpass
        shutil.get_terminal_size = old_term_size
        if old_os_term_size is not None:
            os.get_terminal_size = old_os_term_size
        try:
            os.chdir(old_cwd)
        except Exception:
            pass
        mod_map.clear()

    return f"EXIT:{exit_code}"
