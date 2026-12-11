#!/usr/bin/env python3
"""keyring-agent: let an AI agent ask your phone's Keyring app for a key.

  pip install cryptography
  python3 keyring-agent.py connect KRC1.... --name "Claude"  # from Keyring › Settings › Agents › Connect
  python3 keyring-agent.py pair --name "Claude Code"     # shows a pairing code; paste it into Keyring
  python3 keyring-agent.py get github --reason "push the fix"
  python3 keyring-agent.py get openai --env-file .env    # writes OPENAI_API_KEY=... into .env
  python3 keyring-agent.py get github vercel supabase --env-file .env   # several keys, one fingerprint
  python3 keyring-agent.py mcp                           # run as an MCP server (Claude, Cursor, ...)

Every request pops up on the phone and needs a fingerprint. Requests and answers are end-to-end
encrypted (P-256 ECDH, HKDF-SHA256, AES-256-GCM); the relay (ntfy.sh) only sees scrambled text.
State (this agent's private key) lives in ~/.config/keyring-agent/ (or $KEYRING_AGENT_HOME), mode 600.
"""
import argparse
import base64
import json
import os
import secrets
import sys
import time
import urllib.parse
import urllib.request

try:
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
except ImportError:
    sys.exit("keyring-agent needs the 'cryptography' package: pip install cryptography")

VERSION = "1.3"
RELAY_ENV = os.environ.get("KEYRING_RELAY")
RELAY = RELAY_ENV or "https://ntfy.sh"
# Relays Keyring listens on while connecting (some agent sandboxes block ntfy.sh).
RELAYS = ["https://ntfy.sh", "https://ntfy.envs.net", "https://ntfy.adminforge.de"]
HOME = os.environ.get("KEYRING_AGENT_HOME") or os.path.join(os.path.expanduser("~"), ".config", "keyring-agent")
STATE = os.path.join(HOME, "state.json")


def enc(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def dec(s):
    s = s.strip()
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def die(msg, code=1):
    print(msg, file=sys.stderr)
    sys.exit(code)


# ---------------------------------------------------------------- state

def load():
    if not os.path.exists(STATE):
        return None
    with open(STATE) as f:
        return json.load(f)


def save(st):
    os.makedirs(HOME, mode=0o700, exist_ok=True)
    tmp = STATE + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(st, f)
    os.replace(tmp, STATE)


# ---------------------------------------------------------------- crypto (matches AgentProtocol.kt)

def priv_of(st):
    return serialization.load_der_private_key(dec(st["priv"]), password=None)


def keys(st):
    shared = priv_of(st).exchange(ec.ECDH(), serialization.load_der_public_key(dec(st["phonePub"])))
    salt = st["topic"].encode()

    def k(info):
        return HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=info.encode()).derive(shared)

    return k("keyring-agent-v1 req"), k("keyring-agent-v1 rep")


def seal(key, aad, plain):
    nonce = secrets.token_bytes(12)
    return nonce + AESGCM(key).encrypt(nonce, plain, aad.encode())


def open_(key, aad, blob):
    return AESGCM(key).decrypt(blob[:12], blob[12:], aad.encode())


# ---------------------------------------------------------------- relay

def http(url, data=None, headers=None, timeout=20):
    req = urllib.request.Request(url, data=data, headers={"User-Agent": "keyring-agent/" + VERSION, **(headers or {})})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read().decode("utf-8", "replace")


def poll(topic, since):
    """Messages on topic since a unix time (seconds)."""
    try:
        text = http(f"{RELAY}/{topic}/json?poll=1&since={int(since)}")
    except Exception as e:  # network blip: try again next round
        print(f"(relay: {e})", file=sys.stderr)
        return []
    out = []
    for line in text.splitlines():
        try:
            m = json.loads(line)
        except ValueError:
            continue
        if m.get("event") == "message":
            out.append(m.get("message", ""))
    return out


# ---------------------------------------------------------------- commands

def cmd_pair(a):
    st = load()
    if a.finish:
        if not st or st.get("paired"):
            die("Nothing to finish. Run: keyring-agent pair --name \"...\"")
        return wait_pair(st, a.timeout)
    if st and st.get("paired") and not a.force:
        die(f"Already paired as \"{st['name']}\". Use --force to pair again (the old link stops working).")
    k = ec.generate_private_key(ec.SECP256R1())
    topic = "kr" + secrets.token_hex(16)
    st = {
        "v": 1, "name": a.name[:40], "topic": topic, "paired": False, "createdAt": int(time.time()),
        "priv": enc(k.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())),
        "pub": enc(k.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)),
    }
    save(st)
    code = "KRP1." + enc(json.dumps({"v": 1, "n": st["name"], "k": st["pub"], "t": topic}, separators=(",", ":")).encode())
    print("Pairing code. Copy all of it, then in Keyring: Settings › Connect an agent › Paste pairing code.\n")
    print(code + "\n")
    if a.no_wait:
        print("Then run: keyring-agent pair --finish")
        return
    wait_pair(st, a.timeout)


def wait_pair(st, timeout):
    print("Waiting for your phone…", file=sys.stderr)
    since = st["createdAt"] - 5
    end = time.time() + timeout
    while time.time() < end:
        for msg in poll(st["topic"] + "-a", since):
            if not msg.startswith("KRA1."):
                continue
            try:
                pub, sealed = msg[5:].split(".", 1)
                if st.get("phonePub") and pub != st["phonePub"]:
                    continue  # connect: only the phone that made the code may answer
                trial = dict(st, phonePub=pub)
                _, rep = keys(trial)
                info = json.loads(open_(rep, "keyring/ack/" + st["topic"], dec(sealed)))
            except Exception:
                continue  # not from the phone that holds the code
            if info.get("ok"):
                st.update(phonePub=pub, paired=True, phone=info.get("phone", "phone"))
                save(st)
                print(f"Connected to Keyring on {st['phone']}. Ask for a key with: keyring-agent get <service> (or: keyring-agent vault <service>)")
                return
        time.sleep(3)
    die("Timed out waiting for the phone. Run: keyring-agent pair --finish")


def upsert_env(path, name, value):
    lines = []
    if os.path.exists(path):
        with open(path) as f:
            lines = f.read().splitlines()
    q = value if all(c.isalnum() or c in "-_./:+=@" for c in value) else json.dumps(value)
    line = f"{name}={q}"
    for i, l in enumerate(lines):
        if l.split("=", 1)[0].strip().removeprefix("export ").strip() == name:
            lines[i] = line
            break
    else:
        lines.append(line)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write("\n".join(lines) + "\n")


def env_name(r):
    if r.get("env"):
        return r["env"]
    base = "".join(c if c.isalnum() else "_" for c in (r.get("service") or r.get("label") or "KEY").upper()).strip("_")
    return (base or "KEY") + ("_PASSWORD" if r.get("kind") == "login" else "_TOKEN" if r.get("kind") == "token" else "_CODE")


class KeyringError(Exception):
    def __init__(self, msg, code=1):
        super().__init__(msg)
        self.code = code


def post_request(st, data, headers):
    """1.3 self-healing: try the saved relay first, then the others; remember the one that worked."""
    global RELAY
    cands = [RELAY] + [r for r in RELAYS if r != RELAY]
    errors = []
    for r in cands:
        try:
            http(f"{r}/{st['topic']}-p", data=data, headers=headers)
        except Exception as e:
            errors.append(f"{r}: {e}")
            continue
        if r != RELAY or st.get("relay") != r:
            RELAY = r
            st["relay"] = r
            save(st)
        return r
    raise KeyringError("Couldn't reach any relay:\n  " + "\n  ".join(errors))


def ask(queries, reason="", vault=False, timeout=150):
    """Asks the phone for one or more keys. Returns a list of answer dicts (one per key sent)."""
    st = load()
    if not st or not st.get("paired"):
        raise KeyringError("Not connected yet. In Keyring: Settings > Agents > Connect an agent, then run the prompt it gives you.")
    queries = [q.strip()[:80] for q in queries if q and q.strip()][:10]
    if not queries:
        raise KeyringError("Say which key you need, e.g. github")
    if vault and len(queries) > 1:
        raise KeyringError("vault mode takes one key at a time.")
    req_key, rep_key = keys(st)
    rid = secrets.token_hex(12)
    now = int(time.time())
    msg = {"id": rid, "q": queries[0], "r": (reason or "")[:200], "ts": now}
    if len(queries) > 1:
        msg["qs"] = queries
    if vault:
        msg["m"] = "vault"
    body = json.dumps(msg, separators=(",", ":")).encode()
    d = enc(seal(req_key, "keyring/req/" + st["topic"], body))
    click = f"keyring://req?t={st['topic']}&d={d}"
    if vault:
        title = f"{st['name']} wants to save a key"
    elif len(queries) > 1:
        title = f"{st['name']} wants {len(queries)} keys"
    else:
        title = f"Key request from {st['name']}"
    post_request(st, "Tap to review it in Keyring.".encode(), {
        "Title": title.encode("ascii", "replace").decode(), "Click": click, "Priority": "4", "Tags": "key",
    })
    what = ", ".join(queries)
    print(f"Asked your phone for {what}. Approve it in Keyring...", file=sys.stderr)
    end = time.time() + timeout
    while time.time() < end:
        for m in poll(st["topic"] + "-a", now - 5):
            if not m.startswith("KRR1."):
                continue
            try:
                r = json.loads(open_(rep_key, "keyring/rep/" + st["topic"], dec(m[5:])))
            except Exception:
                continue
            if r.get("id") != rid:
                continue
            if not r.get("ok"):
                raise KeyringError("Declined on the phone.", 3)
            if vault:
                r.pop("value", None)  # never keep a value in vault mode
                return [{k: r.get(k, "") for k in ("label", "service", "kind", "env")}]
            items = r.get("items")
            if isinstance(items, list):
                return [i for i in items if isinstance(i, dict) and "value" in i]
            return [r]
        time.sleep(2)
    raise KeyringError("No answer from the phone in time. The request has expired; ask again.", 4)


def cmd_get(a):
    vault = getattr(a, "vault", False)
    queries = a.query if isinstance(a.query, list) else [a.query]
    try:
        got = ask(queries, a.reason, vault, a.timeout)
    except KeyringError as e:
        die(str(e), e.code)
    if vault:
        r = got[0]
        print(json.dumps(r))
        print(f"Copied {r.get('label')} on the phone; paste it into the secure form.", file=sys.stderr)
        return
    if len(queries) > 1 and len(got) < len(queries):
        sent = {g.get("q") for g in got}
        skipped = [q for q in queries if q not in sent]
        if skipped:
            print("Not sent: " + ", ".join(skipped), file=sys.stderr)
    multi = len(got) > 1
    if a.env_file:
        for r in got:
            name = (a.env_name if not multi and a.env_name else None) or env_name(r)
            upsert_env(a.env_file, name, r["value"])
            print(f"Saved {r.get('label')} as {name} in {a.env_file}", file=sys.stderr)
    elif a.format == "json":
        print(json.dumps(got if multi else got[0]))
    elif a.format == "env" or multi:
        for r in got:
            print(f"{(a.env_name if not multi and a.env_name else None) or env_name(r)}={r['value']}")
    else:
        print(got[0]["value"])


def cmd_connect(a):
    """0.7.0 one-prompt connect: the phone made the keys and the code; we just say hello."""
    i = a.code.find("KRC1.")
    if i < 0:
        die("That isn't a Keyring connect code (it starts with KRC1.).")
    raw = "".join(c for c in a.code[i + 5:] if c.isalnum() or c in "-_")
    try:
        info = json.loads(dec(raw))
        topic, phone_pub = info["t"], info["k"]
        assert info.get("v") == 1 and 20 <= len(topic) <= 64
        serialization.load_der_public_key(dec(phone_pub))
    except Exception:
        die("That connect code is damaged. Make a new one in Keyring.")
    old = load()
    if old and old.get("paired"):
        with open(STATE + ".bak", "w") as f:
            json.dump(old, f)
    k = ec.generate_private_key(ec.SECP256R1())
    st = {
        "v": 1, "name": (a.name or "AI agent")[:40], "topic": topic, "paired": False, "createdAt": int(time.time()),
        "priv": enc(k.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())),
        "pub": enc(k.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)),
        "phonePub": phone_pub,
    }
    save(st)
    req_key, _ = keys(st)
    body = json.dumps({"n": st["name"], "ts": int(time.time())}, separators=(",", ":")).encode()
    hello = "KRH1." + st["pub"] + "." + enc(seal(req_key, "keyring/hello/" + topic, body))
    # 1.2: say hello on the first relay this machine can reach; remember it for every later call.
    global RELAY
    cands = [r for r in (info.get("r") or RELAYS) if isinstance(r, str) and r.startswith("https://")] or RELAYS
    if RELAY_ENV:
        cands = [RELAY_ENV] + [r for r in cands if r != RELAY_ENV]
    used, errors = None, []
    for r in cands:
        try:
            http(f"{r}/{topic}-h", data=hello.encode())
            used = r
            break
        except Exception as e:
            errors.append(f"{r}: {e}")
    if not used:
        die("Couldn't reach any relay:\n  " + "\n  ".join(errors))
    RELAY = used
    st["relay"] = used
    save(st)
    print(f"Said hello through {used}.", file=sys.stderr)
    wait_pair(st, a.timeout)


# ---------------------------------------------------------------- 1.3 MCP server (stdio)

MCP_TOOLS = [
    {
        "name": "keyring_get_keys",
        "description": "Ask the user's phone (Keyring app) for API keys or tokens. The user approves on the phone with a fingerprint. "
                       "Pass several services to get them all with one approval. Prefer env_file: the keys are written there and never shown to you.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "services": {"type": "array", "items": {"type": "string"}, "description": "What you need, e.g. [\"github\", \"vercel\"]"},
                "reason": {"type": "string", "description": "Shown on the phone, e.g. 'deploy the site'"},
                "env_file": {"type": "string", "description": "Path of a .env file to write NAME=value lines into (recommended)"},
            },
            "required": ["services"],
        },
    },
    {
        "name": "keyring_secure_form",
        "description": "Open your own secure secret form first, then call this: the phone copies the chosen key so the user pastes it into that form. "
                       "The value never comes back here.",
        "inputSchema": {
            "type": "object",
            "properties": {"service": {"type": "string"}, "reason": {"type": "string"}},
            "required": ["service"],
        },
    },
    {
        "name": "keyring_connect",
        "description": "Connect to the user's Keyring app with the KRC1. code from Keyring > Settings > Agents > Connect an agent.",
        "inputSchema": {
            "type": "object",
            "properties": {"code": {"type": "string"}, "name": {"type": "string", "description": "Your name, shown on the phone"}},
            "required": ["code"],
        },
    },
    {"name": "keyring_status", "description": "Is this agent connected to Keyring?", "inputSchema": {"type": "object", "properties": {}}},
]


def _captured(fn):
    """Runs a CLI step with its output captured (stdout is the MCP channel)."""
    import contextlib
    import io
    out, err = io.StringIO(), io.StringIO()
    ok = True
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            fn()
        except SystemExit as e:
            ok = e.code in (None, 0)
    return ok, (out.getvalue() + err.getvalue()).strip()


def mcp_call(name, args):
    global RELAY
    if name == "keyring_status":
        return _captured(lambda: cmd_status(None))
    if name == "keyring_connect":
        ns = argparse.Namespace(code=str(args.get("code", "")), name=str(args.get("name") or "AI agent"), timeout=120)
        return _captured(lambda: cmd_connect(ns))
    if name == "keyring_secure_form":
        got = ask([str(args.get("service", ""))], str(args.get("reason") or ""), True, 180)
        r = got[0]
        return True, f"Copied {r.get('label')} on the phone. Ask the user to paste it into your secure form. Details: {json.dumps(r)}"
    if name == "keyring_get_keys":
        services = args.get("services") or []
        if isinstance(services, str):
            services = [services]
        got = ask([str(x) for x in services], str(args.get("reason") or ""), False, 150)
        path = args.get("env_file")
        if path:
            names = []
            for r in got:
                n = env_name(r)
                upsert_env(os.path.expanduser(str(path)), n, r["value"])
                names.append(n)
            return True, f"Wrote {', '.join(names)} to {path}. The values were not shown to you."
        return True, json.dumps([{k: r.get(k, "") for k in ("q", "label", "service", "kind", "env", "username", "value")} for r in got])
    raise KeyringError(f"Unknown tool {name}")


def cmd_mcp(_):
    """Newline-delimited JSON-RPC 2.0 over stdio, as MCP clients expect."""
    def send(o):
        sys.stdout.write(json.dumps(o) + "\n")
        sys.stdout.flush()

    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            m = json.loads(line)
        except ValueError:
            send({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}})
            continue
        mid, method, params = m.get("id"), m.get("method"), m.get("params") or {}
        if mid is None:
            continue  # notifications (initialized, cancelled, ...)
        if method == "initialize":
            send({"jsonrpc": "2.0", "id": mid, "result": {
                "protocolVersion": params.get("protocolVersion") or "2025-06-18",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "keyring", "version": VERSION},
                "instructions": "Use keyring_get_keys whenever you need an API key or token. The user approves each request on their phone.",
            }})
        elif method == "ping":
            send({"jsonrpc": "2.0", "id": mid, "result": {}})
        elif method == "tools/list":
            send({"jsonrpc": "2.0", "id": mid, "result": {"tools": MCP_TOOLS}})
        elif method == "tools/call":
            try:
                ok, text = mcp_call(params.get("name"), params.get("arguments") or {})
            except KeyringError as e:
                ok, text = False, str(e)
            except Exception as e:  # never crash the server
                ok, text = False, f"{type(e).__name__}: {e}"
            send({"jsonrpc": "2.0", "id": mid, "result": {"content": [{"type": "text", "text": text or "Done."}], "isError": not ok}})
        else:
            send({"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": f"Unknown method {method}"}})


def cmd_status(_):
    st = load()
    if not st:
        print("Not paired.")
    elif not st.get("paired"):
        print(f"Pairing started as \"{st['name']}\" but not finished. Run: keyring-agent pair --finish")
    else:
        print(f"Paired as \"{st['name']}\" with {st.get('phone', 'phone')}.")


def cmd_unpair(_):
    if os.path.exists(STATE):
        os.remove(STATE)
    print("Forgot the pairing on this side. Also disconnect it in Keyring › Settings.")


def main():
    p = argparse.ArgumentParser(prog="keyring-agent", description="Ask your phone's Keyring app for a key.")
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("pair", help="pair this agent with your phone")
    s.add_argument("--name", default="AI agent", help="how the agent shows up on the phone")
    s.add_argument("--timeout", type=int, default=600)
    s.add_argument("--no-wait", action="store_true", help="print the code and exit; finish with --finish")
    s.add_argument("--finish", action="store_true", help="wait for the phone to confirm a printed code")
    s.add_argument("--force", action="store_true")
    s.set_defaults(fn=cmd_pair)
    s = sub.add_parser("get", help="ask the phone for a key")
    s.add_argument("query", nargs="+", help="what you need, e.g. github (or several: github vercel supabase)")
    s.add_argument("--reason", help="shown on the phone")
    s.add_argument("--timeout", type=int, default=150)
    s.add_argument("--format", choices=["value", "env", "json"], default="value")
    s.add_argument("--env-file", help="write NAME=value into this .env file instead of printing")
    s.add_argument("--env-name", help="variable name to use")
    s.set_defaults(fn=cmd_get)
    s = sub.add_parser("vault", help="ask the phone to copy a key for pasting into the agent's secure form; the value never comes here")
    s.add_argument("query")
    s.add_argument("--reason", help="shown on the phone")
    s.add_argument("--timeout", type=int, default=180)
    s.set_defaults(fn=cmd_get, vault=True)
    s = sub.add_parser("connect", help="connect using the prompt from Keyring › Agents › Connect")
    s.add_argument("code", help="the KRC1. code")
    s.add_argument("--name", default="AI agent", help="how the agent shows up on the phone")
    s.add_argument("--timeout", type=int, default=120)
    s.set_defaults(fn=cmd_connect)
    sub.add_parser("status").set_defaults(fn=cmd_status)
    sub.add_parser("mcp", help="run as an MCP server over stdio (Claude, Cursor, ChatGPT desktop...)").set_defaults(fn=cmd_mcp)
    sub.add_parser("unpair").set_defaults(fn=cmd_unpair)
    a = p.parse_args()
    global RELAY
    st0 = load()
    if not RELAY_ENV and st0 and st0.get("relay", "").startswith("https://"):
        RELAY = st0["relay"]  # the relay chosen at connect time
    a.fn(a)


if __name__ == "__main__":
    main()
