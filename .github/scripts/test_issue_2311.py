#!/usr/bin/env python3
"""Regression test for nanomq/nanomq#2311.

GET /api/v4/subscriptions documents the clientid, topic, qos and share query
parameters, but used to ignore them and return every subscription.

Two clients subscribe to a few filters, including a shared subscription, and
each query is checked against the exact set of (clientid, topic, qos) rows it
should return. Unknown parameters and bad values must get 400.

Runs its own broker on dedicated ports; safe to call from test.py while the
shared broker owns 1883 and 8081.
"""

import os
import shutil
import socket
import subprocess
import tempfile
import threading
import time
from pathlib import Path

import paho.mqtt.client as mqtt
import requests

HOST = "127.0.0.1"
MQTT_PORT = 1894
HTTP_PORT = 8094
BASE = f"http://{HOST}:{HTTP_PORT}/api/v4/subscriptions"
AUTH = ("admin", "public")

SUBS = {
    "c2311_a": [("t2311/a", 0), ("t2311/+/x", 1), ("$share/g1/t2311/s", 2)],
    "c2311_b": [("t2311/a", 2), ("t2311/#", 1), ("$share/g2/t2311/s", 0)],
}


def find_nanomq():
    if os.environ.get("NANOMQ_BIN"):
        return os.environ["NANOMQ_BIN"]
    found = shutil.which("nanomq")
    if found:
        return found
    repo_root = Path(__file__).resolve().parents[2]
    local = repo_root / "build" / "nanomq" / "nanomq"
    if local.exists():
        return str(local)
    raise FileNotFoundError("nanomq binary not found (PATH, NANOMQ_BIN, build/nanomq)")


def write_conf(workdir):
    conf = (
        f'listeners.tcp {{ bind = "{HOST}:{MQTT_PORT}" }}\n'
        "http_server {\n"
        f"    port = {HTTP_PORT}\n"
        "    username = admin\n"
        "    password = public\n"
        "    auth_type = basic\n"
        "}\n"
    )
    path = os.path.join(workdir, "nanomq_2311.conf")
    with open(path, "w") as f:
        f.write(conf)
    return path


def wait_for_port(port, timeout=10.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.create_connection((HOST, port), timeout=0.3):
                return True
        except OSError:
            time.sleep(0.1)
    return False


def subscribe_client(clientid, subs):
    done = threading.Event()
    client = mqtt.Client(
        mqtt.CallbackAPIVersion.VERSION2,
        client_id=clientid,
        protocol=mqtt.MQTTv5,
    )
    client.on_subscribe = lambda *args: done.set()
    client.connect(HOST, MQTT_PORT)
    client.loop_start()
    client.subscribe([(t, q) for t, q in subs])
    if not done.wait(5):
        raise RuntimeError(f"{clientid}: no SUBACK")
    return client


def query(params):
    r = requests.get(BASE, params=params, auth=AUTH,
                     headers={"Connection": "close"}, timeout=5)
    rows = None
    if r.status_code == 200:
        rows = {(d["clientid"], d["topic"], d["qos"])
                for d in r.json()["data"]
                if d["clientid"].startswith("c2311_")}
    return r.status_code, rows


def expect(params, want):
    want = {(c, t, q) for c, t, q in want}
    status, rows = query(params)
    ok = status == 200 and rows == want
    print(f"issue_2311 {params}: {'ok' if ok else 'FAIL'}")
    if not ok:
        print(f"    status={status}\n    got={sorted(rows or [])}\n"
              f"    want={sorted(want)}")
    return ok


def expect_raw(query_string, code):
    # requests normalizes some escapes, so set the URL after preparing
    # the request to send the query exactly as written
    req = requests.Request("GET", BASE, auth=AUTH,
                           headers={"Connection": "close"}).prepare()
    req.url = f"{BASE}?{query_string}"
    with requests.Session() as session:
        r = session.send(req, timeout=5)
    ok = r.status_code == code
    print(f"issue_2311 ?{query_string} -> {r.status_code}: "
          f"{'ok' if ok else 'FAIL'}")
    return ok


def expect_status(params, code):
    status, _ = query(params)
    ok = status == code
    print(f"issue_2311 {params} -> {status}: {'ok' if ok else 'FAIL'}")
    return ok


def run_checks():
    every = [(c, t, q) for c, subs in SUBS.items() for t, q in subs]
    ok = expect({}, every)
    ok = expect({"clientid": "c2311_a"},
                [r for r in every if r[0] == "c2311_a"]) and ok
    ok = expect({"topic": "t2311/a"},
                [("c2311_a", "t2311/a", 0), ("c2311_b", "t2311/a", 2)]) and ok
    ok = expect({"qos": "1"},
                [("c2311_a", "t2311/+/x", 1), ("c2311_b", "t2311/#", 1)]) and ok
    ok = expect({"topic": "t2311/a", "qos": "2"},
                [("c2311_b", "t2311/a", 2)]) and ok
    ok = expect({"clientid": "c2311_b", "topic": "t2311/#"},
                [("c2311_b", "t2311/#", 1)]) and ok
    # shared subscriptions: by group, and by filter with or without prefix
    ok = expect({"share": "g1"},
                [("c2311_a", "$share/g1/t2311/s", 2)]) and ok
    ok = expect({"topic": "t2311/s"},
                [("c2311_a", "$share/g1/t2311/s", 2),
                 ("c2311_b", "$share/g2/t2311/s", 0)]) and ok
    ok = expect({"topic": "$share/g2/t2311/s"},
                [("c2311_b", "$share/g2/t2311/s", 0)]) and ok
    ok = expect({"clientid": "nobody"}, []) and ok
    ok = expect_status({"qos": "3"}, 400) and ok
    ok = expect_status({"qos": "x"}, 400) and ok
    ok = expect_status({"unknown": "1"}, 400) and ok
    # an encoded NUL must not cut the topic short
    ok = expect_raw("topic=t2311/a%00x", 400) and ok

    # path clientid combined with query filters
    r = requests.get(f"{BASE}/c2311_a", params={"qos": "2"}, auth=AUTH,
                     headers={"Connection": "close"}, timeout=5)
    rows = {(d["clientid"], d["topic"], d["qos"]) for d in r.json()["data"]}
    path_ok = r.status_code == 200 and rows == {
        ("c2311_a", "$share/g1/t2311/s", 2)}
    print(f"issue_2311 /c2311_a?qos=2: {'ok' if path_ok else 'FAIL'}")
    return ok and path_ok


def issue_2311_test():
    nanomq_bin = find_nanomq()
    workdir = tempfile.mkdtemp(prefix="nanomq_2311_")
    conf = write_conf(workdir)
    log = os.path.join(workdir, "nanomq_2311.log")
    proc = subprocess.Popen(
        [nanomq_bin, "start", "--conf", conf, "--log_level", "warn",
         "--log_stdout", "false", "--log_file", log],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    clients = []
    ok = False
    try:
        if not (wait_for_port(MQTT_PORT) and wait_for_port(HTTP_PORT)):
            print("issue_2311: broker did not start")
            return False
        for cid, subs in SUBS.items():
            clients.append(subscribe_client(cid, subs))
        ok = run_checks()
        return ok
    except Exception as e:
        # report a failure instead of raising, so test.py still stops
        # the shared broker
        print(f"issue_2311: {type(e).__name__}: {e}")
        return False
    finally:
        for c in clients:
            c.disconnect()
            c.loop_stop()
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
        if not ok and os.path.exists(log):
            with open(log, errors="replace") as f:
                for line in f.readlines()[-20:]:
                    print("    " + line.rstrip())
        shutil.rmtree(workdir, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(0 if issue_2311_test() else 1)
