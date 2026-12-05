#!/usr/bin/env python3
"""Regression test for nanomq/nanomq#2494.

An MQTT 5 bridge must accept a CONNACK whose Property Length is 0
(MQTT 5.0 section 2.2.2.1). It used to treat the missing property list as a
malformed packet and reconnect forever.

A minimal fake remote broker answers the bridge's CONNECT and records what the
bridge sends next. The bridge has one subscription, so a bridge that accepted
the CONNACK sends a SUBSCRIBE on the same connection. A CONNACK that carries a
Receive Maximum property runs as a control.
"""

import os
import shutil
import socket
import subprocess
import tempfile
import threading
import time
from pathlib import Path

HOST = "127.0.0.1"
REMOTE_PORT = 1897
LOCAL_PORT = 1896
WAIT = 8.0

CONNACK_NO_PROPS = bytes([0x20, 0x03, 0x00, 0x00, 0x00])
# Receive Maximum = 65534
CONNACK_RECV_MAX = bytes([0x20, 0x06, 0x00, 0x00, 0x03, 0x21, 0xFF, 0xFE])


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


class PacketTimeout(Exception):
    """A packet started but did not complete in time."""


def read_packet(conn):
    """Read one MQTT packet, return (type, body) or None on close.

    Only the wait for the first byte may time out and be retried. Once a
    packet has started, the rest must arrive within 5 seconds; otherwise
    PacketTimeout is raised and the connection counts as broken, since
    the bytes read so far cannot be resumed.
    """
    head = conn.recv(1)
    if not head:
        return None
    idle = conn.gettimeout()
    conn.settimeout(5.0)
    try:
        return read_rest(conn, head)
    except socket.timeout:
        raise PacketTimeout() from None
    finally:
        conn.settimeout(idle)


def read_rest(conn, head):
    mult, length = 1, 0
    while True:
        b = conn.recv(1)
        if not b:
            return None
        length += (b[0] & 0x7F) * mult
        if b[0] & 0x80 == 0:
            break
        mult *= 128
    body = b""
    while len(body) < length:
        chunk = conn.recv(length - len(body))
        if not chunk:
            return None
        body += chunk
    return head[0] >> 4, body


class FakeBroker:
    def __init__(self, connack):
        self.connack = connack
        self.connects = 0
        self.subscribes = 0
        self.closed = 0
        self.teardown = False
        self.stop = False
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind((HOST, REMOTE_PORT))
        self.sock.listen(8)
        self.sock.settimeout(0.5)
        self.thread = threading.Thread(target=self.run, daemon=True)
        self.thread.start()

    def serve(self, conn):
        conn.settimeout(0.5)
        while not self.stop:
            try:
                pkt = read_packet(conn)
            except socket.timeout:
                continue
            except (OSError, PacketTimeout):
                pkt = None
            try:
                if pkt is not None:
                    self.reply(conn, *pkt)
            except OSError:
                pkt = None
            if pkt is None:
                # EOF, a read or send error, or a stalled packet before
                # teardown all mean the bridge lost this connection
                if not self.teardown:
                    self.closed += 1
                return

    def reply(self, conn, ptype, body):
        if ptype == 1:
            self.connects += 1
            conn.sendall(self.connack)
        elif ptype == 8:
            self.subscribes += 1
            # SUBACK: packet id, no properties, granted QoS 0
            conn.sendall(bytes([0x90, 0x04]) + body[:2] + b"\x00\x00")
        elif ptype == 12:
            conn.sendall(b"\xd0\x00")

    def run(self):
        while not self.stop:
            try:
                conn, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            threading.Thread(target=self.serve, args=(conn,), daemon=True).start()

    def close(self):
        self.stop = True
        self.sock.close()
        self.thread.join(timeout=2)


def write_conf(workdir):
    conf = (
        f'listeners.tcp {{ bind = "127.0.0.1:{LOCAL_PORT}" }}\n'
        "bridges.mqtt.issue2494 {\n"
        f'    server = "mqtt-tcp://{HOST}:{REMOTE_PORT}"\n'
        "    proto_ver = 5\n"
        '    clientid = "bridge_2494"\n'
        "    keepalive = 60s\n"
        "    clean_start = true\n"
        "    subscription = [\n"
        '        { remote_topic = "t2494/#", local_topic = "t2494/#", qos = 0 }\n'
        "    ]\n"
        "}\n"
    )
    path = os.path.join(workdir, "nanomq_2494.conf")
    with open(path, "w") as f:
        f.write(conf)
    return path


def run_case(name, connack, nanomq_bin, workdir):
    broker = FakeBroker(connack)
    conf = write_conf(workdir)
    log = os.path.join(workdir, f"nanomq_2494_{name}.log")
    proc = subprocess.Popen(
        [nanomq_bin, "start", "--conf", conf, "--log_level", "debug",
         "--log_stdout", "false", "--log_file", log],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        deadline = time.time() + WAIT
        while time.time() < deadline and broker.subscribes == 0:
            time.sleep(0.2)
        # leave time for a reconnect loop to show up
        time.sleep(2.0)
    finally:
        broker.teardown = True
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
        broker.close()

    # one connection that subscribed and stayed open until teardown
    ok = (broker.subscribes >= 1 and broker.connects == 1
          and broker.closed == 0)
    print(f"issue_2494 [{name}]: connects={broker.connects} "
          f"subscribes={broker.subscribes} closed={broker.closed} "
          f"-> {'ok' if ok else 'FAIL'}")
    if not ok and os.path.exists(log):
        with open(log, errors="replace") as f:
            for line in f.readlines()[-20:]:
                print("    " + line.rstrip())
    return ok


def issue_2494_test():
    nanomq_bin = find_nanomq()
    workdir = tempfile.mkdtemp(prefix="nanomq_2494_")
    try:
        ok = run_case("receive_maximum", CONNACK_RECV_MAX, nanomq_bin, workdir)
        ok = run_case("no_properties", CONNACK_NO_PROPS, nanomq_bin, workdir) and ok
        return ok
    finally:
        shutil.rmtree(workdir, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(0 if issue_2494_test() else 1)
