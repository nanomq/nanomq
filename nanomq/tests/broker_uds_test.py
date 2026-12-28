# This software is supplied under the MIT License. See LICENSE.txt.
"""Run with python3 broker_uds_test.py /path/to/nanomq on Linux."""

import base64
from contextlib import contextmanager
import http.client
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time


def receive(stream, size):
    data = bytearray()
    while len(data) < size:
        part = stream.recv(size - len(data))
        assert part, "MQTT connection closed early"
        data.extend(part)
    return bytes(data)


def read_packet(stream):
    flags = receive(stream, 1)[0]
    length = 0
    for shift in range(0, 28, 7):
        octet = receive(stream, 1)[0]
        length |= (octet & 127) << shift
        if octet < 128:
            return flags, receive(stream, length)
    raise AssertionError("invalid MQTT remaining length")


def tcp_listeners(pid):
    # /proc/net covers the entire namespace. Only count this broker's sockets.
    proc = Path("/proc") / str(pid)
    sockets = set()
    for fd in (proc / "fd").iterdir():
        try:
            sockets.add(os.readlink(fd))
        except FileNotFoundError:
            pass
    for name in ("tcp", "tcp6"):
        table = proc / "net" / name
        if table.exists():
            for row in table.read_text().splitlines()[1:]:
                fields = row.split()
                if fields[3] == "0A" and f"socket:[{fields[9]}]" in sockets:
                    yield int(fields[1].split(":")[1], 16)


@contextmanager
def broker(binary, mixed, extra=""):
    with tempfile.TemporaryDirectory(prefix="nmq-uds-") as tmp, socket.socket() as reserved:
        folder = Path(tmp)
        path = folder / "mqtt.sock"
        rest = folder / "rest.sock"
        reserved.bind(("127.0.0.1", 0))
        reserved.listen()
        disabled = reserved.getsockname()[1]
        tcp = None
        args = [str(Path(binary).resolve()), "start", "--conf", str(folder / "test.conf")]
        config = f"""
log {{
    to = [console]
    level = warn
}}
system {{
    parallel = 4
    hook_ipc_url = "ipc://{tmp}/hook.sock"
    cmd_ipc_url = "ipc://{tmp}/cmd.sock"
}}
"""
        if mixed:
            with socket.socket() as free:
                free.bind(("127.0.0.1", 0))
                tcp = free.getsockname()
            config += f"""
listeners.tcp.active.bind = "127.0.0.1:{tcp[1]}"
listeners.tcp.disabled {{
    bind = "127.0.0.1:{disabled}"
    enable = false
}}
listeners.uds.uds_url = "{path}"
http_server {{
    ip_addr = "127.0.0.1"
    port = {disabled}
    uds_url = "http+uds://"
}}
"""
        else:
            args.extend(["--url", "nmq-uds://" + str(path)])
            config += f"""
http_server {{
    uds_url = "http+uds://{rest}"
    permissions = "0600"
    username = "test"
    password = "test"
    auth_type = "basic"
}}
"""
        config += extra
        (folder / "test.conf").write_text(config)
        env = {k: v for k, v in os.environ.items() if not k.startswith("NANOMQ_")}
        env["NANOMQ_PID_FILE"] = str(folder / "broker.pid")
        with (folder / "log").open("w+") as log:
            proc = subprocess.Popen(args, cwd=tmp, env=env, stdout=log, stderr=log)
            try:
                deadline = time.monotonic() + 8
                while not (path.exists() and (mixed or rest.exists()) and
                           (folder / "cmd.sock").exists()):
                    assert proc.poll() is None and time.monotonic() < deadline, "startup failed"
                    time.sleep(0.02)
                (folder / "test.conf").write_text(config.replace("level = warn", "level = info"))
                result = subprocess.run([args[0], "reload", "--conf", args[3]], env=env, cwd=tmp,
                                        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=8)
                assert result.returncode == 0 and b"reload succeed!" in result.stdout, result.stdout
                ports = list(tcp_listeners(proc.pid))
                assert ports == ([tcp[1]] if mixed else []), ports
                yield path, rest, tcp
                assert proc.poll() is None
            finally:
                proc.terminate()
                try:
                    proc.wait(5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
                    raise
                log.seek(0)
                output = log.read()
                if sys.exc_info()[0] or proc.returncode != 0:
                    print(output[-4000:], file=sys.stderr)
                if not sys.exc_info()[0]:
                    assert proc.returncode == 0, proc.returncode
                    assert "ERROR: AddressSanitizer" not in output and "runtime error:" not in output, output
                    if not mixed:
                        assert "Serving MQTT UDS" in output, output


def connect(stream, addr, version):
    stream.settimeout(5)
    stream.connect(addr)
    props = b"\0" if version == 5 else b""
    stream.sendall(b"\x10" + bytes([13 + len(props)]) + b"\0\4MQTT" +
                   bytes([version, 2, 0, 60]) + props + b"\0\1" + bytes([48 + version]))
    flags, ack = read_packet(stream)
    assert flags == 0x20 and ack[:2] == b"\0\0", (flags, ack)
    if version == 5:
        assert len(ack) == ack[2] + 3, ack
    else:
        assert len(ack) == 2, ack


def check_publish(stream, payload, qos, retain=False):
    flags, body = read_packet(stream)
    assert flags == 0x30 | (qos << 1) | retain, (flags, body[:30])
    assert body.startswith(b"\0\3uds"), body[:30]
    # MQTT 5 properties may be attached when forwarding.
    pos = 7 if qos else 5
    assert body[pos] < 128 and body[pos + 1 + body[pos]:] == payload, body[:30]
    if qos:
        pid = body[5:7]
        stream.sendall((b"\x40\2" if qos == 1 else b"\x50\2") + pid)
        if qos == 2:
            flags, body = read_packet(stream)
            assert flags == 0x62 and body[:2] == pid, (flags, body)
            stream.sendall(b"\x70\2" + pid)


def check_http(rest, sub):
    with socket.socket(socket.AF_UNIX) as stream:
        stream.settimeout(5)
        stream.connect(str(rest))
        stream.sendall(b"GET /api/v4/clients HTTP/1.1\r\nHost: localhost\r\n\r\n")
        with http.client.HTTPResponse(stream) as response:
            response.begin()
            assert response.status == 401, response.status
    payload = "x" * 4096
    body = json.dumps(dict(topic="uds", payload=payload, qos=0,
                           retain=False, clientid="rest")).encode()
    with socket.socket(socket.AF_UNIX) as stream:
        stream.settimeout(5)
        stream.connect(str(rest))
        stream.sendall(b"POST /api/v4/mqtt/publish HTTP/1.1\r\nHost: localhost\r\n"
                       b"Authorization: Basic " + base64.b64encode(b"test:test") +
                       b"\r\nContent-Type: application/json\r\nExpect: 100-continue\r\n"
                       b"Content-Length: %d\r\n\r\n" % len(body))
        interim = b"HTTP/1.1 100 Continue\r\n\r\n"
        assert receive(stream, len(interim)) == interim
        stream.sendall(body)
        with http.client.HTTPResponse(stream) as response:
            response.begin()
            assert response.status == 200 and json.loads(response.read())["code"] == 0
    check_publish(sub, payload.encode(), 0)


def check_outputs(binary):
    # Send the same publication to a local MQTT bridge and HTTP receiver.
    with tempfile.TemporaryDirectory(prefix="nmq-out-") as tmp, socket.socket(
            socket.AF_UNIX) as upstream, socket.socket(socket.AF_UNIX) as hook:
        for listener, name in ((upstream, "upstream"), (hook, "events")):
            listener.bind(f"{tmp}/{name}.sock")
            listener.listen()
            listener.settimeout(6)
        config = f"""
webhook {{
    uds_url = "{tmp}/events.sock"
    url = "http://localhost/events?source=broker"
    headers.content-type = "application/json"
    body.encoding = plain
    pool_size = 1
    events = [{{ event = "on_message_publish", topic = "local/events" }}]
}}
bridges.mqtt.local {{
    server = "mqtt-uds://{tmp}/upstream.sock"
    proto_ver = 5
    clientid = "local-bridge"
    forwards = [{{ local_topic = "local/events", remote_topic = "events", qos = 1 }}]
}}
"""
        with broker(binary, False, config) as (path, _, _), upstream.accept()[0] as remote:
            remote.settimeout(5)
            flags, body = read_packet(remote)
            assert flags == 0x10 and body[6] == 5 and b"local-bridge" in body
            remote.sendall(b"\x20\x03\0\0\0")
            with socket.socket(socket.AF_UNIX) as pub:
                connect(pub, str(path), 4)
                for i in range(4):
                    payload = f"event-{i}".encode()
                    body = b"\0\x0clocal/events\0\1" + payload
                    pub.sendall(bytes([0x32, len(body)]) + body)
                    assert read_packet(pub) == (0x40, b"\0\1")
                    flags, body = read_packet(remote)
                    assert flags == 0x32 and body.startswith(b"\0\6events") and body.endswith(payload)
                    remote.sendall(b"\x40\2" + body[8:10])
                    with hook.accept()[0] as stream, stream.makefile("rb") as request:
                        stream.settimeout(5)
                        assert request.readline() == b"POST /events?source=broker HTTP/1.1\r\n"
                        headers = http.client.parse_headers(request)
                        assert headers["Host"] == "localhost"
                        assert headers["Content-Type"] == "application/json"
                        event = json.loads(request.read(int(headers["Content-Length"])))
                        assert event["topic"] == "local/events" and event["payload"] == payload.decode(), event
    print("PASS simultaneous MQTT 5 bridge and WebHook over UDS")


def check_invalid_urls(binary):
    with tempfile.TemporaryDirectory(prefix="nmq-urls-") as tmp:
        path = Path(tmp) / "existing"
        path.write_text("keep")
        env = {k: v for k, v in os.environ.items() if not k.startswith("NANOMQ_")}
        env["NANOMQ_PID_FILE"] = str(Path(tmp) / "broker.pid")
        for url in ("mqtt-uds://" + str(path), "nmq-uds:/tmp/invalid",
                    "nmq-uds://relative", "nmq-uds://" + str(path)):
            result = subprocess.run([str(Path(binary).resolve()), "start", "--url", url],
                                    cwd=tmp, env=env, stdout=subprocess.PIPE,
                                    stderr=subprocess.STDOUT, timeout=5)
            assert result.returncode > 0, (url, result.stdout)
            assert path.read_text() == "keep"
    print("PASS invalid listener URLs and occupied file path")


def main(binary):
    check_invalid_urls(binary)
    for mixed in (False, True):
        with broker(binary, mixed) as (path, rest, tcp), socket.socket(
                socket.AF_INET if mixed else socket.AF_UNIX) as pub, socket.socket(socket.AF_UNIX) as sub:
            connect(pub, tcp or str(path), 4)
            pub.sendall(b"\x33\x08\0\3uds\0\1R")
            assert read_packet(pub) == (0x40, b"\0\1")
            connect(sub, str(path), 5)
            sub.sendall(b"\x82\x09\0\1\0\0\3uds\2")
            # The broker is allowed to deliver retained messages before SUBACK.
            if sub.recv(1, socket.MSG_PEEK) == b"\x90":
                assert read_packet(sub) == (0x90, b"\0\1\0\2")
                check_publish(sub, b"R", 1, retain=True)
            else:
                check_publish(sub, b"R", 1, retain=True)
                assert read_packet(sub) == (0x90, b"\0\1\0\2")
            pub.sendall(b"\x30\x06\0\3uds0")
            check_publish(sub, b"0", 0)
            pub.sendall(b"\x34\x08\0\3uds\0\2Q")
            assert read_packet(pub) == (0x50, b"\0\2")
            pub.sendall(b"\x62\2\0\2")
            assert read_packet(pub) == (0x70, b"\0\2")
            check_publish(sub, b"Q", 2)
            if not mixed:
                check_http(rest, sub)
            pub.sendall(b"\xe0\0")
            sub.sendall(b"\xe0\0")
    check_outputs(binary)
    print("PASS UDS-only and mixed TCP/UDS listeners, MQTT 3.1.1 to 5, QoS 0/1/2, retain, HTTP 100 Continue, CLI reload and SIGTERM")


if __name__ == "__main__":
    main(sys.argv[1])
