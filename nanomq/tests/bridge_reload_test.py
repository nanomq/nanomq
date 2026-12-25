# This software is supplied under the MIT License. See LICENSE.txt.
"""Run python3 bridge_reload_test.py /path/to/nanomq with TLS and HTTP enabled."""

import argparse
import base64
import http.client
import json
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import time


HOST = "127.0.0.1"


def receive(sock, size):
    data = bytearray()
    while len(data) < size:
        part = sock.recv(size - len(data))
        assert part, "MQTT connection closed early"
        data.extend(part)
    return bytes(data)


def packet(sock, expected):
    flags, size = receive(sock, 2)
    assert flags == expected and size < 128, (flags, size)
    return receive(sock, size)


def put(port, node, expected):
    conn = http.client.HTTPConnection(HOST, port, timeout=5)
    try:
        token = base64.b64encode(b"test:bridge-test").decode()
        conn.request("PUT", "/api/v4/bridges/local", json.dumps({"local": node}),
                     {"Authorization": "Basic " + token, "Content-Type": "application/json"})
        with conn.getresponse() as response:
            body = response.read()
            assert response.status == expected, (response.status, body)
            if expected == 200:
                assert json.loads(body)["code"] == 0, body
    finally:
        conn.close()


def connack(peer, clientid, version):
    peer.settimeout(5)
    request = packet(peer, 0x10)
    # Bit 7 is the MQTT 3.1.1 bridge flag.
    assert (request[6] & 0x7F) == version and clientid in request, request
    # Advertise a Receive Maximum of 32 for MQTT 5.
    peer.sendall(b"\x20\x02\x00\x00" if version == 4 else b"\x20\x06\x00\x00\x03\x21\x00\x20")


def forward(local, peer, seq, topic):
    packet_id = seq.to_bytes(2, "big")
    payload = bytes([seq])
    local.sendall(b"\x32\x07\x00\x02in" + packet_id + payload)
    assert packet(local, 0x40) == packet_id
    msg = packet(peer, 0x32)
    header = len(topic).to_bytes(2, "big") + topic
    assert msg.startswith(header) and msg.endswith(payload), msg
    return b"\x40\x02" + msg[len(header):len(header) + 2]


def check(folder, upstream, local, http_port, server, version):
    local.sendall(b"\x10\x0f\x00\x04MQTT\x04\x02\x00\x3c\x00\x03pub")
    assert packet(local, 0x20) == b"\x00\x00"
    replacement = {"server": server, "enable": True, "proto_ver": version,
                   "clientid": "updated", "clean_start": True,
                   "forwards": [{"local_topic": "in", "remote_topic": "new", "qos": 1}]}
    with upstream.accept()[0] as peer:
        connack(peer, b"initial", version)
        # Hold the upstream PUBACK while the replacement fails during TLS setup.
        ack = forward(local, peer, 1, b"out")
        invalid = folder / "invalid.pem"
        invalid.write_text("invalid test certificate")
        # Both supported TLS backends parse client credentials during setup.
        put(http_port, {**replacement, "server": "tls+" + server,
                        "ssl": {"certfile": str(invalid), "keyfile": str(invalid)}}, 403)
        put(http_port, {**replacement, "server": "tls+" + server,
                        "ssl": {"cacertfile": str(folder / "missing.pem")}}, 403)
        put(http_port, {**replacement, "proto_ver": 9}, 403)
        peer.sendall(ack)
        forward(local, peer, 2, b"out")  # Retire with another PUBACK outstanding.
        # A subsequent valid replacement must retire the old connection.
        put(http_port, replacement, 200)
        assert peer.recv(1) == b""
    with upstream.accept()[0] as peer:
        connack(peer, b"updated", version)
        peer.sendall(forward(local, peer, 3, b"new"))


def main(binary, version):
    with tempfile.TemporaryDirectory(prefix="bridge-reload-") as tmp, socket.socket() as upstream:
        folder = Path(tmp)
        upstream.bind((HOST, 0))
        upstream.listen()
        upstream.settimeout(5)
        server = f"mqtt-tcp://{HOST}:{upstream.getsockname()[1]}"
        with socket.socket() as mqtt, socket.socket() as http:
            mqtt.bind((HOST, 0))
            http.bind((HOST, 0))
            port, http_port = mqtt.getsockname()[1], http.getsockname()[1]
            config = folder / "nanomq.conf"
            config.write_text(f"""
system {{ parallel=4 enable_ipc_internal=false
 hook_ipc_url="ipc://{tmp}/hook" cmd_ipc_url="ipc://{tmp}/cmd"
 exchange_ipc_url="ipc://{tmp}/exchange" }}
listeners.tcp {{ bind="{HOST}:{port}" }}
http_server {{ ip_addr="{HOST}" port={http_port}
 auth_type=basic username="test" password="bridge-test" }}
bridges.mqtt.local {{
 server="{server}" enable=true proto_ver={version} clientid="initial" clean_start=true
 forwards=[{{local_topic="in" remote_topic="out" qos=1 max_send_queue_len=2}}]
}}
""")
        env = {k: v for k, v in os.environ.items() if not k.startswith("NANOMQ_")}
        env["NANOMQ_PID_FILE"] = str(folder / "nanomq.pid")
        with (folder / "broker.log").open("w+") as log:
            proc = subprocess.Popen([binary.resolve(), "start", "--conf", config],
                                    cwd=folder, env=env, stdout=log, stderr=log)
            try:
                deadline = time.monotonic() + 5
                while True:
                    try:
                        local = socket.create_connection((HOST, port), timeout=5)
                        break
                    except ConnectionRefusedError:
                        if proc.poll() is not None or time.monotonic() >= deadline:
                            raise
                        time.sleep(0.02)
                with local:
                    check(folder, upstream, local, http_port, server, version)
                assert proc.poll() is None
            except Exception:
                print((folder / "broker.log").read_text(errors="replace")[-4000:])
                raise
            finally:
                if proc.poll() is None:
                    proc.kill()
                proc.wait()
        print(f"PASS MQTT level {version}: TLS reload rejected with QoS 1 pending, old bridge preserved, retry succeeded")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    binary = parser.parse_args().binary
    for version in (4, 5):
        main(binary, version)
