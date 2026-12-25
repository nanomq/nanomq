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


def request(port, method, path, data=None):
    conn = http.client.HTTPConnection(HOST, port, timeout=5)
    token = base64.b64encode(b"test:bridge-test").decode()
    conn.request(method, "/api/v4/bridges/" + path,
                 json.dumps(data) if data is not None else None,
                 {"Authorization": "Basic " + token, "Content-Type": "application/json"})
    return conn


def result(conn, expected):
    try:
        with conn.getresponse() as response:
            body = response.read()
            assert response.status == expected, (response.status, body)
            if expected == 200:
                data = json.loads(body)
                assert data["code"] == 0, body
                return data
    finally:
        conn.close()


def put(port, node, expected):
    result(request(port, "PUT", "local", {"local": node}), expected)


def current_topics(port):
    config = result(request(port, "GET", "local"), 200)
    current = config["data"]["bridge"]["nodes"][0]["subscription"]
    return [entry["remote_topic"] for entry in current]


def subscriptions(port, peer, local, version):
    topics = ["one", "two"]
    sub = [{"remote_topic": t, "local_topic": "local/" + t, "qos": 1} for t in topics]
    unsub = [{"topic": t} for t in topics]

    def exchange(action, ack_type, codes, status, expected):
        subscribe = action == "sub"
        payload = {"subscription": sub} if subscribe else {"unsubscription": unsub}
        conn = request(port, "POST", action + "/local", {"data": payload})
        packet_id = packet(peer, 0x82 if subscribe else 0xA2)[:2]
        ack = packet_id + (b"\x00" if version == 5 else b"") + codes
        peer.sendall(bytes([ack_type, len(ack)]) + ack)
        result(conn, status)
        assert current_topics(port) == expected

    # Listen on both the remote and local names to catch a missing remap.
    filters = b"\x00\x03one\x00\x00\x07local/#\x00"
    local.sendall(bytes([0x82, 2 + len(filters)]) + b"\x00\x01" + filters)
    assert packet(local, 0x90) == b"\x00\x01\x00\x00"

    def check_mapping(target, source=b"one", retain=False):
        body = len(source).to_bytes(2, "big") + source
        body += (b"\x00" if version == 5 else b"") + b"test"
        peer.sendall(bytes([0x30 | retain, len(body)]) + body)
        received = packet(local, 0x31 if retain and version == 4 else 0x30)
        assert received == len(target).to_bytes(2, "big") + target + b"test", received

    # A short, rejected or unrelated ACK must not commit a two-topic change.
    exchange("sub", 0x90, b"\x01", 400, [])
    exchange("sub", 0x90, b"\x01\x87" if version == 5 else b"\x01\x80", 400, [])
    exchange("sub", 0xB0, b"\x00\x00" if version == 5 else b"", 400, [])
    exchange("sub", 0x90, b"\x01\x01", 200, topics)
    check_mapping(b"local/one", retain=True)
    # A fresh local subscription must receive the retained, remapped message.
    local.sendall(b"\x82\x0c\x00\x02\x00\x07local/#\x00")
    assert packet(local, 0x31) == b"\x00\x09local/onetest"
    assert packet(local, 0x90) == b"\x00\x02\x00"

    # A rejected update leaves the old route intact. Repeating a successful
    # update must not create another subscription for the same filter.
    sub[0]["local_topic"] = "local/new"
    exchange("sub", 0x90, b"\x01\x87" if version == 5 else b"\x01\x80", 400, topics)
    check_mapping(b"local/one")
    for _ in range(2):
        exchange("sub", 0x90, b"\x01\x01", 200, topics)
        check_mapping(b"local/new")
    if version == 5:
        exchange("unsub", 0xB0, b"\x00\x87", 400, topics)
        check_mapping(b"local/new")
    exchange("unsub", 0xB0, b"\x00\x11" if version == 5 else b"", 200, [])
    check_mapping(b"one")

    sub[:] = [{"remote_topic": "one/#", "local_topic": "#", "qos": 1}]
    exchange("sub", 0x90, b"\x01", 200, ["one/#"])
    check_mapping(b"local/new", b"one/local/new")
    check_mapping(b"one")  # A zero-level match cannot produce an empty topic.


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
        subscriptions(http_port, peer, local, version)

        # Replace the socket while REST is still waiting for its SUBACK.
        payload = {"data": {"subscription": [
            {"remote_topic": "prior", "local_topic": "local/prior", "qos": 1}]}}
        pending = request(http_port, "POST", "sub/local", payload)
        packet(peer, 0x82)
        put(http_port, {**replacement, "clientid": "next-client"}, 200)
        result(pending, 400)
    with upstream.accept()[0] as peer:
        connack(peer, b"next-client", version)
        peer.sendall(forward(local, peer, 4, b"new"))
        assert current_topics(http_port) == []
        if version == 4:
            return

        one = {"remote_topic": "one", "local_topic": "local/one", "qos": 1}
        two = {"remote_topic": "two", "local_topic": "local/two", "qos": 1}
        put(http_port, {**replacement, "backoff_max": "1s",
                        "subscription": [{**one, "nolocal": False}]}, 200)
    with upstream.accept()[0] as peer:
        connack(peer, b"updated", version)
        initial = packet(peer, 0x82)
        assert initial[2:] == b"\x00\x00\x03one\x01", initial
        peer.sendall(b"\x90\x04" + initial[:2] + b"\x00\x01")
        peer.sendall(forward(local, peer, 5, b"new"))

        props = {"user_properties": [{"key": "k", "value": "v"}]}
        data = {"subscription": [one, two], "sub_properties": props}
        pending = request(http_port, "POST", "sub/local", {"data": data})
        update = packet(peer, 0x82)
        peer.sendall(b"\x90\x05" + update[:2] + b"\x00\x01\x01")
        result(pending, 200)
    with upstream.accept()[0] as peer:
        connack(peer, b"updated", version)
        replay = packet(peer, 0x82)
        # Only the new filter uses No Local. Neither SUB includes an identifier.
        expected = b"\x07\x26\x00\x01k\x00\x01v\x00\x03one\x09\x00\x03two\x0d"
        assert update[2:] == replay[2:] == expected, (update, replay)
        peer.sendall(b"\x90\x05" + replay[:2] + b"\x00\x01\x01")
        config = result(request(http_port, "GET", "local"), 200)
        assert config["data"]["bridge"]["nodes"][0]["sub_properties"] == props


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
        print(f"PASS MQTT level {version}: reload rollback, QoS 1, retry and subscription ACKs")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    binary = parser.parse_args().binary
    for version in (4, 5):
        main(binary, version)
