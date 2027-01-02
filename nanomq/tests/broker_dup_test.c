// Check the actual MQTT wire headers, including broker retransmissions.
#undef NDEBUG
#include "include/broker.h"
#include "include/mqtt_api.h"
#include "tests_api.h"
#include "core/reap.h"
#include <nng/protocol/mqtt/mqtt_parser.h>
#include <nng/protocol/mqtt/nmq_mqtt.h>
#include <nng/supplemental/nanolib/file.h>
#include <nng/supplemental/nanolib/hash_table.h>

typedef struct {
	nng_stream        *stream;
	nng_stream_dialer *dialer;
	nng_aio           *aio;
} wire_client;

static void
wire_io(wire_client *client, void *buf, size_t len, bool send)
{
	while (len > 0) {
		nng_iov iov = { buf, len };
		assert(nng_aio_set_iov(client->aio, 1, &iov) == 0);
		if (send) {
			nng_stream_send(client->stream, client->aio);
		} else {
			nng_stream_recv(client->stream, client->aio);
		}
		nng_aio_wait(client->aio);
		assert(nng_aio_result(client->aio) == 0);
		size_t count = nng_aio_count(client->aio);
		assert(count > 0 && count <= len);
		buf = (uint8_t *) buf + count;
		len -= count;
	}
}

// Test packets deliberately fit in a one-byte Remaining Length field.
static void
wire_send(wire_client *client, uint8_t header, const uint8_t *body, size_t len)
{
	uint8_t packet[128];
	assert(len < sizeof(packet) - 2);
	packet[0] = header;
	packet[1] = (uint8_t) len;
	memcpy(packet + 2, body, len);
	wire_io(client, packet, len + 2, true);
}

static size_t
wire_recv(wire_client *client, uint8_t *header, uint8_t *body)
{
	uint8_t len;
	wire_io(client, header, 1, false);
	wire_io(client, &len, 1, false);
	assert(len < 128);
	wire_io(client, body, len, false);
	return len;
}

static void
expect_ack(wire_client *client, uint8_t expected, uint16_t pid)
{
	uint8_t header, body[128];
	size_t  len = wire_recv(client, &header, body);
	assert(header == expected && len >= 2);
	assert(body[0] == (pid >> 8) && body[1] == (pid & 0xff));
}

static void
wire_dial(wire_client *client, const char *url)
{
	assert(nng_aio_alloc(&client->aio, NULL, NULL) == 0);
	nng_aio_set_timeout(client->aio, 5000);
	assert(nng_stream_dialer_alloc(&client->dialer, url) == 0);
	if (strstr(url, "ws") != NULL) {
		assert(nng_stream_dialer_set_string(
		    client->dialer, NNG_OPT_WS_PROTOCOL, "mqtt") == 0);
	}
#ifdef NNG_SUPP_TLS
	if (strstr(url, "tls+") != NULL || strstr(url, "wss:") != NULL) {
		assert(nng_stream_dialer_set_int(client->dialer,
		    NNG_OPT_TLS_AUTH_MODE, NNG_TLS_AUTH_MODE_NONE) == 0);
	}
#endif
	nng_stream_dialer_dial(client->dialer, client->aio);
	nng_aio_wait(client->aio);
	assert(nng_aio_result(client->aio) == 0);
	client->stream = nng_aio_get_output(client->aio, 0);
}

static void
wire_open_quota(wire_client *client, const char *url, uint8_t version, char id,
    uint16_t receive_max)
{
	uint8_t header, body[128];
	uint8_t connect[17] = {
		0, 4, 'M', 'Q', 'T', 'T', version, 2, 0, 60,
		0, 0, 1, (uint8_t) id
	};
	wire_dial(client, url);
	size_t connect_len = version == 5 ? 14 : 13;
	if (version == 4) {
		memmove(connect + 10, connect + 11, 3);
	} else if (receive_max != 0) {
		memmove(connect + 14, connect + 11, 3);
		connect[10] = 3;
		connect[11] = 0x21; // Receive Maximum
		connect[12] = receive_max >> 8;
		connect[13] = receive_max & 0xff;
		connect_len = 17;
	}
	wire_send(client, 0x10, connect, connect_len);
	assert(wire_recv(client, &header, body) >= 2);
	assert(header == 0x20 && body[1] == 0);
}

static void
wire_open(wire_client *client, const char *url, uint8_t version, char id)
{
	wire_open_quota(client, url, version, id, 0);
}

static void
wire_close(wire_client *client)
{
	nng_stream_close(client->stream);
	nng_stream_free(client->stream);
	nng_stream_dialer_free(client->dialer);
	nng_aio_free(client->aio);
}

static void
subscribe(wire_client *client, uint8_t version, uint8_t options)
{
	uint8_t body[] = { 0, 1, 0, 0, 3, 'd', 'u', 'p', options };
	if (version == 4) {
		memmove(body + 2, body + 3, 6);
	}
	wire_send(client, 0x82, body, version == 5 ? 9 : 8);
	uint8_t header, reply[128];
	size_t len = wire_recv(client, &header, reply);
	assert(header == 0x90 && len == (version == 5 ? 4 : 3));
	assert(reply[0] == 0 && reply[1] == 1 && reply[len - 1] == (options & 3));
}

static void
publish_id(wire_client *client, uint8_t version, uint8_t qos, bool dup,
    uint16_t pid)
{
	uint8_t body[16] = { 0, 3, 'd', 'u', 'p' };
	size_t  len = 5;
	if (qos > 0) {
		body[len++] = pid >> 8;
		body[len++] = pid & 0xff;
	}
	if (version == 5) {
		body[len++] = 0; // Property Length
	}
	body[len++] = 'o';
	body[len++] = 'k';
	wire_send(client, 0x30 | (qos << 1) | (dup ? 8 : 0), body, len);
	if (qos > 0) {
		expect_ack(client, qos == 1 ? 0x40 : 0x50, pid);
	}
	if (qos == 2) {
		uint8_t packet_id[] = { pid >> 8, pid & 0xff };
		wire_send(client, 0x62, packet_id, sizeof(packet_id));
		expect_ack(client, 0x70, pid);
	}
}

static void
publish(wire_client *client, uint8_t version, uint8_t qos, bool dup)
{
	publish_id(client, version, qos, dup, 7);
}

static uint16_t
expect_publish(wire_client *client, uint8_t version, uint8_t qos, bool dup)
{
	uint8_t header, body[128];
	size_t  len = wire_recv(client, &header, body);
	uint8_t expected = 0x30 | (qos << 1) | (dup ? 8 : 0);
	if (header != expected) {
		fprintf(stderr, "PUBLISH: expected 0x%02x, received 0x%02x\n",
		    expected, header);
	}
	assert(header == expected);
	assert(len == 7 + (qos > 0 ? 2 : 0) + (version == 5 ? 1 : 0));
	assert(memcmp(body, "\0\3dup", 5) == 0);
	size_t   pos = 5;
	uint16_t pid = 0;
	if (qos > 0) {
		pid = ((uint16_t) body[pos] << 8) | body[pos + 1];
		pos += 2;
		assert(pid != 0);
	}
	if (version == 5) {
		assert(body[pos++] == 0);
	}
	assert(memcmp(body + pos, "ok", 2) == 0);
	return pid;
}

static void
ack_publish(wire_client *client, uint8_t qos, uint16_t pid)
{
	uint8_t body[] = { (uint8_t) (pid >> 8), (uint8_t) pid };
	if (qos > 0) {
		wire_send(client, qos == 1 ? 0x40 : 0x50, body, sizeof(body));
	}
	if (qos == 2) {
		expect_ack(client, 0x62, pid);
		wire_send(client, 0x70, body, sizeof(body));
	}
}

static void
test_forward(const char *puburl, const char *url, uint8_t pubver, uint8_t subver)
{
	wire_client pub, sub[3];
	wire_open(&pub, puburl, pubver, 'p');
	for (uint8_t qos = 0; qos < 3; qos++) {
		wire_open(&sub[qos], url, subver, '0' + qos);
		subscribe(&sub[qos], subver, qos);
	}
	for (uint8_t qos = 0; qos < 3; qos++) {
		for (int dup = 0; dup <= (qos > 0 ? 1 : 0); dup++) {
			printf("%s MQTT %u -> %u, publish QoS %u DUP %d\n",
			    url, pubver, subver, qos, dup);
			publish(&pub, pubver, qos, dup);
			for (uint8_t sqos = 0; sqos < 3; sqos++) {
				uint8_t out_qos = qos < sqos ? qos : sqos;
				uint16_t pid = expect_publish(
				    &sub[sqos], subver, out_qos, false);
				ack_publish(&sub[sqos], out_qos, pid);
			}
		}
	}
	for (int i = 0; i < 3; i++) {
		wire_close(&sub[i]);
	}
	wire_close(&pub);
}

static void
test_retry(const char *puburl, const char *url, uint8_t version)
{
	wire_client pub, sub;
	wire_open(&pub, puburl, version, 'p');
	wire_open(&sub, url, version, 's');
	subscribe(&sub, version, 1);
	publish(&pub, version, 1, false);
	uint16_t pid = expect_publish(&sub, version, 1, false);
	// Withhold PUBACK: the broker must set DUP and reuse its packet ID.
	assert(expect_publish(&sub, version, 1, true) == pid);
	ack_publish(&sub, 1, pid);
	wire_close(&sub);
	wire_close(&pub);
}

static void
test_overlapping_retry(const char *puburl, const char *url, uint8_t version)
{
	wire_client pub, sub;
	wire_open(&pub, puburl, version, 'p');
	wire_open(&sub, url, version, 's');
	// The two QoS 0 deliveries fill the first IOV batch. The QoS 1
	// delivery is continued by the TCP/TLS send callback.
	uint8_t body[] = { 0, 2, 0,
		0, 3, 'd', 'u', 'p', 0,
		0, 1, '+', 0,
		0, 1, '#', 1 };
	if (version == 4) {
		memmove(body + 2, body + 3, sizeof(body) - 3);
	}
	wire_send(&sub, 0x82, body, sizeof(body) - (version == 4 ? 1 : 0));
	uint8_t header, reply[128];
	size_t len = wire_recv(&sub, &header, reply);
	assert(header == 0x90 && len == (version == 5 ? 6 : 5));
	assert(memcmp(reply + len - 3, "\0\0\1", 3) == 0);
	publish(&pub, version, 1, false);
	expect_publish(&sub, version, 0, false);
	expect_publish(&sub, version, 0, false);
	uint16_t pid = expect_publish(&sub, version, 1, false);
	expect_publish(&sub, version, 0, false);
	expect_publish(&sub, version, 0, false);
	assert(expect_publish(&sub, version, 1, true) == pid);
	ack_publish(&sub, 1, pid);
	wire_close(&sub);
	wire_close(&pub);
}

static void
expect_ping(wire_client *client)
{
	uint8_t header, body[128] = { 0 };
	wire_send(client, 0xc0, body, 0);
	assert(wire_recv(client, &header, body) == 0 && header == 0xd0);
}

static void
repeat_ack(wire_client *client, uint8_t qos, uint16_t pid)
{
	// Several already-completed acknowledgements in the same stream write.
	uint8_t packets[12];
	for (int i = 0; i < 3; i++) {
		packets[4 * i] = qos == 1 ? 0x40 : 0x70;
		packets[4 * i + 1] = 2;
		packets[4 * i + 2] = pid >> 8;
		packets[4 * i + 3] = pid & 0xff;
	}
	wire_io(client, packets, sizeof(packets), true);
}

static void
repeat_ack_with_ping(wire_client *client, uint8_t qos, uint16_t pid)
{
	// Accepted packets on both sides of a filtered ACK in one WS frame.
	uint8_t packets[] = { 0xc0, 0, qos == 1 ? 0x40 : 0x70, 2,
		pid >> 8, pid & 0xff, 0xc0, 0 };
	uint8_t header, body[128];
	wire_io(client, packets, sizeof(packets), true);
	for (int i = 0; i < 2; i++) {
		assert(wire_recv(client, &header, body) == 0 && header == 0xd0);
	}
}

static char next_test_client_id = '!';

static void
test_subscribe_identifier(const char *puburl, const char *url)
{
	wire_client pub, sub;
	uint8_t header, reply[128];
	const uint8_t single[] = { 0, 1, 2, SUBSCRIPTION_IDENTIFIER, 42,
		0, 3, 'd', 'u', 'p', 0 };
	const uint8_t delivery[] = { 0, 3, 'd', 'u', 'p', 2,
		SUBSCRIPTION_IDENTIFIER, 42, 'o', 'k' };

	wire_open(&pub, puburl, 5, next_test_client_id++);
	wire_open(&sub, url, 5, next_test_client_id++);
	wire_send(&sub, 0x82, single, sizeof(single));
	assert(wire_recv(&sub, &header, reply) == 4 && header == CMD_SUBACK);
	assert(memcmp(reply, "\0\1\0\0", 4) == 0);
	publish(&pub, 5, 0, false);
	assert(wire_recv(&sub, &header, reply) == sizeof(delivery));
	assert(header == CMD_PUBLISH);
	assert(memcmp(reply, delivery, sizeof(delivery)) == 0);
	wire_close(&sub);
	wire_close(&pub);
}

static void
expect_closed_after(wire_client *client, uint8_t *packet, size_t len)
{
	uint8_t byte;
	nng_iov iov = { &byte, 1 };
	nng_aio *recv;
	assert(nng_aio_alloc(&recv, NULL, NULL) == 0);
	nng_aio_set_timeout(recv, 5000);
	assert(nng_aio_set_iov(recv, 1, &iov) == 0);
	// Post the read before a rejection can close a WebSocket stream.
	nng_stream_recv(client->stream, recv);
	if (len != 0) {
		wire_io(client, packet, len, true);
	}
	nng_aio_wait(recv);
	int rv = nng_aio_result(recv);
	nng_aio_free(recv);
	assert(rv == NNG_ECLOSED || rv == NNG_ECONNSHUT ||
	    rv == NNG_ECONNRESET || rv == NNG_ECONNREFUSED);
	wire_close(client);
}

static void
expect_closed(wire_client *client)
{
	expect_closed_after(client, NULL, 0);
}

#ifdef DELAY_DISCONNECT
#include <stdatomic.h>

static atomic_uchar pause_reply;
static atomic_bool fail_disconnect;
static _Atomic(nng_aio *) delayed_send;
extern void __real_nni_pipe_send(nni_pipe *, nng_aio *);
extern nng_msg *__real_nano_dismsg_composer(
    reason_code, char *, uint8_t *, property *);

nng_msg *
__wrap_nano_dismsg_composer(
    reason_code code, char *reason, uint8_t *ref, property *props)
{
	if (atomic_exchange(&fail_disconnect, false)) {
		return NULL;
	}
	return __real_nano_dismsg_composer(code, reason, ref, props);
}

// Stand in for a transport with a blocked final write. All PUBLISHes
// still use the real transport and its session database.
void
__wrap_nni_pipe_send(nni_pipe *pipe, nng_aio *aio)
{
	uint8_t type = nng_msg_get_type(nng_aio_get_msg(aio));
	if (type != 0 && atomic_compare_exchange_strong(&pause_reply, &type, 0)) {
		assert(nng_aio_begin(aio));
		atomic_store(&delayed_send, aio);
		return;
	}
	__real_nni_pipe_send(pipe, aio);
}

static nng_aio *
wait_delayed_send(void)
{
	nng_time deadline = nng_clock() + 1000;
	while (atomic_load(&delayed_send) == NULL && nng_clock() < deadline) {
		nng_msleep(1);
	}
	nng_aio *send = atomic_exchange(&delayed_send, NULL);
	assert(send != NULL);
	return send;
}
#endif

enum disconnect_mode {
	NORMAL_REPLY, DELAY_REPLY, TIMEOUT_REPLY, RESUME_PENDING,
	FULL_QUEUE, ALLOC_FAILURE, ZERO_EXPIRY, SEND_FAILURE, CLIENT_DISCONNECT
};

// Return a blocked write when the reconnect must drain the old queue.
static nng_aio *
disconnect_subscriber(wire_client *pub, wire_client *sub, char id,
    enum disconnect_mode mode)
{
	bool immediate = mode == NORMAL_REPLY || mode == ZERO_EXPIRY;
	uint8_t header, body[128];
	uint8_t batch[] = { CMD_PINGREQ, 0, 0x82, 13, 0, 2, 4,
		SUBSCRIPTION_IDENTIFIER, 1, SUBSCRIPTION_IDENTIFIER, 2,
		0, 3, 'd', 'u', 'p', 0 };

#ifdef DELAY_DISCONNECT
	nng_pipe pipe = { .id = nanomq_siphash_32(&id, 1, NULL) };
	if (mode == FULL_QUEUE || mode == ALLOC_FAILURE ||
	    mode == SEND_FAILURE || mode == CLIENT_DISCONNECT) {
		// Hold PINGRESP so the transport has not stored the publications.
		atomic_store(&pause_reply, CMD_PINGRESP);
		wire_io(sub, batch, 2, true);
		nng_aio *send = wait_delayed_send();
		publish(pub, 5, 1, false);
		if (mode != ALLOC_FAILURE) {
			publish(pub, 5, 2, false);
		}
		expect_ping(pub);
		if (mode == CLIENT_DISCONNECT) {
			uint8_t packet[] = { CMD_DISCONNECT, 0 };
			expect_closed_after(sub, packet, sizeof(packet));
			assert(nng_pipe_status(pipe));
			return send;
		}
		if (mode == SEND_FAILURE) {
			nng_aio_finish(send, NNG_ECLOSED);
			expect_closed(sub);
			assert(nng_pipe_status(pipe));
			return NULL;
		}
		atomic_store(&fail_disconnect, mode == ALLOC_FAILURE);
		expect_closed_after(sub, batch + 2, sizeof(batch) - 2);
		assert(nng_pipe_status(pipe) && !atomic_load(&fail_disconnect));
		nng_aio_finish(send, NNG_ECLOSED);
		return NULL;
	}
	if (!immediate) {
		atomic_store(&pause_reply, CMD_DISCONNECT);
	}
#else
	(void) id;
#endif
	// The final reply must follow the preceding PINGRESP.
	wire_io(sub, batch, sizeof(batch), true);
	assert(wire_recv(sub, &header, body) == 0 && header == CMD_PINGRESP);
	if (immediate) {
		assert(wire_recv(sub, &header, body) == 2 && header == CMD_DISCONNECT);
		assert(body[0] == PROTOCOL_ERROR && body[1] == 0);
		expect_closed(sub);
		publish(pub, 5, 1, false);
		expect_ping(pub);
		return NULL;
	}
#ifdef DELAY_DISCONNECT
	nng_aio *send = wait_delayed_send();
	assert(!nng_pipe_status(pipe));
	if (mode == DELAY_REPLY) {
		for (uint8_t qos = 0; qos <= 2; qos++) {
			publish(pub, 5, qos, false);
		}
		expect_ping(pub); // Fanout finished while the write was pending.
		assert(!nng_pipe_status(pipe));
		nng_aio_finish(send, NNG_ECLOSED);
		expect_closed(sub);
		return NULL;
	}
	expect_closed(sub); // Only the broker timer can close it.
	assert(nng_pipe_status(pipe));
	if (mode == RESUME_PENDING) {
		// The old write must not own this offline delivery.
		publish(pub, 5, 1, false);
		expect_ping(pub);
		return send;
	}
	nng_aio_finish(send, NNG_ECLOSED);
	nng_time deadline = nng_clock() + 5000;
	while (nng_pipe_status(pipe) && nng_clock() < deadline) {
		nng_msleep(10);
	}
	assert(!nng_pipe_status(pipe));
#endif
	return NULL;
}

// Both ordinary closes and rejected updates must retain queued deliveries.
static void
test_session_handoff(const char *url, enum disconnect_mode mode)
{
	wire_client pub, sub;
	uint8_t header, body[128];
	char id = 'i' + mode;
	bool resume = mode != TIMEOUT_REPLY && mode != ZERO_EXPIRY;
	bool qos2 = mode == DELAY_REPLY || mode == FULL_QUEUE ||
	    mode == SEND_FAILURE || mode == CLIENT_DISCONNECT;
	uint8_t expiry = mode == TIMEOUT_REPLY ? 1 : mode == ZERO_EXPIRY ? 0 : 60;
	// Clean Start discards a previous session. A nonzero expiry must still
	// preserve this new session, including deliveries pending at disconnect.
	uint8_t connect[] = { 0, 4, 'M', 'Q', 'T', 'T', 5,
		mode == DELAY_REPLY ? 2 : 0, 0, 0,
		5, SESSION_EXPIRY_INTERVAL, 0, 0, 0, expiry, 0, 1, id };

	wire_open(&pub, url, 5, next_test_client_id++);
	wire_dial(&sub, url);
	wire_send(&sub, CMD_CONNECT, connect, sizeof(connect));
	assert(wire_recv(&sub, &header, body) >= 3 && header == CMD_CONNACK);
	assert(body[0] == 0 && body[1] == 0);
	subscribe(&sub, 5, qos2 ? 2 : 1);
	nng_aio *pending = disconnect_subscriber(&pub, &sub, id, mode);

	connect[7] = 0; // Always request resumption.
	wire_dial(&sub, url);
	wire_send(&sub, CMD_CONNECT, connect, sizeof(connect));
	assert(wire_recv(&sub, &header, body) >= 3 && header == CMD_CONNACK);
	assert(body[0] == resume && body[1] == 0);
	if (pending != NULL) {
		nng_aio_finish(pending, NNG_ECLOSED);
	}
	if (resume) {
		ack_publish(&sub, 1, expect_publish(&sub, 5, 1, true));
	}
	if (qos2) {
		ack_publish(&sub, 2, expect_publish(&sub, 5, 2, true));
	}
	expect_ping(&sub);
	wire_close(&sub);
	wire_close(&pub);
	if (mode == RESUME_PENDING) {
		// Leave this session cached. Shutdown must not wait for expiry.
		nng_pipe pipe = { .id = nanomq_siphash_32(&id, 1, NULL) };
		nng_time deadline = nng_clock() + 5000;
		while (!nng_pipe_status(pipe) && nng_clock() < deadline) {
			nng_msleep(1);
		}
		assert(nng_pipe_status(pipe));
		return;
	}
	wire_open(&sub, url, 5, id); // Discard the persistent session.
	wire_close(&sub);
}

#ifdef DELAY_DISCONNECT
static void
open_session(wire_client *client, const char *url, char id, bool clean,
    uint8_t expiry, int will_delay, bool present)
{
	uint8_t connect[] = { 0, 4, 'M', 'Q', 'T', 'T', 5, clean ? 2 : 0, 0, 60,
		5, SESSION_EXPIRY_INTERVAL, 0, 0, 0, expiry, 0, 1, id,
		5, WILL_DELAY_INTERVAL, 0, 0, 0, (uint8_t) will_delay,
		0, 3, 'd', 'u', 'p', 0, 2, 'o', 'k' };
	size_t len = 19;
	if (will_delay >= 0) {
		connect[7] |= 4;
		len = sizeof(connect);
		if (will_delay == 0) {
			connect[19] = 0; // No Will properties
			memmove(connect + 20, connect + 25, 9);
			len -= 5;
		}
	}
	uint8_t header, body[128];
	wire_dial(client, url);
	wire_send(client, CMD_CONNECT, connect, len);
	assert(wire_recv(client, &header, body) >= 3 && header == CMD_CONNACK);
	assert(body[0] == present && body[1] == 0);
}

// Keep the expired session's event pending until its replacement has a
// SUBACK. Delaying the worker must not change the replacement's routing.
static atomic_int end_stage;
static atomic_uint end_id;
static _Thread_local bool processing_end;
extern uint8_t __real_nng_msg_cmd_type(nng_msg *);
extern void __real_nng_ctx_recv(nng_ctx, nng_aio *);

uint8_t
__wrap_nng_msg_cmd_type(nng_msg *msg)
{
	uint8_t cmd = __real_nng_msg_cmd_type(msg);
	if (cmd == CMD_SESSION_END && nng_msg_get_pipe(msg).id == atomic_load(&end_id)) {
		atomic_store(&end_stage, 1);
		nng_time deadline = nng_clock() + 5000;
		while (atomic_load(&end_stage) == 1 && nng_clock() < deadline) {
			nng_msleep(1);
		}
		assert(atomic_load(&end_stage) == 2);
		processing_end = true;
	}
	return cmd;
}

void
__wrap_nng_ctx_recv(nng_ctx ctx, nng_aio *aio)
{
	// The same worker rearms its receive after finishing CMD_SESSION_END.
	if (processing_end) {
		processing_end = false;
		atomic_store(&end_stage, 3);
	}
	__real_nng_ctx_recv(ctx, aio);
}

static void
test_late_session_end(const char *url)
{
	wire_client sub, pub;
	char id = 'L';
	uint32_t pid = nanomq_siphash_32(&id, 1, NULL);
	atomic_store(&end_id, pid);
	open_session(&sub, url, id, true, 60, -1, false);
	subscribe(&sub, 5, 0);
	uint8_t disconnect[] = { CMD_DISCONNECT, 0 };
	expect_closed_after(&sub, disconnect, sizeof(disconnect));
	open_session(&sub, url, id, true, 0, -1, false);
	nng_time deadline = nng_clock() + 3000;
	while (!atomic_load(&end_stage) && nng_clock() < deadline) {
		nng_msleep(1);
	}
	assert(atomic_load(&end_stage) == 1);
	// Clean Start must drop the old subscription even before the event.
	bool stale = dbhash_check_topic(pid, "dup");
	subscribe(&sub, 5, 0);
	atomic_store(&end_stage, 2);
	deadline = nng_clock() + 3000;
	while (atomic_load(&end_stage) != 3 && nng_clock() < deadline) {
		nng_msleep(1);
	}
	assert(atomic_load(&end_stage) == 3);
	assert(!stale);
	assert(dbhash_check_topic(pid, "dup"));
	wire_open(&pub, url, 5, 'J');
	publish(&pub, 5, 0, false);
	expect_publish(&sub, 5, 0, false);
	wire_close(&sub);
	wire_close(&pub);
}

static void
test_listener_close(const char *url, conf *cfg)
{
	wire_client pub, live, cached;
	char live_id = next_test_client_id++;
	char cached_id = next_test_client_id++;
	open_session(&live, url, live_id, true, 60, -1, false);
	subscribe(&live, 5, 1);
	open_session(&cached, url, cached_id, true, 60, -1, false);
	uint8_t disconnect[] = { CMD_DISCONNECT, 0 };
	expect_closed_after(&cached, disconnect, sizeof(disconnect));
	nng_pipe saved = { .id = nanomq_siphash_32(&cached_id, 1, NULL) };
	assert(nng_pipe_status(saved));

	// Closing one listener must neither discard the existing session nor
	// block the reaper while the live client transitions to offline.
	nng_socket sock = nng_pipe_socket(saved);
	assert(nng_listener_close(nng_pipe_listener(saved)) == 0);
	expect_closed(&live);
	assert(nng_pipe_status(saved));
	nni_reap_drain();

	nng_listener listener;
	assert(nano_listen(sock, "nmq-tcp://127.0.0.1:0", &listener,
	    0, cfg, NULL) == 0);
	nng_sockaddr addr;
	assert(nng_listener_get_addr(listener, NNG_OPT_LOCADDR, &addr) == 0);
	uint8_t *port = (void *) &addr.s_in.sa_port;
	char resume[64];
	snprintf(resume, sizeof(resume), "tcp://127.0.0.1:%u",
	    (port[0] << 8) | port[1]);
	wire_open(&pub, resume, 5, next_test_client_id++);
	publish(&pub, 5, 1, false);
	expect_ping(&pub);
	open_session(&live, resume, live_id, false, 0, -1, true);
	ack_publish(&live, 1, expect_publish(&live, 5, 1, true));
	open_session(&cached, resume, cached_id, false, 0, -1, true);
	wire_close(&cached);
	wire_close(&live);
	wire_close(&pub);
}

static void
test_session_will(const char *url)
{
	wire_client watch, client;
	wire_open(&watch, url, 5, 'W');
	subscribe(&watch, 5, 0);

	// A zero-delay Will is due on disconnect, before the session expires.
	open_session(&client, url, 'A', true, 1, 0, false);
	wire_close(&client);
	nng_aio_set_timeout(watch.aio, 800);
	expect_publish(&watch, 5, 0, false);
	nng_aio_set_timeout(watch.aio, 5000);

	// Resuming before the deadline cancels a delayed Will.
	open_session(&client, url, 'B', true, 60, 1, false);
	wire_close(&client);
	open_session(&client, url, 'B', false, 0, -1, true);
	nng_msleep(1200);
	expect_ping(&watch); // Neither A nor B should have sent another Will.
	wire_close(&client);
	open_session(&client, url, 'A', false, 0, -1, false);
	wire_close(&client);

	// A Will delay is relative to disconnect, not the time of CONNECT.
	// Publishing it must not retire the persistent session.
	open_session(&client, url, 'C', true, 60, 1, false);
	nng_msleep(1100);
	nng_time start = nng_clock();
	wire_close(&client);
	expect_publish(&watch, 5, 0, false);
	assert(nng_clock() - start >= 900);
	open_session(&client, url, 'C', false, 0, -1, true);
	wire_close(&client);
	// Session expiry must still release a Will with a longer delay.
	open_session(&client, url, 'D', true, 1, 30, false);
	wire_close(&client);
	expect_publish(&watch, 5, 0, false);
	wire_close(&watch);
}

static void
test_no_local_will(const char *url)
{
	wire_client watch, client;
	uint8_t header, body[128];
	// Clean Start, QoS 1 Will and a persistent session.
	uint8_t connect[] = { 0, 4, 'M', 'Q', 'T', 'T', 5, 0x0e, 0, 60,
		5, SESSION_EXPIRY_INTERVAL, 0, 0, 0, 60, 0, 1, 'N',
		0, 0, 3, 'd', 'u', 'p', 0, 2, 'o', 'k' };
	wire_open(&watch, url, 5, 'V');
	subscribe(&watch, 5, 0);
	wire_dial(&client, url);
	wire_send(&client, CMD_CONNECT, connect, sizeof(connect));
	assert(wire_recv(&client, &header, body) >= 3 && header == CMD_CONNACK);
	assert(body[1] == 0);
	subscribe(&client, 5, 0x05); // No Local, QoS 1.
	wire_close(&client);
	expect_publish(&watch, 5, 0, false);
	wire_close(&watch);

	// A different publisher's message must be first in the offline queue.
	uint8_t other[] = { 0, 3, 'd', 'u', 'p', 0, 7, 0, 'p', 'e', 'e', 'r' };
	wire_open(&watch, url, 5, 'F');
	wire_send(&watch, 0x32, other, sizeof(other));
	expect_ack(&watch, CMD_PUBACK, 7);
	expect_ping(&watch);
	open_session(&client, url, 'N', false, 0, -1, true);
	assert(wire_recv(&client, &header, body) == sizeof(other));
	assert(header == 0x3a && memcmp(body + 8, "peer", 4) == 0);
	ack_publish(&client, 1, ((uint16_t) body[5] << 8) | body[6]);
	expect_ping(&client);
	wire_close(&client);
	wire_close(&watch);
}

static void
test_zero_expiry(const char *url)
{
	wire_client pub, sub;
	uint8_t header, body[128];
	uint8_t extend[] = { 0, 5, SESSION_EXPIRY_INTERVAL, 0, 0, 0, 60 };
	open_session(&sub, url, 'Z', true, 0, -1, false);
	wire_send(&sub, CMD_DISCONNECT, extend, sizeof(extend));
	assert(wire_recv(&sub, &header, body) == 2 && header == CMD_DISCONNECT);
	assert(body[0] == PROTOCOL_ERROR && body[1] == 0);
	expect_closed(&sub);

	wire_open(&pub, url, 5, 'P');
	open_session(&sub, url, 'Z', false, 0, -1, false);
	subscribe(&sub, 5, 1);
	publish(&pub, 5, 1, false);
	expect_publish(&sub, 5, 1, false);
	wire_close(&sub); // Disconnect without acknowledging the publication.
	wire_close(&pub);

	nng_pipe pipe = { .id = nanomq_siphash_32("Z", 1, NULL) };
	nng_time deadline = nng_clock() + 3000;
	conn_param *cp;
	while ((cp = nng_pipe_cparam(pipe)) != NULL) {
		conn_param_free(cp);
		assert(nng_clock() < deadline);
		nng_msleep(5);
	}
	open_session(&sub, url, 'Z', true, 0, -1, false);
	subscribe(&sub, 5, 1);
	nng_msleep(1800); // First resend check is 1.5 * qos_duration.
	expect_ping(&sub); // No stale retransmission ahead of PINGRESP.
	wire_close(&sub);
}
#endif

// Leave a QoS 1 publication pending, then put its ACK after an invalid
// subscription in the same frame. Only a later valid ACK may retire it.
static void
test_session_recovery(const char *url, const char *resume_url)
{
	wire_client pub, sub;
	uint8_t header, body[128];
	uint8_t connect[] = {
		0, 4, 'M', 'Q', 'T', 'T', 4, 0, 0, 60, 0, 1, 'r'
	};
	wire_open(&pub, url, 4, 'p');
	wire_dial(&sub, url);
	wire_send(&sub, 0x10, connect, sizeof(connect));
	assert(wire_recv(&sub, &header, body) == 2 && header == 0x20);
	assert(body[0] == 0 && body[1] == 0);

	// An unrelated ACK following a valid filter must not stall the PING.
	uint8_t batch[] = { 0x82, 8, 0, 1, 0, 3, 'd', 'u', 'p', 1,
		0x40, 2, 0, 9, 0xc0, 0 };
	wire_io(&sub, batch, sizeof(batch), true);
	// The protocol can answer PING while a worker prepares the SUBACK.
	// Require exactly one of each response, including the original PID.
	bool got_suback = false, got_ping = false;
	for (int i = 0; i < 2; i++) {
		size_t len = wire_recv(&sub, &header, body);
		if (header == 0x90) {
			assert(len == 3 && body[0] == 0 && body[1] == 1 && body[2] == 1);
			got_suback = true;
		} else {
			assert(header == 0xd0 && len == 0);
			got_ping = true;
		}
	}
	assert(got_suback && got_ping);
	publish(&pub, 4, 1, false);
	uint16_t pid = expect_publish(&sub, 4, 1, false);
	uint8_t rejected[] = { 0x82, 2, 0, 2, 0x40, 2, pid >> 8, pid & 0xff };
	expect_closed_after(&sub, rejected, sizeof(rejected));
	// Both lookups use the same pipe ID, even across a transport change.
	nng_pipe cached = { .id = nanomq_siphash_32("r", 1, NULL) };
	conn_param *before = nng_pipe_cparam(cached);
	assert(before != NULL && nng_pipe_status(cached));
	wire_dial(&sub, resume_url);
	wire_send(&sub, 0x10, connect, sizeof(connect));
	assert(wire_recv(&sub, &header, body) == 2 && header == 0x20);
	assert(body[0] == 1 && body[1] == 0);
	conn_param *after = nng_pipe_cparam(cached);
	assert(after != NULL && after != before && !nng_pipe_status(cached));
	conn_param_free(after);
	conn_param_free(before);
	assert(expect_publish(&sub, 4, 1, true) == pid);
	ack_publish(&sub, 1, pid);
	expect_ping(&sub);
	publish(&pub, 4, 1, false);
	ack_publish(&sub, 1, expect_publish(&sub, 4, 1, false));
	expect_ping(&sub);
	// Mutate the transferred list and verify the new QoS takes effect.
	subscribe(&sub, 4, 0);
	publish(&pub, 4, 1, false);
	expect_publish(&sub, 4, 0, false);
	wire_close(&sub);
	wire_close(&pub);
	// A clean connection drops the persistent test session.
	wire_open(&sub, url, 4, 'r');
	wire_close(&sub);
	printf("PASS session recovery %s -> %s\n", url, resume_url);
}

// A QoS reply can precede a topic rejection. Earlier valid publications
// must still be delivered before a bad packet closes the connection.
static void
test_packet_rejection(const char *url)
{
	static const uint8_t invalid[][9] = {
		{ 0x32, 7, 0, 3, 0xed, 0xa0, 0x80, 0, 1 },
		{ 0x34, 6, 0, 2, 't', 0xc2, 0, 1 },
		{ 0x38, 3, 0, 1, 't' }, // QoS 0 with DUP
		{ 0x80, 6, 0, 1, 0, 1, 't', 0 }, // Invalid SUBSCRIBE flags
		{ 0x82, 2, 0, 1 }, // No filters
	};
	wire_client sub;
	wire_open(&sub, url, 4, 's');
	subscribe(&sub, 4, 0);
	for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); i++) {
		wire_client pub;
		wire_open(&pub, url, 4, 'x' + i);
		// In one WS frame, the first PUBLISH is returned directly and
		// the second must drain from recvlmq before the receive error.
		uint8_t batch[32] = {
			0x30, 6, 0, 3, 'd', 'u', 'p', 'A',
			0x30, 6, 0, 3, 'd', 'u', 'p', 'B',
		};
		size_t len = 16;
		memcpy(batch + len, invalid[i], invalid[i][1] + 2);
		len += invalid[i][1] + 2;
		if ((invalid[i][0] & 0xf0) == CMD_SUBSCRIBE) {
			// A transport-level rejection must discard the suffix.
			memcpy(batch + len, batch, 8);
			batch[len + 7] = 'D';
			len += 8;
		}
		// Queue reads before sending so a WS close cannot arrive between
		// reading a reply and requesting the next read. At most one QoS
		// reply and one DISCONNECT (four bytes each) can precede it.
		uint8_t  bytes[9];
		nng_aio *reads[9];
		for (size_t j = 0; j < sizeof(bytes); j++) {
			nng_iov iov = { &bytes[j], 1 };
			assert(nng_aio_alloc(&reads[j], NULL, NULL) == 0);
			nng_aio_set_timeout(reads[j], 3000);
			assert(nng_aio_set_iov(reads[j], 1, &iov) == 0);
			nng_stream_recv(pub.stream, reads[j]);
		}
		wire_io(&pub, batch, len, true);
		for (char expected = 'A'; expected <= 'B'; expected++) {
			uint8_t header, body[128];
			assert(wire_recv(&sub, &header, body) == 6);
			assert(header == 0x30 && memcmp(body, "\0\3dup", 5) == 0);
			assert(body[5] == expected);
		}
		nng_aio_wait(reads[8]);
		int rv = nng_aio_result(reads[8]);
		assert(rv == NNG_ECLOSED || rv == NNG_ECONNSHUT ||
		    rv == NNG_ECONNRESET || rv == NNG_ECONNREFUSED);
		for (size_t j = 0; j < sizeof(bytes); j++) {
			nng_aio_free(reads[j]);
		}
		wire_close(&pub);
		expect_ping(&sub);
	}
	wire_close(&sub);
	printf("PASS packet rejection and ordered delivery %s\n", url);
}

static void
test_ack_filter(const char *url, uint8_t version)
{
	wire_client pub, sub;
	wire_open(&pub, url, version, next_test_client_id++);
	wire_open(&sub, url, version, next_test_client_id++);
	subscribe(&sub, version, 2);
	if (strncmp(url, "ws", 2) == 0) {
		// Filtered ACKs must not consume capacity ahead of a valid packet.
		uint8_t packets[1025 * 4 + 10];
		for (size_t i = 0; i < 1025; i++) {
			memcpy(packets + i * 4, "\x40\x02\xff\xff", 4);
		}
		uint8_t *tail = packets + 1025 * 4;
		uint8_t publish[] = { 0x30, 7, 0, 3, 'd', 'u', 'p', 'o', 'k' };
		memcpy(tail, publish, sizeof(publish));
		if (version == 5) {
			tail[1] = 8;
			tail[7] = 0;
			tail[8] = 'o';
			tail[9] = 'k';
		}
		wire_io(&pub, packets, 1025 * 4 + (version == 5 ? 10 : 9), true);
		expect_publish(&sub, version, 0, false);
		expect_ping(&pub);
	}
	for (uint8_t qos = 1; qos <= 2; qos++) {
		publish(&pub, version, qos, false);
		uint16_t pid = expect_publish(&sub, version, qos, false);
		ack_publish(&sub, qos, pid);
		expect_ping(&sub);
		repeat_ack(&sub, qos, pid);
		expect_ping(&sub);
		repeat_ack_with_ping(&sub, qos, pid);
		publish(&pub, version, qos, false);
		pid = expect_publish(&sub, version, qos, false);
		ack_publish(&sub, qos, pid);
		expect_ping(&sub);
	}
	// Closing after a filtered ACK must not strand the pending receive AIO.
	repeat_ack(&sub, 2, 65535);
	wire_close(&sub);
	wire_close(&pub);
	printf("PASS ACK filter/receive/peer close %s MQTT %u\n", url, version);
}

static void
test_batch_ack_progress(const char *url, uint8_t version, bool overlapping)
{
	wire_client pub, sub;
	uint16_t ids[3];
	int copies = overlapping ? 3 : 1;
	wire_open(&pub, url, version, next_test_client_id++);
	wire_open(&sub, url, version, next_test_client_id++);
	if (overlapping) {
		// Cache once even when TCP/TLS must continue in another send callback.
		uint8_t body[] = { 0, 2, 0, 0, 3, 'd', 'u', 'p', 1,
			0, 1, '+', 1, 0, 1, '#', 1 };
		uint8_t header, reply[128];
		if (version == 4) {
			memmove(body + 2, body + 3, sizeof(body) - 3);
		}
		wire_send(&sub, 0x82, body, sizeof(body) - (version == 4 ? 1 : 0));
		size_t len = wire_recv(&sub, &header, reply);
		assert(len == (version == 4 ? 5 : 6) && header == 0x90);
		assert(reply[0] == 0 && reply[1] == 2);
		assert(memcmp(reply + len - 3, "\1\1\1", 3) == 0);
	} else {
		subscribe(&sub, version, 1);
	}
	for (int i = 0; i < 3; i++) {
		publish_id(&pub, version, 1, false, 20 + i);
		ids[i] = expect_publish(&sub, version, 1, false);
		for (int j = 1; j < copies; j++) {
			uint16_t copy_pid = expect_publish(&sub, version, 1, false);
			assert(copy_pid != ids[i]);
			ack_publish(&sub, 1, copy_pid);
		}
		if (i > 0) {
			assert(ids[i] != ids[i - 1]);
		}
	}
	for (int j = 0; j < copies; j++) {
		assert(expect_publish(&sub, version, 1, true) == ids[0]);
	}
	for (int i = 0; i < 3; i++) {
		ack_publish(&sub, 1, ids[i]);
		if (i < 2) {
			for (int j = 0; j < copies; j++) {
				assert(expect_publish(&sub, version, 1, true) == ids[i + 1]);
			}
		}
		repeat_ack(&sub, 1, ids[i]);
		// Old ACKs must not immediately resend the next cached message.
		expect_ping(&sub);
	}
	nng_msleep(2200);
	// Cross multiple resend ticks after all rows have been acknowledged.
	expect_ping(&sub);
	wire_close(&sub);
	wire_close(&pub);
	printf("PASS batch progress/no further retry %s MQTT %u, %d matching subscriptions\n",
	    url, version, copies);
}

static void
test_ws_receive_capacity(const char *url, uint8_t version)
{
	// One immediate receive plus the 1,024-entry WebSocket receive queue.
	enum { accepted_packets = 1025 };
	wire_client pub, sub;
	wire_open(&pub, url, version, next_test_client_id++);
	wire_open(&sub, url, version, next_test_client_id++);
	subscribe(&sub, version, 0);
	for (uint8_t qos = 1; qos <= 2; qos++) {
		uint8_t packets[accepted_packets * 2 + 12];
		for (size_t i = 0; i < accepted_packets; i++) {
			packets[i * 2] = 0xc0;
			packets[i * 2 + 1] = 0;
		}
		// Keep this publication buffered until a receive slot is available.
		uint8_t tail[] = { 0x30 | (qos << 1), 10,
			0, 3, 'd', 'u', 'p', 0, 40 + qos, 0, 'o', 'k' };
		size_t tail_len = sizeof(tail);
		if (version == 4) {
			tail[1]--;
			memmove(tail + 9, tail + 10, 2);
			tail_len--;
		}
		memcpy(packets + accepted_packets * 2, tail, tail_len);
		wire_io(&pub, packets, accepted_packets * 2 + tail_len, true);
		size_t ping_responses = 0;
		bool got_ack = false;
		// Transport ACKs and protocol PINGRESPs may complete in either order.
		for (size_t i = 0; i < accepted_packets + 1; i++) {
			uint8_t header, body[128];
			size_t len = wire_recv(&pub, &header, body);
			if (header == 0xd0) {
				assert(len == 0);
				ping_responses++;
			} else {
				assert(!got_ack && header == (qos == 1 ? 0x40 : 0x50));
				assert(len >= 2 && body[0] == 0 && body[1] == 40 + qos);
				got_ack = true;
			}
		}
		assert(ping_responses == accepted_packets && got_ack);
		if (qos == 2) {
			uint8_t packet_id[] = { 0, 40 + qos };
			wire_send(&pub, 0x62, packet_id, sizeof(packet_id));
			expect_ack(&pub, 0x70, 40 + qos);
		}
		// No extra network write is needed to resume the buffered publication.
		expect_publish(&sub, version, 0, false);
		expect_ping(&sub);
		expect_ping(&pub);
		publish_id(&pub, version, qos, false, 50 + qos);
		expect_publish(&sub, version, 0, false);
		expect_ping(&sub);
		expect_ping(&pub);
	}
	wire_close(&sub);
	wire_close(&pub);
	printf("PASS receive capacity/buffered publication delivered once %s MQTT %u\n",
	    url, version);
}

static void
test_quota_boundary(const char *url)
{
	wire_client pub, sub;
	wire_open(&pub, url, 5, next_test_client_id++);
	wire_open_quota(&sub, url, 5, next_test_client_id++, 1);
	uint8_t body[] = { 0, 2, 0, 0, 3, 'd', 'u', 'p', 1,
		0, 1, '+', 1, 0, 1, '#', 0 };
	uint8_t header, reply[128];
	wire_send(&sub, 0x82, body, sizeof(body));
	assert(wire_recv(&sub, &header, reply) == 6 && header == 0x90);
	publish_id(&pub, 5, 1, false, 30);
	uint16_t pid = expect_publish(&sub, 5, 1, false);
	expect_publish(&sub, 5, 0, false);
	expect_ping(&sub); // The other subscription copies consumed no extra slots.
	publish_id(&pub, 5, 1, false, 31);
	expect_publish(&sub, 5, 0, false);
	expect_ping(&sub); // QoS > 0 copies are dropped; the QoS 0 match still arrives.
	ack_publish(&sub, 1, pid);
	expect_ping(&sub);
	publish_id(&pub, 5, 1, false, 32);
	pid = expect_publish(&sub, 5, 1, false);
	expect_publish(&sub, 5, 0, false);
	ack_publish(&sub, 1, pid);
	expect_ping(&sub);
	wire_close(&sub);
	wire_close(&pub);
	printf("PASS quota=1/drop/recovery %s MQTT 5\n", url);
}

#define ACK_TEST_DB_DIR "/tmp/nanomq-ack-test-XXXXXX"

static void
stop_broker(nng_thread *broker, wire_client *pending, size_t count,
    const char *dbdir)
{
	broker_stop_for_test();
	nng_thread_destroy(broker);
	for (size_t i = 0; i < count; i++) {
		wire_close(&pending[i]);
	}
	// Wait for pipe stop/fini, including cancellation of receive AIOs.
	nni_reap_drain();
	if (getenv("NANOMQ_ACK_TEST_SQLITE") != NULL) {
		char path[sizeof(ACK_TEST_DB_DIR "/nano_qos_db.db")];
		snprintf(path, sizeof(path), "%s/nano_qos_db.db", dbdir);
		remove(path);
		remove(dbdir);
	}
}

int
main(int argc, char **argv)
{
	bool handoff = argc > 1 && strcmp(argv[1], "--session-handoff") == 0;
	setvbuf(stdout, NULL, _IOLBF, 0);
	if (!test_env_allows_network_binds()) {
		fprintf(stderr, "skip: listening sockets unavailable\n");
		return 77;
	}
	const char *schemes[] = {
		"tcp", "ws",
#ifdef NNG_SUPP_TLS
		"tls+tcp", "wss",
#endif
	};
	const char *broker_schemes[] = { "nmq-tcp", "nmq-ws",
		"tls+nmq-tcp", "nmq-wss" };
	char urls[4][80], broker_urls[4][80];
	uint16_t ports[4];
	nng_stream_listener *reserved[4];
	size_t transports = sizeof(schemes) / sizeof(schemes[0]);
	// Reserve distinct ephemeral ports until all listener URLs are ready.
	for (size_t i = 0; i < transports; i++) {
		nng_sockaddr addr;
		assert(nng_stream_listener_alloc(
		    &reserved[i], "tcp://127.0.0.1:0") == 0);
		assert(nng_stream_listener_listen(reserved[i]) == 0);
		assert(nng_stream_listener_get_addr(
		    reserved[i], NNG_OPT_LOCADDR, &addr) == 0);
		uint8_t *port = (void *) &addr.s_in.sa_port;
		ports[i] = ((uint16_t) port[0] << 8) | port[1];
		const char *path = i % 2 ? "/mqtt" : "";
		snprintf(urls[i], sizeof(urls[i]), "%s://127.0.0.1:%u%s",
		    schemes[i], ports[i], path);
		snprintf(broker_urls[i], sizeof(broker_urls[i]),
		    "%s://127.0.0.1:%u%s", broker_schemes[i], ports[i], path);
	}
	conf *cfg = nng_zalloc(sizeof(*cfg));
	assert(cfg != NULL);
	conf_init_default(cfg);
	cfg->url = nng_strdup(broker_urls[0]);
	cfg->parallel = 4;
	if (handoff) {
		cfg->msq_len = 2;
		cfg->websocket.mount_point = nng_strdup("tenant");
	}
	cfg->ipc_internal = false;
	cfg->qos_duration = 1;
	cfg->batch_resend = true;
	if (conf_init_late(cfg) != 0)
		abort();
	char dbdir[] = ACK_TEST_DB_DIR;
	if (getenv("NANOMQ_ACK_TEST_SQLITE") != NULL) {
		assert(mkdtemp(dbdir) != NULL);
		cfg->sqlite.enable = true;
		cfg->sqlite.mounted_file_path = nng_strdup(dbdir);
		printf("SQLite test database: %s\n", dbdir);
	}
	cfg->websocket.enable = true;
	cfg->websocket.url = nng_strdup(broker_urls[1]);
#ifdef NNG_SUPP_TLS
	cfg->tls.enable = true;
	cfg->tls.url = nng_strdup(broker_urls[2]);
	file_load_data(NANOMQ_TEST_CERT_DIR "/cert.pem", (void **) &cfg->tls.cert);
	file_load_data(NANOMQ_TEST_CERT_DIR "/key.pem", (void **) &cfg->tls.key);
	assert(cfg->tls.cert != NULL && cfg->tls.key != NULL);
	cfg->websocket.tls_enable = true;
	cfg->websocket.tls_url = nng_strdup(broker_urls[3]);
#endif
	for (size_t i = 0; i < transports; i++) {
		nng_stream_listener_free(reserved[i]);
	}
	nng_thread *broker;
	assert(nng_thread_create(&broker, test_broker_start, cfg) == 0);
	for (size_t i = 0; i < transports; i++) {
		assert(test_env_wait_for_tcp_listener(ports[i], 5000));
	}
#ifdef DELAY_DISCONNECT
	if (handoff) {
		test_late_session_end(urls[0]);
		test_session_will(urls[0]);
		for (size_t i = 0; i < transports; i++) {
			test_no_local_will(urls[i]);
		}
		test_zero_expiry(urls[0]);
		test_session_handoff(urls[0], SEND_FAILURE);
		test_session_handoff(urls[1], CLIENT_DISCONNECT);
		test_session_handoff(urls[0], FULL_QUEUE);
		test_session_handoff(urls[0], ALLOC_FAILURE);
		test_session_handoff(urls[0], DELAY_REPLY);
		test_session_handoff(urls[0], ZERO_EXPIRY);
		test_session_handoff(urls[0], RESUME_PENDING);
#ifdef NNG_SUPP_TLS
		test_listener_close(urls[2], cfg);
#endif
		test_listener_close(urls[0], cfg);
		stop_broker(broker, NULL, 0, dbdir);
		return 0;
	}
#endif
	for (size_t i = 0; getenv("NANOMQ_ACK_FILTER_ONLY") == NULL && i < transports; i++) {
		for (uint8_t pubver = 4; pubver <= 5; pubver++) {
			for (uint8_t subver = 4; subver <= 5; subver++) {
				test_forward(urls[0], urls[i], pubver, subver);
			}
			test_retry(urls[0], urls[i], pubver);
			if (i % 2 == 0) {
				test_overlapping_retry(urls[0], urls[i], pubver);
			}
		}
	}
	test_session_handoff(urls[0], NORMAL_REPLY);
#ifdef DELAY_DISCONNECT
	test_session_handoff(urls[0], DELAY_REPLY);
	test_session_handoff(urls[0], TIMEOUT_REPLY);
#endif
	for (size_t i = 0; i < transports; i++) {
		test_subscribe_identifier(urls[0], urls[i]);
		test_packet_rejection(urls[i]);
		test_session_recovery(urls[i], urls[i]);
		test_session_recovery(urls[i], urls[(i + 1) % transports]);
	}
	for (size_t i = 0; i < transports; i++) {
		for (uint8_t version = 4; version <= 5; version++) {
			test_ack_filter(urls[i], version);
			if (strncmp(urls[i], "ws", 2) == 0) {
				test_ws_receive_capacity(urls[i], version);
			}
			test_batch_ack_progress(urls[i], version, false);
			test_batch_ack_progress(urls[i], version, true);
		}
		test_quota_boundary(urls[i]);
	}
	wire_client pending[4];
	conn_param *observed[4];
	for (size_t i = 0; i < transports; i++) {
		char id = next_test_client_id++;
		wire_open(&pending[i], urls[i], 5, id);
		nng_pipe pipe = { .id = nanomq_siphash_32(&id, 1, NULL) };
		observed[i] = nng_pipe_cparam(pipe);
		assert(observed[i] != NULL);
		repeat_ack(&pending[i], 1, 65535);
		expect_ping(&pending[i]);
	}
	stop_broker(broker, pending, transports, dbdir);
	for (size_t i = 0; i < transports; i++) {
		assert(conn_param_ref(observed[i]) == 1);
		conn_param_free(observed[i]);
	}
	printf("PASS broker shutdown with a pending receive\n");
	return 0;
}
