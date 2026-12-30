// Check the actual MQTT wire headers, including broker retransmissions.
#undef NDEBUG
#include "include/broker.h"
#include "tests_api.h"
#include "core/reap.h"
#include <nng/protocol/mqtt/mqtt_parser.h>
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
subscribe(wire_client *client, uint8_t version, uint8_t qos)
{
	uint8_t body[] = { 0, 1, 0, 0, 3, 'd', 'u', 'p', qos };
	if (version == 4) {
		memmove(body + 2, body + 3, 6);
	}
	wire_send(client, 0x82, body, version == 5 ? 9 : 8);
	uint8_t header, reply[128];
	size_t len = wire_recv(client, &header, reply);
	assert(header == 0x90 && len == (version == 5 ? 4 : 3));
	assert(reply[0] == 0 && reply[1] == 1 && reply[len - 1] == qos);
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
	// Avoid taking over clients that are still closing in a previous case.
	char id = 'A' + 8 * (pubver - 4) + 4 * (subver - 4);
	wire_open(&pub, puburl, pubver, id++);
	for (uint8_t qos = 0; qos < 3; qos++) {
		wire_open(&sub[qos], url, subver, id++);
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
	wire_open(&pub, puburl, version, 'q');
	wire_open(&sub, url, version, 't');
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
	// The QoS 0 copies have already been delivered.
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
send_and_expect_close(wire_client *client, uint8_t *packet, size_t len)
{
	// Arm the read before the broker can close the WebSocket.
	uint8_t  byte;
	nng_iov  iov = { &byte, 1 };
	nng_aio *read;
	assert(nng_aio_alloc(&read, NULL, NULL) == 0);
	nng_aio_set_timeout(read, 5000);
	assert(nng_aio_set_iov(read, 1, &iov) == 0);
	nng_stream_recv(client->stream, read);
	wire_io(client, packet, len, true);
	nng_aio_wait(read);
	int rv = nng_aio_result(read);
	nng_aio_free(read);
	assert(rv == NNG_ECLOSED || rv == NNG_ECONNSHUT ||
	    rv == NNG_ECONNRESET || rv == NNG_ECONNREFUSED);
	wire_close(client);
}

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
	send_and_expect_close(&sub, rejected, sizeof(rejected));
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
		// Each matching PID must survive an IOV continuation independently.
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
	// Only the first ID of each publication is still outstanding.
	assert(expect_publish(&sub, version, 1, true) == ids[0]);
	for (int i = 0; i < 3; i++) {
		ack_publish(&sub, 1, ids[i]);
		if (i < 2) {
			assert(expect_publish(&sub, version, 1, true) == ids[i + 1]);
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

static uint16_t
expect_subid(wire_client *sub, uint8_t flags, uint8_t subid)
{
	uint8_t header, body[128];
	assert(wire_recv(sub, &header, body) == 12);
	assert(header == flags && memcmp(body, "\0\3dup", 5) == 0);
	assert(body[7] == 2 && body[8] == 0x0b && body[9] == subid);
	assert(body[10] == 'o' && body[11] == 'k');
	return (uint16_t) (body[5] << 8) | body[6];
}

static void
test_partial_ack(const char *url, const char *resume_url)
{
	wire_client pub, sub;
	uint8_t header, reply[128];
	uint8_t connect[] = { 0, 4, 'M', 'Q', 'T', 'T', 5, 0, 0, 60,
		5, 0x11, 0, 0, 0, 60, 0, 1, (uint8_t) next_test_client_id++ };
	uint8_t exact[] = { 0, 1, 2, 0x0b, 1, 0, 3, 'd', 'u', 'p', 1 };
	uint8_t wildcard[] = { 0, 2, 2, 0x0b, 2, 0, 1, '+', 1 };
	wire_open(&pub, url, 5, next_test_client_id++);
	wire_dial(&sub, url);
	wire_send(&sub, 0x10, connect, sizeof(connect));
	assert(wire_recv(&sub, &header, reply) >= 3 && header == 0x20);
	assert(reply[0] == 0 && reply[1] == 0);
	wire_send(&sub, 0x82, exact, sizeof(exact));
	expect_ack(&sub, 0x90, 1);
	wire_send(&sub, 0x82, wildcard, sizeof(wildcard));
	expect_ack(&sub, 0x90, 2);
	publish(&pub, 5, 1, false);
	uint16_t first = expect_subid(&sub, 0x32, 1);
	uint16_t second = expect_subid(&sub, 0x32, 2);
	assert(first && second && first != second);
	ack_publish(&sub, 1, first);
	// A replacement subscription must not change an outstanding copy.
	wildcard[4] = 3;
	wildcard[8] = 0;
	wire_send(&sub, 0x82, wildcard, sizeof(wildcard));
	expect_ack(&sub, 0x90, 2);
	expect_ping(&sub);
	uint8_t disconnect[] = { 0xe0, 0 };
	send_and_expect_close(&sub, disconnect, sizeof(disconnect));

	wire_dial(&sub, resume_url);
	wire_send(&sub, 0x10, connect, sizeof(connect));
	assert(wire_recv(&sub, &header, reply) >= 3 && header == 0x20);
	assert(reply[0] == 1 && reply[1] == 0);
	assert(expect_subid(&sub, 0x3a, 2) == second);
	ack_publish(&sub, 1, second);
	expect_ping(&sub);
	wire_close(&sub);
	wire_close(&pub);
	wire_open(&sub, resume_url, 5, connect[18]);
	wire_close(&sub);
	printf("PASS partial ACK preserves PID and SubID %s -> %s\n", url, resume_url);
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
	expect_ping(&sub);
	// One packet is in flight and three are deferred. New matches
	// beyond max_mqueue_len must leave the other PIDs and QoS 0 alone.
	for (uint16_t i = 40; i < 45; i++) {
		publish_id(&pub, 5, 1, false, i);
		expect_publish(&sub, 5, 0, false);
	}
	expect_ping(&sub);
	// A duplicate ACK must not open a second slot. Each queued copy
	// arrives once, with a fresh PID and DUP clear.
	for (int i = 0; i < 3; ++i) {
		ack_publish(&sub, 1, pid);
		uint16_t next = expect_publish(&sub, 5, 1, false);
		assert(next == pid + 1);
		repeat_ack(&sub, 1, pid);
		expect_ping(&sub);
		pid = next;
	}
	ack_publish(&sub, 1, pid);
	expect_ping(&sub);
	publish_id(&pub, 5, 1, false, 32);
	uint16_t last = pid;
	pid = expect_publish(&sub, 5, 1, false);
	assert(pid == last + 1);
	expect_publish(&sub, 5, 0, false);
	ack_publish(&sub, 1, pid);
	assert(expect_publish(&sub, 5, 1, false) == pid + 1);
	ack_publish(&sub, 1, pid + 1);
	expect_ping(&sub);
	wire_close(&sub);
	wire_close(&pub);
	printf("PASS quota=1/defer/recovery %s MQTT 5\n", url);
}

int
main(int argc, char **argv)
{
	bool quota_only = argc == 2 && strcmp(argv[1], "--quota") == 0;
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
	cfg->qos_duration = 1;
	if (quota_only) {
		cfg->msq_len = 3;
	}
	cfg->batch_resend = true;
	if (conf_init_late(cfg) != 0)
		abort();
	char dbdir[] = "/tmp/nanomq-ack-test-XXXXXX";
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
	assert(nng_thread_create(
	    &broker, (void *) broker_start_with_conf, cfg) == 0);
	for (size_t i = 0; i < transports; i++) {
		assert(test_env_wait_for_tcp_listener(ports[i], 5000));
	}
	if (quota_only) {
		for (size_t i = 0; i < transports; i++) {
			test_quota_boundary(urls[i]);
		}
		broker_stop_for_test();
		nng_thread_destroy(broker);
		nni_reap_drain();
		return 0;
	}
	for (size_t i = 0; getenv("NANOMQ_ACK_FILTER_ONLY") == NULL && i < transports; i++) {
		for (uint8_t pubver = 4; pubver <= 5; pubver++) {
			for (uint8_t subver = 4; subver <= 5; subver++) {
				test_forward(urls[0], urls[i], pubver, subver);
			}
			test_retry(urls[0], urls[i], pubver);
			test_overlapping_retry(urls[0], urls[i], pubver);
		}
	}
	for (size_t i = 0; i < transports; i++) {
		test_partial_ack(urls[i], urls[(i + 1) % transports]);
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
	broker_stop_for_test();
	nng_thread_destroy(broker);
	for (size_t i = 0; i < transports; i++) {
		wire_close(&pending[i]);
	}
	// Wait for pipe stop/fini, including cancellation of its receive AIO.
	nni_reap_drain();
	for (size_t i = 0; i < transports; i++) {
		assert(conn_param_ref(observed[i]) == 1);
		conn_param_free(observed[i]);
	}
	printf("PASS broker shutdown with a pending receive\n");
	return 0;
}
