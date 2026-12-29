// An MQTT v5 client may send any number of QoS 1 PUBLISH packets over the
// life of one connection, as long as no more than Receive Maximum are
// unacknowledged at once. The broker takes one receive quota slot per
// inbound QoS 1/2 PUBLISH and must give it back when it sends the PUBACK.
// Over WebSocket the slot was never given back, so the broker closed the
// connection with QUOTA_EXCEEDED after NANO_MAX_QOS_PACKET (1024) QoS 1
// publishes, however slowly they were sent.
#include <nng/nng.h>
#include <nng/protocol/mqtt/mqtt.h>
#include <nng/protocol/mqtt/mqtt_parser.h>
#include <nng/protocol/mqtt/nmq_mqtt.h>

#undef NDEBUG
#include <assert.h>
#include <stdio.h>
#include <string.h>

// Well past the 1024 slots, one publish at a time.
#define PUBLISH_COUNT (NANO_MAX_QOS_PACKET + 76)

static void
wire_io(nng_stream *stream, nng_aio *aio, void *buf, size_t len, bool send)
{
	while (len > 0) {
		nng_iov iov = { buf, len };
		assert(nng_aio_set_iov(aio, 1, &iov) == 0);
		if (send) {
			nng_stream_send(stream, aio);
		} else {
			nng_stream_recv(stream, aio);
		}
		nng_aio_wait(aio);
		int rv = nng_aio_result(aio);
		if (rv != 0) {
			fprintf(stderr, "stream %s failed: %s\n",
			    send ? "send" : "recv", nng_strerror(rv));
			assert(rv == 0);
		}
		size_t count = nng_aio_count(aio);
		assert(count > 0 && count <= len);
		buf = (uint8_t *) buf + count;
		len -= count;
	}
}

// Reads one MQTT packet with a one-byte Remaining Length.
static size_t
read_packet(nng_stream *stream, nng_aio *aio, uint8_t *buf, size_t size)
{
	wire_io(stream, aio, buf, 2, false);
	assert(buf[1] < 128 && (size_t) buf[1] + 2 <= size);
	wire_io(stream, aio, buf + 2, buf[1], false);
	return (size_t) buf[1] + 2;
}

static void
connect_v5(nng_socket sock, nng_stream *stream, nng_aio *aio)
{
	// CONNECT, v5, clean start, keepalive 60 s, no properties, client "q".
	uint8_t connect[] = { 0x10, 14, 0, 4, 'M', 'Q', 'T', 'T', 5, 2, 0, 60,
		0, 0, 1, 'q' };
	wire_io(stream, aio, connect, sizeof(connect), true);

	// Mirror the application's CONNACK send and AIO completion in broker.c.
	nng_msg *msg;
	assert(nng_recvmsg(sock, &msg, 0) == 0);
	assert(nng_msg_cmd_type(msg) == CMD_CONNACK);
	conn_param *cparam = nng_msg_get_conn_param(msg);
	nng_pipe    pipe   = nng_msg_get_pipe(msg);
	nng_aio    *send;
	assert(nng_aio_alloc(&send, NULL, NULL) == 0);
	nng_aio_set_prov_data(send, &pipe.id);
	nng_aio_set_msg(send, msg);
	nng_send_aio(sock, send);
	assert(nng_aio_get_msg(send) == NULL);
	nng_aio_finish(send, 0);
	nng_aio_wait(send);
	nng_aio_free(send);
	conn_param_free(cparam);

	uint8_t reply[128];
	read_packet(stream, aio, reply, sizeof(reply));
	assert(reply[0] == 0x20 && reply[3] == 0);
}

// Sends QoS 1 PUBLISH packets one at a time, waiting for each PUBACK.
static void
publish_qos1(nng_socket sock, nng_stream *stream, nng_aio *aio)
{
	for (int i = 1; i <= PUBLISH_COUNT; i++) {
		uint16_t pid       = (uint16_t) i;
		// QoS 1, topic "t", packet id, no properties, payload "x".
		uint8_t  publish[] = { 0x32, 7, 0, 1, 't', (uint8_t) (pid >> 8),
			(uint8_t) pid, 0, 'x' };
		wire_io(stream, aio, publish, sizeof(publish), true);

		nng_msg *msg;
		assert(nng_recvmsg(sock, &msg, 0) == 0);
		if (nng_msg_cmd_type(msg) != CMD_PUBLISH) {
			fprintf(stderr,
			    "connection closed by the broker at QoS 1 PUBLISH "
			    "%d (cmd 0x%x)\n",
			    i, nng_msg_cmd_type(msg));
			assert(nng_msg_cmd_type(msg) == CMD_PUBLISH);
		}
		conn_param_free(nng_msg_get_conn_param(msg));
		nng_msg_free(msg);

		uint8_t ack[16];
		read_packet(stream, aio, ack, sizeof(ack));
		assert(ack[0] == 0x40 && ack[1] >= 2);
		assert(ack[2] == (uint8_t) (pid >> 8) && ack[3] == (uint8_t) pid);
	}
}

// A WebSocket frame can contain a valid prefix followed by a rejected
// SUBSCRIBE. The independent QoS sender must finish before DISCONNECT.
static void
check_final_reply(nng_socket sock, nng_stream *stream, nng_aio *aio)
{
	enum { count = 64 };
	uint8_t publish[] = { 0x32, 7, 0, 1, 't', 0, 0, 0, 'x' };
	uint8_t rejected[] = { 0x82, 11, 0, count + 1, 4,
		SUBSCRIPTION_IDENTIFIER, 1, SUBSCRIPTION_IDENTIFIER, 2,
		0, 1, 't', 0 };
	uint8_t frame[count * sizeof(publish) + sizeof(rejected)];
	nng_ctx ctx[count];
	nng_aio *recv[count];

	for (int i = 0; i < count; i++) {
		publish[6] = (uint8_t) (i + 1);
		memcpy(frame + i * sizeof(publish), publish, sizeof(publish));
		// Keep the protocol receive path running while the ACKs drain.
		assert(nng_ctx_open(&ctx[i], sock) == 0);
		assert(nng_aio_alloc(&recv[i], NULL, NULL) == 0);
		nng_aio_set_timeout(recv[i], 5000);
		nng_ctx_recv(ctx[i], recv[i]);
	}
	memcpy(frame + count * sizeof(publish), rejected, sizeof(rejected));
	wire_io(stream, aio, frame, sizeof(frame), true);
	uint8_t reply[16];
	for (int i = 0; i < count; i++) {
		nng_aio_wait(recv[i]);
		assert(nng_aio_result(recv[i]) == 0);
		nng_msg *msg = nng_aio_get_msg(recv[i]);
		assert(nng_msg_cmd_type(msg) == CMD_PUBLISH);
		conn_param_free(nng_msg_get_conn_param(msg));
		nng_msg_free(msg);
		nng_aio_free(recv[i]);
		assert(nng_ctx_close(ctx[i]) == 0);

		assert(read_packet(stream, aio, reply, sizeof(reply)) == 4);
		assert(reply[0] == CMD_PUBACK && reply[2] == 0 && reply[3] == i + 1);
	}
	assert(read_packet(stream, aio, reply, sizeof(reply)) == 4);
	assert(reply[0] == CMD_DISCONNECT && reply[2] == PROTOCOL_ERROR &&
	    reply[3] == 0);
}

static int
check_transport(bool ws)
{
	conf *cfg = nng_zalloc(sizeof(*cfg));
	assert(cfg != NULL);
	conf_init(cfg);
	nng_socket   sock = { .data = cfg };
	nng_listener listener;
	assert(nng_nmq_tcp0_open(&sock) == 0);
	assert(nng_socket_set_ms(sock, NNG_OPT_RECVTIMEO, 5000) == 0);
	assert(nng_listener_create(&listener, sock,
	           ws ? "nmq-ws://127.0.0.1:0/mqtt" : "nmq-tcp://127.0.0.1:0") ==
	    0);
	assert(nng_listener_set(listener, NANO_CONF, cfg, sizeof(*cfg)) == 0);
	int rv = nng_listener_start(listener, 0);
	if (rv == NNG_EPERM || rv == NNG_ENOTSUP) {
		nng_close(sock);
		fprintf(stderr, "skip: listening sockets unavailable\n");
		return 77;
	}
	assert(rv == 0);
	nng_sockaddr addr;
	assert(nng_listener_get_addr(listener, NNG_OPT_LOCADDR, &addr) == 0);
	uint8_t *port = (void *) &addr.s_in.sa_port;
	char     url[80];
	snprintf(url, sizeof(url), "%s://127.0.0.1:%u%s", ws ? "ws" : "tcp",
	    ((unsigned) port[0] << 8) | port[1], ws ? "/mqtt" : "");

	nng_stream_dialer *dialer;
	nng_aio           *aio;
	assert(nng_stream_dialer_alloc(&dialer, url) == 0);
	if (ws) {
		assert(nng_stream_dialer_set_string(
		           dialer, NNG_OPT_WS_PROTOCOL, "mqtt") == 0);
	}
	assert(nng_aio_alloc(&aio, NULL, NULL) == 0);
	nng_aio_set_timeout(aio, 5000);
	nng_stream_dialer_dial(dialer, aio);
	nng_aio_wait(aio);
	assert(nng_aio_result(aio) == 0);
	nng_stream *stream = nng_aio_get_output(aio, 0);

	connect_v5(sock, stream, aio);
	publish_qos1(sock, stream, aio);
	fprintf(stderr, "%s: %d QoS 1 publishes acknowledged\n",
	    ws ? "ws" : "tcp", PUBLISH_COUNT);
	if (ws) {
		check_final_reply(sock, stream, aio);
	} else {
		nng_stream_close(stream);
	}

	// For WS the broker must close the connection on its own.
	nng_msg *offline;
	assert(nng_recvmsg(sock, &offline, 0) == 0);
	assert(nng_msg_cmd_type(offline) == CMD_DISCONNECT_EV);
	conn_param *cp = nng_msg_get_conn_param(offline);
	conn_param_free(cp); // session
	conn_param_free(cp); // notification
	nng_msg_free(offline);
	nng_stream_free(stream);
	nng_aio_free(aio);
	nng_stream_dialer_free(dialer);
	assert(nng_close(sock) == 0); // The socket owns cfg.
	return 0;
}

int
main(void)
{
	int rv = check_transport(false);
#ifdef NANO_TEST_WS
	if (rv == 0) {
		rv = check_transport(true);
	}
#endif
	nng_fini();
	return rv;
}
