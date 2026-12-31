/* Graceful DISCONNECT has no application-owned cparam reference. The broker
 * protocol must consume it and deliver only the owned offline notification. */
#ifdef NDEBUG
#undef NDEBUG
#endif
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "include/mqtt_api.h"
#include "nng/protocol/mqtt/nmq_mqtt.h"
#include "nng/protocol/mqtt/mqtt_parser.h"

static void
transfer(nng_stream *stream, nng_aio *aio, uint8_t *data, size_t len, bool send)
{
	while (len != 0) {
		nng_iov iov = { data, len };
		assert(nng_aio_set_iov(aio, 1, &iov) == 0);
		if (send) nng_stream_send(stream, aio);
		else nng_stream_recv(stream, aio);
		nng_aio_wait(aio);
		assert(nng_aio_result(aio) == 0);
		size_t count = nng_aio_count(aio);
		assert(count > 0 && count <= len);
		data += count;
		len -= count;
	}
}

static size_t
connect_packet(uint8_t *packet, uint8_t version, uint8_t expiry)
{
	const char *client = version == 5 ? "disconnect-v5" : "disconnect-v3";
	size_t client_len = strlen(client);
	uint8_t prefix[] = { 0x10, 0, 0, 4, 'M', 'Q', 'T', 'T', version, 2, 0, 60 };
	memcpy(packet, prefix, sizeof(prefix));
	size_t len = sizeof(prefix);
	if (expiry != 0) {
		uint8_t props[] = { 5, SESSION_EXPIRY_INTERVAL, 0, 0, 0, expiry };
		memcpy(packet + len, props, sizeof(props));
		len += sizeof(props);
	} else if (version == 5) {
		packet[len++] = 0;
	}
	packet[len++] = 0;
	packet[len++] = (uint8_t) client_len;
	memcpy(packet + len, client, client_len);
	len += client_len;
	packet[1] = (uint8_t) (len - 2);
	return len;
}

static void
check_disconnect(uint8_t version, bool pending_publish, uint8_t expiry)
{
	conf *config = nng_zalloc(sizeof(*config));
	assert(config != NULL);
	conf_init(config);
	config->allow_anonymous = true;
	nng_socket broker = NNG_SOCKET_INITIALIZER;
	broker.data = config; // The broker socket owns config.
	assert(nng_nmq_tcp0_open(&broker) == 0);
	nng_listener listener;
	assert(nano_listen(broker, "nmq-tcp://127.0.0.1:0", &listener, 0, config, NULL) == 0);
	char *bound = NULL;
	assert(nng_listener_get_string(listener, NNG_OPT_URL, &bound) == 0);
	nng_url *url = NULL;
	assert(nng_url_parse(&url, bound) == 0);
	char address[96];
	snprintf(address, sizeof(address), "tcp://127.0.0.1:%s", url->u_port);
	nng_url_free(url);
	nng_strfree(bound);

	nng_ctx contexts[3];
	nng_aio *receivers[3];
	for (unsigned i = 0; i < 3; i++) {
		assert(nng_ctx_open(&contexts[i], broker) == 0);
		assert(nng_aio_alloc(&receivers[i], NULL, NULL) == 0);
		nng_aio_set_timeout(receivers[i], 1000);
	}
	nng_ctx_recv(contexts[0], receivers[0]);
	nng_stream_dialer *dialer = NULL;
	nng_aio *io = NULL, *sender = NULL;
	assert(nng_aio_alloc(&io, NULL, NULL) == 0);
	assert(nng_aio_alloc(&sender, NULL, NULL) == 0);
	nng_aio_set_timeout(io, 1000);
	assert(nng_stream_dialer_alloc(&dialer, address) == 0);
	nng_stream_dialer_dial(dialer, io);
	nng_aio_wait(io);
	assert(nng_aio_result(io) == 0);
	nng_stream *client = nng_aio_get_output(io, 0);
	assert(client != NULL);
	uint8_t wire[128];
	size_t len = connect_packet(wire, version, expiry);
	transfer(client, io, wire, len, true);
	nng_aio_wait(receivers[0]);
	assert(nng_aio_result(receivers[0]) == 0);
	nng_msg *connack = nng_aio_get_msg(receivers[0]);
	nng_aio_set_msg(receivers[0], NULL);
	assert(connack != NULL && nng_msg_cmd_type(connack) == CMD_CONNACK);
	conn_param *cparam = nng_msg_get_conn_param(connack);
	assert(conn_param_get_protover(cparam) == version);
	nng_pipe pipe = nng_msg_get_pipe(connack);
	nng_aio_set_msg(sender, connack);
	nng_aio_set_prov_data(sender, &pipe.id);
	nng_ctx_send(contexts[0], sender);
	/* Broker sends dispatch immediately; its caller completes the batch AIO. */
	nng_aio_finish(sender, 0);
	nng_aio_wait(sender);
	transfer(client, io, wire, 2, false);
	assert(wire[0] == 0x20 && wire[1] < sizeof(wire));
	transfer(client, io, wire, wire[1], false);
	assert(wire[1] == 0);
	conn_param_free(cparam); // CONNACK's application reference

	if (pending_publish) {
		for (unsigned i = 0; i < 3; i++) {
			nng_aio_set_timeout(receivers[i], 300);
			nng_ctx_recv(contexts[i], receivers[i]);
		}
	}
	/* A PUBLISH immediately followed by DISCONNECT can previously hand the
	 * borrowed disconnect cparam to one ctx after another consumed offline. */
	uint8_t publish[] = { 0x30, version == 5 ? 5 : 4, 0, 1, 't', 0, 'x' };
	len = 0;
	if (pending_publish) {
		if (version == 5) {
			memcpy(wire, publish, sizeof(publish));
			len = sizeof(publish);
		} else {
			memcpy(wire, publish, 5);
			wire[5] = 'x';
			len = 6;
		}
	}
	uint8_t normal[] = { 0xe0, 0 };
	/* Omit the property to keep the nonzero CONNECT expiry. */
	uint8_t disconnect_v5[] = { 0xe0, 7, 0, 5, 0x11, 0, 0, 0, 0 };
	bool explicit_zero = version == 5 && expiry == 0;
	// DISCONNECT with Will (0x04) must reach the offline notification.
	uint8_t with_will[] = { 0xe0, 1, 4 };
	uint8_t *disconnect = explicit_zero ? disconnect_v5 : normal;
	size_t disconnect_len = explicit_zero ? sizeof(disconnect_v5) : sizeof(normal);
	if (expiry == 60) {
		disconnect = with_will;
		disconnect_len = sizeof(with_will);
	}
	memcpy(wire + len, disconnect, disconnect_len);
	transfer(client, io, wire, len + disconnect_len, true);
	if (!pending_publish) {
		/* No ctx is waiting. DISCONNECT must still close the pipe instead of
		 * being retained in recvpipes until another application receive. */
		nng_iov iov = { wire, sizeof(wire) };
		assert(nng_aio_set_iov(io, 1, &iov) == 0);
		nng_stream_recv(client, io);
		nng_aio_wait(io);
		assert(nng_aio_result(io) != 0 && nng_aio_result(io) != NNG_ETIMEDOUT);
		for (unsigned i = 0; i < 3; i++) {
			nng_aio_set_timeout(receivers[i], 300);
			nng_ctx_recv(contexts[i], receivers[i]);
		}
	}
	nng_msg *publication = NULL, *offline = NULL;
	unsigned timeouts = 0;
	for (unsigned i = 0; i < 3; i++) {
		nng_aio_wait(receivers[i]);
		if (nng_aio_result(receivers[i]) == NNG_ETIMEDOUT) {
			timeouts++;
			continue;
		}
		assert(nng_aio_result(receivers[i]) == 0);
		nng_msg *msg = nng_aio_get_msg(receivers[i]);
		nng_aio_set_msg(receivers[i], NULL);
		assert(msg != NULL);
		uint8_t command = nng_msg_cmd_type(msg);
		if (command == CMD_PUBLISH) {
			assert(publication == NULL);
			publication = msg;
		} else {
			assert(command == (expiry ? CMD_CACHED_DISCONNECT : CMD_DISCONNECT_EV));
			assert(offline == NULL);
			offline = msg;
		}
	}
	assert(offline != NULL);
	assert((publication != NULL) == pending_publish);
	assert(timeouts == (pending_publish ? 1u : 2u));
	cparam = nng_msg_get_conn_param(offline);
	assert(conn_param_get_protover(cparam) == version);
	assert(nano_msg_notify_code(offline) == (expiry == 60 ? 4 : 0));
	conn_param_free(cparam); // notification reference
	if (!expiry) {
		conn_param_free(cparam); // transferred protocol reference (no Will)
	}
	nng_msg_free(offline);
	if (expiry == 1) {
		// The 300 ms receivers got exactly one offline notification.
		// Expiry should only retire subscriptions, never report a takeover.
		nng_msg *end;
		assert(nng_socket_set_ms(broker, NNG_OPT_RECVTIMEO, 2000) == 0);
		assert(nng_recvmsg(broker, &end, 0) == 0);
		assert(nng_msg_cmd_type(end) == CMD_SESSION_END);
		assert(nng_msg_get_conn_param(end) == cparam);
		conn_param_free(cparam);
		nng_msg_free(end);
	}
	if (publication != NULL) {
		/* Handle offline first: the outstanding publish must keep CP alive. */
		cparam = nng_msg_get_conn_param(publication);
		assert(conn_param_get_protover(cparam) == version);
		conn_param_free(cparam);
		nng_msg_free(publication);
	}
	nng_stream_close(client);
	nng_stream_free(client);
	nng_stream_dialer_free(dialer);
	nng_aio_free(io);
	nng_aio_free(sender);
	for (unsigned i = 0; i < 3; i++) {
		nng_aio_free(receivers[i]);
		assert(nng_ctx_close(contexts[i]) == 0);
	}
	assert(nng_close(broker) == 0);
}

int
main(void)
{
	check_disconnect(4, true, 0);
	check_disconnect(5, true, 0);
	check_disconnect(4, false, 0);
	check_disconnect(5, false, 0);
	check_disconnect(5, true, 1);
	check_disconnect(5, false, 60);
	nng_fini();
	return 0;
}
