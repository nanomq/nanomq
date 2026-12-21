/* A bridge disconnect notification belongs to exactly one queued receiver. */
#ifdef NDEBUG
#undef NDEBUG
#endif
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <netinet/in.h>
#include <unistd.h>

#include "nng/nng.h"
#include "nng/mqtt/mqtt_client.h"
#ifdef SUPP_QUIC
#include "nng/mqtt/mqtt_quic_client.h"
#endif
#include "nng/protocol/mqtt/mqtt.h"
#include "nng/protocol/mqtt/mqtt_parser.h"
#include "nng/supplemental/util/platform.h"

struct peer {
	int listener;
	uint8_t version;
	nng_atomic_bool *close_requested;
};

static void
read_exact(int socket, void *data, size_t length)
{
	uint8_t *bytes = data;
	while (length != 0) {
		ssize_t count = recv(socket, bytes, length, 0);
		assert(count > 0);
		bytes += count;
		length -= (size_t) count;
	}
}

static void
peer_main(void *arg)
{
	struct peer *peer = arg;
	int socket = accept(peer->listener, NULL, NULL);
	assert(socket >= 0);
	struct timeval timeout = { .tv_sec = 3 };
	assert(setsockopt(socket, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) == 0);
	uint8_t byte;
	read_exact(socket, &byte, 1);
	assert(byte == CMD_CONNECT);
	uint32_t remaining = 0, shift = 0;
	do {
		assert(shift <= 21);
		read_exact(socket, &byte, 1);
		remaining |= (uint32_t) (byte & 0x7f) << shift;
		shift += 7;
	} while (byte & 0x80);
	uint8_t connect[256];
	assert(remaining <= sizeof(connect));
	read_exact(socket, connect, remaining);
	const uint8_t connack4[] = { CMD_CONNACK, 2, 0, 0 };
	const uint8_t connack5[] = { CMD_CONNACK, 3, 0, 0, 0 };
	const uint8_t *reply = peer->version == 5 ? connack5 : connack4;
	size_t length = peer->version == 5 ? sizeof(connack5) : sizeof(connack4);
	assert(send(socket, reply, length, 0) == (ssize_t) length);
	nng_time deadline = nng_clock() + 3000;
	while (!nng_atomic_get_bool(peer->close_requested) && nng_clock() < deadline)
		nng_msleep(1);
	assert(nng_atomic_get_bool(peer->close_requested));
	/* No timing race: main has synchronously queued all receive contexts. */
	close(peer->listener);
	close(socket);
}

static void
check_disconnect(uint8_t version)
{
	struct peer peer = { .version = version };
	peer.listener = socket(AF_INET, SOCK_STREAM, 0);
	assert(peer.listener >= 0);
	struct sockaddr_in address = { 0 };
	address.sin_family = AF_INET;
	address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	assert(bind(peer.listener, (struct sockaddr *) &address, sizeof(address)) == 0);
	assert(listen(peer.listener, 1) == 0);
	socklen_t size = sizeof(address);
	assert(getsockname(peer.listener, (struct sockaddr *) &address, &size) == 0);
	assert(nng_atomic_alloc_bool(&peer.close_requested) == 0);
	nng_atomic_set_bool(peer.close_requested, false);
	nng_thread *thread = NULL;
	assert(nng_thread_create(&thread, peer_main, &peer) == 0);

	nng_socket client;
	assert((version == 5 ? nng_mqttv5_client_open(&client) :
	    nng_mqtt_client_open(&client)) == 0);
	nng_ctx contexts[4];
	nng_aio *receivers[4];
	for (size_t i = 0; i < 4; i++) {
		assert(nng_ctx_open(&contexts[i], client) == 0);
		assert(nng_aio_alloc(&receivers[i], NULL, NULL) == 0);
		nng_aio_set_timeout(receivers[i], 3000);
	}
	nng_ctx_recv(contexts[0], receivers[0]);
	nng_msg *connect = NULL;
	assert(nng_mqtt_msg_alloc(&connect, 0) == 0);
	nng_mqtt_msg_set_packet_type(connect, NNG_MQTT_CONNECT);
	nng_mqtt_msg_set_connect_proto_version(connect, version);
	nng_mqtt_msg_set_connect_keep_alive(connect, 60);
	nng_mqtt_msg_set_connect_clean_session(connect, true);
	nng_mqtt_msg_set_connect_client_id(connect, "disconnect-owner");
	char url[80];
	snprintf(url, sizeof(url), "mqtt-tcp://127.0.0.1:%u", ntohs(address.sin_port));
	nng_dialer dialer;
	assert(nng_dialer_create(&dialer, client, url) == 0);
	/* The transport takes ownership of the CONNECT message. */
	assert(nng_dialer_set_ptr(dialer, NNG_OPT_MQTT_CONNMSG, connect) == 0);
	assert(nng_dialer_start(dialer, 0) == 0);
	nng_aio_wait(receivers[0]);
	assert(nng_aio_result(receivers[0]) == 0);
	nng_msg *msg = nng_aio_get_msg(receivers[0]);
	nng_aio_set_msg(receivers[0], NULL);
	assert(msg != NULL && nng_msg_cmd_type(msg) == CMD_CONNACK);
	conn_param_free(nng_msg_get_conn_param(msg));
	nng_msg_free(msg);

	/* A client cannot send PINGRESP. Reuse the AIO after rejection to
	 * verify that the consumed message is no longer attached. */
	assert(nng_mqtt_msg_alloc(&msg, 0) == 0);
	nng_mqtt_msg_set_packet_type(msg, NNG_MQTT_PINGRESP);
	nng_aio_set_msg(receivers[0], msg);
	nng_ctx_send(contexts[0], receivers[0]);
	nng_aio_wait(receivers[0]);
	assert(nng_aio_result(receivers[0]) == NNG_EPROTO);
	assert(nng_aio_get_msg(receivers[0]) == NULL);

	for (size_t i = 0; i < 4; i++) nng_ctx_recv(contexts[i], receivers[i]);
	nng_atomic_set_bool(peer.close_requested, true);
	unsigned notifications = 0;
	for (size_t i = 0; i < 4; i++) {
		nng_aio_wait(receivers[i]);
		int result = nng_aio_result(receivers[i]);
		msg = nng_aio_get_msg(receivers[i]);
		nng_aio_set_msg(receivers[i], NULL);
		if (result == NNG_ECONNSHUT) {
			assert(msg != NULL && nng_msg_cmd_type(msg) == CMD_DISCONNECT_EV);
			notifications++;
			conn_param_free(nng_msg_get_conn_param(msg));
			nng_msg_free(msg);
		} else {
			assert(result == NNG_ECLOSED);
			assert(msg == NULL); /* Formerly the same borrowed msg in every AIO. */
		}
	}
	assert(notifications == 1);
	nng_thread_destroy(thread);
	for (size_t i = 0; i < 4; i++) {
		nng_ctx_close(contexts[i]);
		nng_aio_free(receivers[i]);
	}
	nng_close(client);
	nng_atomic_free_bool(peer.close_requested);
}

#ifdef SUPP_QUIC
/* A disconnected client may have no bridge cache configured. */
static void
check_quic_offline_send(uint8_t version)
{
	nng_socket client;
	nng_msg *msg;
	nng_aio *aio;
	uint8_t payload = 'q';
	assert((version == 5 ? nng_mqttv5_quic_client_open(&client) :
	    nng_mqtt_quic_client_open(&client)) == 0);
	assert(nng_mqtt_msg_alloc(&msg, 0) == 0);
	nng_mqtt_msg_set_packet_type(msg, NNG_MQTT_PUBLISH);
	nng_mqtt_msg_set_publish_qos(msg, 1);
	assert(nng_mqtt_msg_set_publish_topic(msg, "test/offline") == 0);
	assert(nng_mqtt_msg_set_publish_payload(msg, &payload, 1) == 0);
	assert(nng_aio_alloc(&aio, NULL, NULL) == 0);
	nng_aio_set_msg(aio, msg);
	nng_send_aio(client, aio);
	nng_aio_wait(aio);
	assert(nng_aio_result(aio) == NNG_ECLOSED);
	assert(nng_aio_get_msg(aio) == NULL);
	nng_aio_free(aio);
	nng_close(client);
}
#endif

int
main(void)
{
	check_disconnect(4);
	check_disconnect(5);
#ifdef SUPP_QUIC
	check_quic_offline_send(4);
	check_quic_offline_send(5);
#endif
	nng_fini();
	return 0;
}
