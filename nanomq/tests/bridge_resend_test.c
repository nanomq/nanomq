#include "include/bridge.h"
#include "nng/supplemental/nanolib/nanolib.h"

#include <stdio.h>
#include <stdlib.h>

#define CHECK(expr)                                                     \
	do {                                                            \
		if (!(expr)) {                                          \
			fprintf(stderr, "line %d: %s\n", __LINE__, #expr); \
			exit(EXIT_FAILURE);                              \
		}                                                       \
	} while (0)

// The dialer stays stopped. Deliver its registered pipe notifications and
// complete each real AIO synchronously so the ordering is deterministic.
static nng_pipe_cb on_connect, on_disconnect;
static void *connect_arg, *disconnect_arg;
static nng_aio *pending;
static unsigned sends;

// A CONNACK can schedule a deferred wake or submit immediately. Observe the
// provider submission in both cases, then let the dispatching callback exit.
static bool
wait_for_send(conf_bridge_node *node, unsigned expected)
{
	nng_time limit = nng_clock() + 1000;
	do {
		nng_mtx_lock(node->mtx);
		bool ready = sends == expected && pending == node->resend_aio;
		nng_mtx_unlock(node->mtx);
		if (ready) {
			return true;
		}
		nng_msleep(1);
	} while (nng_clock() < limit);
	return false;
}

int
__wrap_nng_mqtt_set_connect_cb(nng_socket sock, nng_pipe_cb cb, void *arg)
{
	(void) sock;
	on_connect = cb;
	connect_arg = arg;
	return 0;
}

int
__wrap_nng_mqtt_set_disconnect_cb(nng_socket sock, nng_pipe_cb cb, void *arg)
{
	(void) sock;
	on_disconnect = cb;
	disconnect_arg = arg;
	return 0;
}

int
__wrap_nng_pipe_get_int(nng_pipe pipe, const char *option, int *value)
{
	(void) pipe;
	(void) option;
	*value = 0;
	return 0;
}

void
__wrap_nng_send_aio(nng_socket sock, nng_aio *aio)
{
	(void) sock;
	CHECK(pending == NULL);
	CHECK(nng_aio_begin(aio));
	pending = aio;
	sends++;
}

static void
check_offline_subscriptions(conf_bridge_node *node)
{
	nng_mqtt_topic_qos sub = {
		.topic = { .buf = (uint8_t *) "test", .length = 4 }, .qos = 1
	};
	nng_socket stale = *(nng_socket *) node->sock;
	stale.id++;
	CHECK(bridge_subscribe(&stale, node, &sub, 1, NULL) == NNG_EINVAL);
	CHECK(bridge_unsubscribe(&stale, node, &sub.topic, 1, NULL) == NNG_EINVAL);
	CHECK(bridge_subscribe(node->sock, node, &sub, 1, NULL) == NNG_ECLOSED);
	CHECK(bridge_unsubscribe(node->sock, node, &sub.topic, 1, NULL) == NNG_ECLOSED);
	CHECK(pending == node->resend_aio && sends == 1);
}

static void
complete_send(nng_msg *expected, int result)
{
	nng_aio *aio = pending;
	CHECK(aio != NULL && nng_aio_get_msg(aio) == expected);
	pending = NULL;
	nng_aio_set_msg(aio, NULL);
	nng_msg_free(expected);
	nng_aio_finish_sync(aio, result);
}

static void
complete_worker(nng_aio *aio)
{
	CHECK(nng_aio_begin(aio));
	nng_aio_finish_sync(aio, 0);
}

static void
check_worker_return(conf_bridge_node *node)
{
	conf cfg = { 0 };
	topics map = { .local_topic = "test/#", .qos = 1 };
	struct pub_packet_struct packet = { 0 };
	nano_work work = { .config = &cfg, .pub_packet = &packet };
	topics *forwards[] = { &map };
	cfg.bridge.nodes = &node;
	cfg.bridge.count = 1;
	packet.fixed_header.qos = 1;
	packet.fixed_header.dup = true;
	packet.var_header.publish.topic_name.body = "test/x";
	packet.var_header.publish.topic_name.len = 6;
	node->enable = true;
	node->forwards_list = forwards;
	node->forwards_count = 1;

	// Model the interval after the worker has checked an empty queue and
	// released the mutex but before NNG marks its AIO idle.
	CHECK(nng_aio_begin(node->bridge_aio[0]));
	bridge_pub_handler(&work);
	CHECK(pending == node->resend_aio && nng_lmq_empty(node->ctx_msgs));
	// A queued first send must clear the publisher's DUP bit.
	nng_msg *msg = nng_aio_get_msg(pending);
	CHECK(msg != NULL && nng_msg_header_len(msg) >= 2);
	CHECK(*(uint8_t *) nng_msg_header(msg) == 0x32);
	nng_aio_finish_sync(node->bridge_aio[0], 0);
	complete_send(msg, 0);
	CHECK(pending == NULL && !node->busy);
	node->forwards_count = 0;
	node->forwards_list = NULL;
}

static int
check_reconnect(const char *name, bool connect_first, int completion)
{
	conf config = { .total_ctx = 2 };
	conf_bridge_node node = { 0 };
	nng_socket sock;
	nng_pipe first = { .id = 1 }, second = { .id = 2 };
	nng_msg *msgs[4];
	int result = 0;

	sends = 0;
	on_connect = on_disconnect = NULL;
	conf_bridge_node_init(&node);
	node.name = nng_strdup("resend-test");
	node.address = nng_strdup("mqtt-tcp://127.0.0.1:1883");
	CHECK(nng_mtx_alloc(&node.mtx) == 0);
	CHECK(nng_lmq_alloc(&node.ctx_msgs, 4) == 0);
	CHECK(bridge_client(&sock, &config, &node) == 0);
	CHECK(node.bridge_aio_count == config.total_ctx);
	CHECK(on_connect != NULL && on_disconnect != NULL);
	bridge_param *param = node.bridge_arg;

	for (unsigned i = 0; i < 4; i++) {
		CHECK(nng_msg_alloc(&msgs[i], 1) == 0);
		CHECK(nng_lmq_put(node.ctx_msgs, msgs[i]) == 0);
	}
	on_connect(first, NNG_PIPE_EV_ADD_POST, connect_arg);
	CHECK(wait_for_send(&node, 1));
	complete_worker(node.bridge_aio[node.bridge_aio_count - 1]);
	CHECK(sends == 1 && nng_lmq_len(node.ctx_msgs) == 3);

	// No real pipe exists, even before the disconnect callback runs.
	check_offline_subscriptions(&node);
	on_disconnect(first, NNG_PIPE_EV_REM_POST, disconnect_arg);
	// Offline takes precedence over a still-busy automatic subscription.
	CHECK(nng_aio_begin(param->client->send_aio));
	check_offline_subscriptions(&node);
	nng_aio_finish_sync(param->client->send_aio, NNG_ECLOSED);
	// Two orders of the same link transition. Both must deliver the next
	// item autonomously, without a new publication or another CONNACK.
	if (connect_first) {
		on_connect(second, NNG_PIPE_EV_ADD_POST, connect_arg);
		CHECK(sends == 1);
		complete_send(msgs[0], completion);
	} else {
		complete_send(msgs[0], completion);
		complete_worker(node.bridge_aio[0]);
		CHECK(sends == 1 && pending == NULL);
		on_connect(second, NNG_PIPE_EV_ADD_POST, connect_arg);
	}
	if (!wait_for_send(&node, 2)) {
		nng_mtx_lock(node.mtx);
		fprintf(stderr, "FAIL %s: expected 2 submissions, got %u, "
		    "queued=%zu busy=%d\n", name, sends, nng_lmq_len(node.ctx_msgs),
		    (int) node.busy);
		nng_mtx_unlock(node.mtx);
		result = 1;
		goto done;
	}
	complete_send(msgs[1], 0);
	CHECK(wait_for_send(&node, 3));
	complete_send(msgs[2], 0);
	CHECK(wait_for_send(&node, 4));
	complete_send(msgs[3], 0);
	CHECK(pending == NULL && !node.busy && nng_lmq_empty(node.ctx_msgs));
	printf("PASS %s: 4 submissions, queue drained, AIO released\n", name);
	check_worker_return(&node);

done:
	nng_aio_free(node.resend_aio);
	for (size_t i = 0; i < node.bridge_aio_count; i++)
		nng_aio_free(node.bridge_aio[i]);
	nng_free(node.bridge_aio, node.bridge_aio_count * sizeof(*node.bridge_aio));
	nng_mqtt_client_free(param->client, true);
	nng_atomic_free_bool(param->reloading);
	nng_atomic_free_bool(param->quic_subscribed);
	conf_bridge_node_destroy(&node);
	CHECK(nng_close(sock) == 0);
	nng_mtx_free(node.mtx);
	nng_free(param, sizeof(*param));
	return result;
}

int
main(void)
{
	int failures = check_reconnect("ECLOSED before CONNACK", false, NNG_ECLOSED);
	failures += check_reconnect("CONNACK before ACK", true, 0);
	failures += check_reconnect("CONNACK before ECLOSED", true, NNG_ECLOSED);
	nng_fini();
	return failures != 0;
}
