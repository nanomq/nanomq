// Verify receive errors and event completion through the real broker callback.
#include "include/broker.h"
#include "include/pub_handler.h"
#include "nng/protocol/mqtt/mqtt_parser.h"
#include "nng/supplemental/nanolib/hash_table.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

extern void server_cb(void *);

#define CHECK(expr) do { if (!(expr)) { \
	fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #expr); \
	abort(); \
} } while (0)

static unsigned receives;
static uint32_t received_ctx;
static bool fail_msg_alloc;
static bool fail_sub_alloc;
static conn_param *disconnect_cp;
static uint8_t disconnect_reason;
static conn_param *will_cp;
enum will_mode { NO_WILL, SEND_WILL, FAIL_WILL, TRUNCATE_WILL };
static enum will_mode encoding;

extern void __real_nng_aio_finish(nng_aio *, int);
extern int __real_nni_msg_alloc(nng_msg **, size_t);
extern void *__real_nng_zalloc(size_t);
extern nng_msg *__real_nano_encode_publish_msg(uint8_t, uint8_t, bool, bool,
    const uint8_t *, uint32_t, property *, const char *, const char *);

void *
__wrap_nng_zalloc(size_t size)
{
	if (fail_sub_alloc && size == sizeof(packet_subscribe)) {
		fail_sub_alloc = false;
		return NULL;
	}
	return __real_nng_zalloc(size);
}

int
__wrap_nni_msg_alloc(nng_msg **msg, size_t size)
{
	if (fail_msg_alloc) {
		fail_msg_alloc = false;
		return NNG_ENOMEM;
	}
	return __real_nni_msg_alloc(msg, size);
}

void
__wrap_nng_mqtt_broker_disconnect(nng_msg *msg, uint8_t reason)
{
	CHECK(nng_msg_get_pipe(msg).id == 42);
	CHECK(nng_msg_get_conn_param(msg) == disconnect_cp);
	CHECK(conn_param_ref(disconnect_cp) == 2);
	disconnect_reason = reason;
}

nng_msg *
__wrap_nano_encode_publish_msg(uint8_t ver, uint8_t qos, bool retain, bool dup,
    const uint8_t *payload, uint32_t len, property *props, const char *topic,
    const char *suffix)
{
	if (encoding == FAIL_WILL) {
		return NULL;
	}
	nng_msg *msg = __real_nano_encode_publish_msg(
	    ver, qos, retain, dup, payload, len, props, topic, suffix);
	if (encoding == TRUNCATE_WILL) {
		CHECK(msg != NULL && nng_msg_chop(msg, 1) == 0);
	}
	return msg;
}

void
__wrap_nng_aio_finish(nng_aio *aio, int rv)
{
	if (will_cp != NULL) {
		CHECK(conn_param_ref(will_cp) == 2); // observer and WAIT
	}
	__real_nng_aio_finish(aio, rv);
}

void
__wrap_nng_ctx_recv(nng_ctx ctx, nng_aio *aio)
{
	(void) aio;
	if (will_cp != NULL) {
		CHECK(conn_param_ref(will_cp) == 1); // observer only
	}
	received_ctx = ctx.id;
	receives++;
}

static void
check_event_completion(bool bridge, bool disconnect, enum will_mode will,
    uint8_t version)
{
	conf cfg = { 0 };
	struct pipe_content pipes = { 0 };
	nano_work work = { .proto = bridge ? PROTO_MQTT_BRIDGE : PROTO_MQTT_BROKER,
	    .state = RECV, .config = &cfg, .pipe_ct = &pipes,
	    .ctx = { .id = 1 }, .extra_ctx = { .id = 2 } };
	conn_param *cp;
	CHECK(conn_param_alloc(&cp) == 0);
	uint8_t connect[] = "\x10\x1b\x00\x04MQTT\x04\x02\x00\x1e\x00\x0f"
	                    "disconnect-test\0\1t\0\1x";
	if (will != NO_WILL) {
		connect[1] += 6;
		connect[9] |= 4;
	}
	CHECK(conn_handler(connect, cp, connect[1] + 2) == 0);
	conn_param_set_proto_ver(cp, version);
	if (will != NO_WILL) {
		conn_param_apply_mount_point(cp, "mount");
	}
	dbtree_create(&work.db);
	dbtree_create(&work.db_ret);
	CHECK(nng_aio_alloc(&work.aio, NULL, NULL) == 0);

	// Match the bridge client's notification: a retained wire PUBLISH,
	// CMD_DISCONNECT_EV metadata, and NNG_ECONNSHUT as the receive result.
	nng_msg *msg = disconnect
	    ? nano_msg_notify(cp, SERVER_SHUTTING_DOWN, bridge, false)
	    : nano_encode_publish_msg(MQTT_PROTOCOL_VERSION_v311, 0, false,
	          false, (const uint8_t *) "order", 5, NULL, "order-test", NULL);
	CHECK(msg != NULL && nng_msg_get_type(msg) == CMD_PUBLISH);
	nng_msg_set_cmd_type(msg, disconnect ? CMD_DISCONNECT_EV : CMD_PUBLISH);
	nng_msg_set_conn_param(msg, cp);
	conn_param_clone(cp); // the application owns a message reference
	if (disconnect && !bridge) {
		conn_param_clone(cp); // the broker notification also transfers this ref
	}
	nng_aio_set_msg(work.aio, msg);
	nng_aio_finish(work.aio, bridge ? NNG_ECONNSHUT : 0);
	nng_aio_wait(work.aio);
	receives = 0;
	server_cb(&work);
	if (will != NO_WILL) {
		nng_aio_wait(work.aio);
		CHECK(work.state == END && conn_param_ref(cp) == 3);
		// Check ownership at the handoff, before a callback can reuse the worker.
		will_cp = cp;
		encoding = will;
		server_cb(&work);
		will_cp = NULL;
		encoding = NO_WILL;
		CHECK(strcmp(conn_param_get_mount_point(cp), "mount") == 0);
	}
	if (disconnect && (will == NO_WILL || will == SEND_WILL)) {
		// Before the fix, bridge delivery fatals in WAIT on ECONNSHUT.
		// Both bridge and local disconnect events use completed-AIO WAIT.
		nng_aio_wait(work.aio);
		CHECK(work.state == WAIT && nng_aio_result(work.aio) == 0);
		CHECK(receives == 0 && work.msg != NULL && work.pub_packet != NULL);
		CHECK(will == SEND_WILL || work.msg == msg);
		if (will == NO_WILL) {
			CHECK(work.pub_packet->payload.len > 0);
			CHECK(work.pub_packet->payload.data[0] == '{');
		}
		if (will == SEND_WILL) {
			CHECK(strcmp(work.pub_packet->var_header.publish.topic_name.body,
			          "mount/t") == 0);
		}
		CHECK(work.pub_packet->fixed_header.retain == bridge);
		server_cb(&work);
	}
	// A normal PUBLISH must still fan out inline without another dispatch.
	CHECK(work.state == RECV && receives == 1);
	CHECK(received_ctx == (bridge ? work.extra_ctx.id : work.ctx.id));
	CHECK(work.msg == NULL && work.pub_packet == NULL && pipes.msg_infos == NULL);
	char topic[] = CLIENT_STATUS_TOPIC "/disconnect-test";
	nng_msg *retained = dbtree_delete_retain(work.db_ret, topic);
	CHECK((retained != NULL) == bridge);
	if (retained != NULL) {
		nng_msg_free(retained);
	}
	CHECK(conn_param_ref(cp) == 1);
	conn_param_free(cp);
	nng_aio_free(work.aio);
	dbtree_destory(work.db);
	dbtree_destory(work.db_ret);
}

int
main(void)
{
	nano_work work = { .proto = PROTO_MQTT_BROKER };
	CHECK(nng_aio_alloc(&work.aio, NULL, NULL) == 0);
	int errors[] = { NNG_ECLOSED, NNG_ECANCELED, NNG_ESTATE, NNG_ETIMEDOUT };
	for (unsigned i = 0; i < sizeof(errors) / sizeof(errors[0]); i++) {
		work.state = RECV;
		receives = 0;
		nng_aio_finish(work.aio, errors[i]);
		nng_aio_wait(work.aio);
		server_cb(&work);
		CHECK(receives == (errors[i] == NNG_ETIMEDOUT ? 1u : 0u));
	}
	// The worker keeps the connection reference until disconnect is submitted.
	work.state = CLOSE;
	work.code = PROTOCOL_ERROR;
	work.ctx.id = 1;
	CHECK(nng_msg_alloc(&work.msg, 0) == 0);
	nng_msg_set_pipe(work.msg, (nng_pipe) { .id = 42 });
	CHECK(conn_param_alloc(&disconnect_cp) == 0);
	conn_param_clone(disconnect_cp);
	work.cparam = disconnect_cp;
	nng_msg_set_conn_param(work.msg, work.cparam);
	receives = 0;
	server_cb(&work);
	CHECK(disconnect_reason == PROTOCOL_ERROR);
	CHECK(work.state == RECV && work.code == NNG_MQTT_SUCCESS);
	CHECK(work.msg == NULL && nng_aio_get_msg(work.aio) == NULL);
	CHECK(work.cparam == NULL && conn_param_ref(disconnect_cp) == 1);
	CHECK(receives == 1 && received_ctx == work.ctx.id);
	// A failed SUBSCRIBE allocation follows the same CLOSE ownership path.
	nng_msg *sub;
	CHECK(nng_msg_alloc(&sub, 0) == 0);
	nng_msg_set_cmd_type(sub, CMD_SUBSCRIBE);
	nng_msg_set_pipe(sub, (nng_pipe) { .id = 42 });
	conn_param_clone(disconnect_cp);
	nng_msg_set_conn_param(sub, disconnect_cp);
	nng_aio_set_msg(work.aio, sub);
	nng_aio_finish(work.aio, 0);
	nng_aio_wait(work.aio);
	fail_sub_alloc = true;
	server_cb(&work);
	nng_aio_wait(work.aio);
	CHECK(!fail_sub_alloc && work.state == CLOSE && work.msg == sub);
	server_cb(&work);
	CHECK(disconnect_reason == UNSPECIFIED_ERROR && work.state == RECV);
	CHECK(work.cparam == NULL && conn_param_ref(disconnect_cp) == 1);
	conn_param_free(disconnect_cp);
	fail_msg_alloc = true;
	CHECK(nano_dismsg_composer(PROTOCOL_ERROR, NULL, NULL, NULL) == NULL);
	CHECK(!fail_msg_alloc);
	nng_aio_free(work.aio);
	dbhash_init_pipe_table();
	dbhash_init_alias_table();
	check_event_completion(true, true, NO_WILL, MQTT_PROTOCOL_VERSION_v311);
	check_event_completion(false, true, NO_WILL, MQTT_PROTOCOL_VERSION_v311);
	check_event_completion(false, true, NO_WILL, MQTT_PROTOCOL_VERSION_v5);
	check_event_completion(false, false, NO_WILL, MQTT_PROTOCOL_VERSION_v311);
	check_event_completion(false, true, SEND_WILL, MQTT_PROTOCOL_VERSION_v311);
	check_event_completion(false, true, FAIL_WILL, MQTT_PROTOCOL_VERSION_v311);
	check_event_completion(false, true, TRUNCATE_WILL, MQTT_PROTOCOL_VERSION_v311);
	dbhash_destroy_alias_table();
	dbhash_destroy_pipe_table();
	nng_fini();
	puts("PASS receive errors, disconnect event completion and inline PUBLISH");
	return 0;
}
