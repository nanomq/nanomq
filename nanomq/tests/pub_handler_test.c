#undef NDEBUG
#include <assert.h>
#include <stdio.h>
#include <string.h>

#include "include/nanomq.h"
#include "include/pub_handler.h"
#include "nng/mqtt/mqtt_client.h"
#include "nng/supplemental/nanolib/conf.h"
#include "nng/supplemental/nanolib/hash_table.h"
#include "nng/protocol/mqtt/mqtt_parser.h" // conn_param_alloc/free

static void
test_pub_decode_flags_and_topic(void)
{
	// Topic and DUP checks apply to all sources at the broker decoder.
	const struct {
		uint8_t     packet[9];
		reason_code expected;
	} cases[] = {
		{ { 0x32, 6, 0, 2, 't', 0xc2, 0, 1 }, PROTOCOL_ERROR },
		{ { 0x32, 5, 0, 1, '+', 0, 1 }, PROTOCOL_ERROR },
		{ { 0x34, 5, 0, 1, '#', 0, 1 }, PROTOCOL_ERROR },
		{ { 0x30, 2, 0, 0 }, TOPIC_FILTER_INVALID },
		{ { 0x38, 3, 0, 1, 't' }, PROTOCOL_ERROR }, // DUP with QoS 0
		{ { 0x36, 5, 0, 1, 't', 0, 1 }, PROTOCOL_ERROR }, // Reserved QoS
		{ { 0x3a, 7, 0, 3, 0xed, 0xa0, 0x80, 0, 1 }, PROTOCOL_ERROR }, // U+D800
		{ { 0x3a, 7, 0, 3, 0xed, 0x9f, 0xbf, 0, 1 }, NNG_MQTT_SUCCESS }, // U+D7FF
	};
	for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
		const uint8_t *packet = cases[i].packet;
		nano_work work = { 0 };
		work.pub_packet = nng_zalloc(sizeof(*work.pub_packet));
		assert(work.pub_packet != NULL);
		assert(nng_msg_alloc(&work.msg, 0) == 0);
		assert(nng_msg_header_append(work.msg, packet, 2) == 0);
		assert(nng_msg_append(work.msg, packet + 2, packet[1]) == 0);
		assert(decode_pub_message(&work, MQTT_PROTOCOL_VERSION_v311) ==
		    cases[i].expected);
		free_pub_packet(work.pub_packet);
		nng_msg_free(work.msg);
	}
}

static void
test_pub_decode_lengths(void)
{
	struct pub_packet_struct packet = { 0 };
	nano_work work = { .pub_packet = &packet };
	const uint8_t header[] = { CMD_PUBLISH, 3 };
	const uint8_t body[] = { 0, 2, 'x' }; // Topic truncated by one byte.
	assert(nng_msg_alloc(&work.msg, 0) == 0);
	assert(nng_msg_append(work.msg, body, sizeof(body)) == 0);
	assert(nng_msg_header_append(work.msg, header, 1) == 0);
	assert(decode_pub_message(&work, MQTT_PROTOCOL_VERSION_v311) ==
	    PROTOCOL_ERROR);
	assert(nng_msg_header_append(work.msg, header + 1, 1) == 0);
	assert(decode_pub_message(&work, MQTT_PROTOCOL_VERSION_v311) ==
	    PROTOCOL_ERROR);
	assert(packet.var_header.publish.topic_name.body == NULL);
	assert(packet.payload.data == NULL);
	nng_msg_free(work.msg);
}

// Build a MQTT v5 PUBLISH message carrying an optional topic and a
// TOPIC_ALIAS property: [topic][props: 0x23 alias u16][payload]
static void
build_v5_pub_msg(nng_msg **msgp, const char *topic, uint16_t alias,
    const char *payload)
{
	uint32_t topic_len = strlen(topic);
	uint32_t pay_len   = strlen(payload);
	uint32_t prop_len  = 3; // TOPIC_ALIAS id (1) + alias value (2)
	uint32_t remain    = 2 + topic_len + 1 + prop_len + pay_len;

	nng_msg *msg;
	nng_msg_alloc(&msg, 0);

	uint8_t topic_buf[2];
	NNI_PUT16(topic_buf, (uint16_t) topic_len);
	nng_msg_append(msg, topic_buf, 2);
	if (topic_len > 0) {
		nng_msg_append(msg, topic, topic_len);
	}
	uint8_t prop_buf[4] = { (uint8_t) prop_len, 0x23, 0x00, 0x00 };
	NNI_PUT16(prop_buf + 2, alias);
	nng_msg_append(msg, prop_buf, prop_len + 1);
	nng_msg_append(msg, payload, pay_len);

	uint8_t fix_header[2] = { 0x30, (uint8_t) remain };
	nng_msg_header_append(msg, fix_header, 2);

	*msgp = msg;
}

static void
init_v5_pub_work(nano_work *work, conf *cfg, uint32_t pid, nng_msg *msg)
{
	work->config    = cfg;
	work->proto     = PROTO_MQTT_BROKER;
	work->proto_ver = MQTT_PROTOCOL_VERSION_v5;
	work->pipe_ct   = nng_zalloc(sizeof(struct pipe_content));
	work->pid.id    = pid;
	conn_param_alloc(&work->cparam);
	work->msg       = msg;
	// the transport attaches the conn_param to each incoming message;
	// check_properties() requires it when a TOPIC_ALIAS property is
	// present in a v5 PUBLISH
	nng_msg_set_conn_param(msg, work->cparam);
	dbtree_create(&work->db);
}

static void
release_v5_pub_work(nano_work *work)
{
	free_pub_packet(work->pub_packet);
	nng_msg_free(work->msg);
	conn_param_free(work->cparam);
	nng_free(work->pipe_ct, sizeof(struct pipe_content));
	dbtree_destory(work->db);
	nng_free(work, sizeof(*work));
}

void
test_handler_pub()
{
	reason_code rc = 0;
	// init work
	nano_work *work;
	work            = nng_zalloc(sizeof(*work));
	work->config    = NULL;
	work->pipe_ct   = nng_alloc(sizeof(struct pipe_content));
	work->proto_ver = MQTT_PROTOCOL_VERSION_v311;
	dbtree_create(&work->db);
	dbhash_init_pipe_table();
	// init work->msg
	nng_msg *msg;
	nng_msg_alloc(&msg,0);
	work->msg                    = msg;
	uint8_t fix_header[] = {0x30, 0x0D};
	// test data
	uint32_t remaining_len      = 13;
	uint32_t topic_len          = 7;
	uint32_t data_len           = 4;
	// topic: $MQTT
	uint8_t topic[] = {
		0x00, 0x05 /* topic length */,
		0x24, 0x4D, 0x51, 0x54, 0x54 /* topic body*/
	};
	// topic: $MQT+
	uint8_t topic_false[] = {
		0x00, 0x05 /* topic length */,
		0x24, 0x4D, 0x51, 0x54, 0x2B /* topic body*/
	};
	// data: data
	uint8_t data[] = { 0x64, 0x61, 0x74, 0x61 };
	// packetid: 5
	uint8_t pkt_id[] = { 0x00, 0x05 };
	// init msg->body and msg->header
	nng_msg_append(msg, topic, topic_len);
	nng_msg_append(msg, pkt_id, 2);
	nng_msg_append(msg, data, data_len);
	nng_msg_header_append(msg, fix_header, 2);
	
	rc = handle_pub(work, work->pipe_ct, work->proto_ver, true);
	assert(rc == 0);

	free_pub_packet(work->pub_packet);
	dbhash_destroy_pipe_table();
	dbtree_destory(work->db);
	nng_msg_free(msg);
	nng_free(work->pipe_ct,sizeof(struct pipe_content));
	nng_free(work, sizeof(*work));

	return;
}

// Regression for issue #658: with the auth http section enabled but all
// sub requests disabled (the default config template), a v5 PUBLISH that
// reuses a topic alias (empty topic name) must not be rejected by the
// ACL topic parsing, and must be resolved back to the aliased topic.
void
test_pub_v5_topic_alias_all_auth_disabled()
{
	conf *cfg = nng_zalloc(sizeof(conf));
	conf_init_default(cfg);
	// mimic the reported config: the auth.http_auth section is present
	// so its top-level enable flag ends up true, every sub request is
	// disabled, yet urls are configured. The entry guard must honor the
	// per-request enable flags: checking the urls alone would still run
	// the ACL flow below and reject the empty topic of msg2 (#658)
	cfg->auth_http.enable         = true;
	cfg->auth_http.super_req.url  = nng_strdup("http://127.0.0.1:8080/super");
	cfg->auth_http.acl_req.url    = nng_strdup("http://127.0.0.1:8080/acl");
	if (conf_init_late(cfg) != 0)
		abort();
	cfg->max_topic_alias          = 5;

	nano_work *work = nng_zalloc(sizeof(*work));
	dbhash_init_pipe_table();

	nng_msg *msg1, *msg2;
	build_v5_pub_msg(&msg1, "alias/reuse/test", 1, "message-1");
	build_v5_pub_msg(&msg2, "", 1, "message-2");

	// first message establishes topic alias 1
	init_v5_pub_work(work, cfg, 0x65801, msg1);
	reason_code rc = handle_pub(work, work->pipe_ct, work->proto_ver, false);
	assert(rc == NNG_MQTT_SUCCESS);
	free_pub_packet(work->pub_packet);
	work->pub_packet = NULL;

	// second message carries an empty topic and reuses topic alias 1
	work->msg = msg2;
	nng_msg_set_conn_param(msg2, work->cparam);
	rc        = handle_pub(work, work->pipe_ct, work->proto_ver, false);
	assert(rc == NNG_MQTT_SUCCESS);
	assert(work->pub_packet->var_header.publish.topic_name.body != NULL);
	assert(strcmp(work->pub_packet->var_header.publish.topic_name.body,
	           "alias/reuse/test") == 0);

	// Reusing the pipe ID does not carry an alias between connections.
	nano_work *next = nng_zalloc(sizeof(*next));
	nng_msg *msg3;
	build_v5_pub_msg(&msg3, "", 1, "message-3");
	init_v5_pub_work(next, cfg, work->pid.id, msg3);
	assert(handle_pub(next, next->pipe_ct, next->proto_ver, false) ==
	    TOPIC_ALIAS_INVALID);
	release_v5_pub_work(next);
	nng_msg_free(msg1);
	release_v5_pub_work(work);
	dbhash_destroy_pipe_table();
	conf_fini(cfg);
}

// Regression for issue #658: with the acl sub request truly enabled, the
// ACL check must run on the resolved topic (after topic alias lookup),
// not on the raw empty topic of an alias-reusing v5 PUBLISH. The endpoint
// below refuses connections, so the publish is denied by the ACL request
// itself; the important part is that the topic has been resolved before
// the ACL stage sees it.
void
test_pub_v5_topic_alias_auth_enabled()
{
	conf *cfg = nng_zalloc(sizeof(conf));
	conf_init_default(cfg);
	cfg->auth_http.enable        = true;
	cfg->auth_http.acl_req.enable = true;
	cfg->auth_http.acl_req.url    = nng_strdup("http://127.0.0.1:9/acl");
	if (conf_init_late(cfg) != 0)
		abort();
	cfg->max_topic_alias          = 5;

	nano_work *work = nng_zalloc(sizeof(*work));
	dbhash_init_pipe_table();

	nng_msg *msg2;
	build_v5_pub_msg(&msg2, "", 1, "message-2");
	init_v5_pub_work(work, cfg, 0x65802, msg2);
	// An earlier allowed publish established this connection's alias.
	assert(conn_param_set_topic_alias(
	           work->cparam, 1, "alias/reuse/test") == 0);

	reason_code rc = handle_pub(work, work->pipe_ct, work->proto_ver, false);
#ifdef ACL_SUPP
	assert(rc == NOT_AUTHORIZED);
#else
	assert(rc == NNG_MQTT_SUCCESS);
#endif
	// Topic alias resolution precedes the optional ACL check.
	assert(work->pub_packet->var_header.publish.topic_name.body != NULL);
	assert(strcmp(work->pub_packet->var_header.publish.topic_name.body,
	           "alias/reuse/test") == 0);

	release_v5_pub_work(work);
	dbhash_destroy_pipe_table();
	conf_fini(cfg);
}

int
main()
{
	int         rv      = -1;
	reason_code rv_rc   = -1;
	bool        rv_bool = false;
	// init work
	nano_work *work;
	work            = nng_zalloc(sizeof(*work));
	work->proto_ver = MQTT_PROTOCOL_VERSION_v311;

	nng_msg *msg, *tpcError_msg, *truncated_pub_msg;
	nng_msg_alloc(&msg, 0);
	nng_msg_alloc(&tpcError_msg, 0);
	nng_msg_alloc(&truncated_pub_msg, 0);

	struct pub_packet_struct *pub_packet, *tpcError_pub_packet,
	    *truncated_pub_packet;
	pub_packet            = nng_zalloc(sizeof(*pub_packet));
	tpcError_pub_packet   = nng_zalloc(sizeof(*tpcError_pub_packet));
	truncated_pub_packet  = nng_zalloc(sizeof(*truncated_pub_packet));

	work->msg        = msg;
	work->pub_packet = pub_packet;

	uint8_t fix_hd[] = { 0x32, 13 }; // QoS 1 PUBLISH

	// test data
	uint32_t topic_len          = 7;
	uint32_t data_len           = 4;
	// topic: $MQTT
	uint8_t topic[] = {
		0x00, 0x05 /* topic length */,
		0x24, 0x4D, 0x51, 0x54, 0x54 /* topic body*/
	};
	// topic: $MQT+
	uint8_t topic_false[] = {
		0x00, 0x05 /* topic length */,
		0x24, 0x4D, 0x51, 0x54, 0x2B /* topic body*/
	};
	// data: data
	uint8_t data[] = { 0x64, 0x61, 0x74, 0x61 };
	// packetid: 5
	uint8_t pkt_id[] = { 0x00, 0x05 };

	// init msg->body and msg->header
	nng_msg_append(msg, topic, topic_len);
	nng_msg_append(msg, pkt_id, 2);
	nng_msg_append(msg, data, data_len);
	nng_msg_header_append(msg, fix_hd, sizeof(fix_hd));

	// init tpcError_msg->body
	nng_msg_append(tpcError_msg, topic_false, topic_len);
	nng_msg_append(tpcError_msg, pkt_id, 2);
	nng_msg_append(tpcError_msg, data, data_len);
	nng_msg_header_append(tpcError_msg, fix_hd, sizeof(fix_hd));


	/* test for decode_pub_message */
	// TODO test for MQTTv5
	// test for remaining_len > msg_len
	uint8_t *header = nng_msg_header(work->msg);
	*(header + 1) = 24;
	rv_rc = decode_pub_message(work, MQTT_PROTOCOL_VERSION_v311);
	assert(rv_rc == PROTOCOL_ERROR);

	// test for commom case.
	*(header + 1) = 13;
	rv_rc = decode_pub_message(work, MQTT_PROTOCOL_VERSION_v311);
	assert(rv_rc == NNG_MQTT_SUCCESS);
	// check work->pub_packet
	assert(work->pub_packet->var_header.publish.topic_name.len == 5);
	assert(strcmp(work->pub_packet->var_header.publish.topic_name.body, "$MQTT") == 0);
	assert(work->pub_packet->payload.len == 4);
	assert(strcmp(pub_packet->payload.data, "data") == 0);
	assert(work->pub_packet->var_header.publish.packet_id == 5);

	// test for wrong topic body
	work->msg = tpcError_msg;
	work->pub_packet = tpcError_pub_packet;
	rv_rc = decode_pub_message(work, MQTT_PROTOCOL_VERSION_v311);
	assert(rv_rc == PROTOCOL_ERROR);

	// A QoS 1 PUBLISH needs a two-byte packet identifier after the topic.
	nng_msg_append(truncated_pub_msg, topic, topic_len);
	fix_hd[1] = (uint8_t) topic_len;
	nng_msg_header_append(truncated_pub_msg, fix_hd, sizeof(fix_hd));
	work->msg             = truncated_pub_msg;
	work->pub_packet      = truncated_pub_packet;
	rv_rc = decode_pub_message(work, MQTT_PROTOCOL_VERSION_v311);
	assert(rv_rc == PROTOCOL_ERROR);


	/* test for encode_pub_message() */
	// alloc dest_msg and init work
	nng_msg *dest_msg;
	nng_msg_alloc(&dest_msg, 0);
	nng_msg_set_cmd_type(dest_msg, CMD_PUBLISH);
	work->msg = msg;
	work->pub_packet = pub_packet;

	rv_bool = encode_pub_message(dest_msg, work, PUBLISH);
	assert(rv_bool == true);

	// check dest_msg
	// args to get the content of msg
	uint32_t pos            = 0;
	uint32_t dest_topic_len = 0;
	uint8_t *dest_body      = nng_msg_body(dest_msg);
	assert(nng_msg_len(dest_msg) == topic_len + 2 + data_len);
	// check topic len
	NNI_GET16(dest_body + pos, dest_topic_len);
	assert(dest_topic_len == 5);
	pos += 2;
	// check topic name
	uint8_t *dest_topic = nng_zalloc(dest_topic_len + 1);
	memcpy(dest_topic, (uint8_t *) (dest_body + pos), dest_topic_len);
	assert(strcmp(dest_topic, "$MQTT") == 0);
	pos += dest_topic_len;
	// check pkt_id
	uint32_t dest_pkt_id = 0;
	NNI_GET16(dest_body + pos, dest_pkt_id);
	assert(dest_pkt_id == 5);
	pos += 2;
	// check data
	uint32_t left_len  = nng_msg_len(dest_msg) - pos;
	uint8_t *dest_data = nng_zalloc(left_len + 1);
	memcpy(dest_data, (uint8_t *) (dest_body + pos), left_len);
	assert(strcmp(dest_data, "data") == 0);


	/* test for free_pub_packet() */
	free_pub_packet(pub_packet);
	free_pub_packet(tpcError_pub_packet);
	free_pub_packet(truncated_pub_packet);


	/* test for init_pipe_content() */
	struct pipe_content *pipe_ct = nng_zalloc(sizeof(*pipe_ct));
	init_pipe_content(pipe_ct);
	assert(pipe_ct->msg_infos == NULL);


	nng_free(pipe_ct,sizeof(*pipe_ct));
	nng_free(dest_data, left_len + 1);
	nng_free(dest_topic, dest_topic_len + 1);
	nng_msg_free(dest_msg);
	nng_msg_free(msg);
	nng_msg_free(tpcError_msg);
	nng_msg_free(truncated_pub_msg);
	nng_free(work, sizeof(*work));

	test_pub_decode_lengths();
	test_pub_decode_flags_and_topic();
	test_handler_pub();
	test_pub_v5_topic_alias_all_auth_disabled();
	test_pub_v5_topic_alias_auth_enabled();

	return NNG_MQTT_SUCCESS;
}
