#ifdef NDEBUG
#undef NDEBUG
#endif
#include <assert.h>
#include <string.h>
#include "include/mqtt_api.h"
#include "nng/protocol/mqtt/mqtt_parser.h"

static void
roundtrip(uint8_t version, uint8_t qos)
{
	// Exercise both one-byte and multi-byte MQTT Remaining Length fields.
	uint8_t  payload[200] = { 'a', 0, 'b' };
	uint32_t payload_len  = qos == 2 ? sizeof(payload) : 3;
	nng_msg *src, *wire = NULL, *out = NULL;
	assert(nng_mqtt_msg_alloc(&src, 0) == 0);
	nng_mqtt_msg_set_packet_type(src, NNG_MQTT_PUBLISH);
	nng_mqtt_msg_set_publish_qos(src, qos);
	nng_mqtt_msg_set_publish_retain(src, true);
	assert(nng_mqtt_msg_set_publish_topic(src, "test/internal") == 0);
	assert(nng_mqtt_msg_set_publish_payload(src, payload, payload_len) == 0);
	assert(encode_common_mqtt_msg(&wire, src, "http-client", version) == 0);
	// On error, the adapter consumes the input and clears the output.
	for (size_t n = 0; n < nng_msg_len(wire); n++) {
		nng_msg *truncated;
		assert(nng_msg_alloc(&truncated, 0) == 0);
		assert(nng_msg_append(truncated, nng_msg_body(wire), n) == 0);
		out = wire;
		assert(decode_common_mqtt_msg(&out, truncated) != 0);
		assert(out == NULL);
	}
	// Reject invalid field sizes, mismatched MQTT lengths and bad versions.
	nng_msg *bad;
	assert(nng_msg_dup(&bad, wire) == 0);
	memset(nng_msg_body(bad), 0xff, 4);
	assert(decode_common_mqtt_msg(&out, bad) != 0 && out == NULL);
	assert(nng_msg_dup(&bad, wire) == 0);
	((uint8_t *) nng_msg_body(bad))[5] ^= 1;
	assert(decode_common_mqtt_msg(&out, bad) != 0 && out == NULL);
	assert(nng_msg_dup(&bad, wire) == 0);
	((uint8_t *) nng_msg_body(bad))[nng_msg_len(bad) - 1] = 99;
	assert(decode_common_mqtt_msg(&out, bad) != 0 && out == NULL);

	assert(decode_common_mqtt_msg(&out, wire) == 0);
	conn_param *cp = nng_msg_get_conn_param(out);
	assert(conn_param_get_protover(cp) == version);
	assert(strcmp((const char *) conn_param_get_clientid(cp), "http-client") == 0);
	uint32_t len;
	uint8_t *data = nng_mqtt_msg_get_publish_payload(out, &len);
	assert(data != NULL && len == payload_len && memcmp(data, payload, len) == 0);
	assert(nng_mqtt_msg_get_publish_qos(out) == qos);
	assert(nng_mqtt_msg_get_publish_retain(out));
	conn_param_free(cp);
	nng_msg_free(out);
}

int
main(void)
{
	nng_msg *src;
	assert(nng_mqtt_msg_alloc(&src, 0) == 0);
	nng_msg *out = src;
	assert(encode_common_mqtt_msg(&out, src, "http-client", 99) == NNG_EINVAL);
	assert(out == NULL);
	for (uint8_t qos = 0; qos <= 2; qos++) {
		roundtrip(MQTT_PROTOCOL_VERSION_v311, qos);
		roundtrip(MQTT_PROTOCOL_VERSION_v5, qos);
	}
	nng_fini();
	return 0;
}
