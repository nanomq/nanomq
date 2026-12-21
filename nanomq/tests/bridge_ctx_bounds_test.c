/* Invalid work IDs must never index the bridge's sender array. */
#include "include/bridge.h"
#ifdef NDEBUG
#undef NDEBUG
#endif
#include <assert.h>
#include <string.h>

int
main(void)
{
	conf cfg = { 0 };
	conf_bridge_node node = { 0 };
	conf_bridge_node *nodes[] = { &node };
	topics forward = { 0 };
	topics *forwards[] = { &forward };
	nng_aio *slots[1] = { NULL };
	struct pub_packet_struct packet = { 0 };
	nano_work work = { 0 };

	assert(nng_mtx_alloc(&node.mtx) == 0);
	node.enable = true;
	node.bridge_aio = slots;
	node.bridge_aio_count = 1;
	node.forwards_list = forwards;
	node.forwards_count = 1;
	forward.local_topic = "test/#";
	cfg.bridge.nodes = nodes;
	cfg.bridge.count = 1;
	packet.var_header.publish.topic_name.body = "test/x";
	packet.var_header.publish.topic_name.len = strlen("test/x");
	work.config = &cfg;
	work.pub_packet = &packet;
	work.work_id = 1; /* equal to capacity: first invalid index */
	bridge_pub_handler(&work);
	work.work_id = SIZE_MAX;
	bridge_pub_handler(&work);
	nng_mtx_free(node.mtx);

	// An empty payload is valid for both MQTT versions, including retain clears.
	for (int v = 4; v <= 5; v++) {
		nng_msg *msg = bridge_publish_msg("test/x", NULL, 0, true,
		    0, true, NULL);
		assert(msg != NULL);
		assert(!nng_mqtt_msg_get_publish_dup(msg));
		assert(nng_mqtt_msg_get_publish_retain(msg));
		assert((v == 5 ? nng_mqttv5_msg_encode(msg) :
		                 nng_mqtt_msg_encode(msg)) == 0);
		nng_msg_free(msg);
	}
	assert(bridge_publish_msg("test/x", NULL, 1, false, 0, false, NULL) == NULL);
	assert(bridge_publish_msg("test/#", (uint8_t *) "x", 1,
	           false, 0, false, NULL) == NULL);
	return 0;
}
