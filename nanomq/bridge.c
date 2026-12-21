#include "include/bridge.h"
#include "nng/mqtt/mqtt_client.h"
#include "nng/nng.h"
#include "nng/protocol/mqtt/mqtt.h"
#include "nng/supplemental/nanolib/log.h"
#include "nng/supplemental/util/platform.h"
#include "nng/supplemental/nanolib/topics.h"
#include "nng/supplemental/nanolib/utils.h"
#include "nng/protocol/mqtt/mqtt_parser.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "include/nanomq.h"
#include "include/mqtt_api.h"

#ifdef SUPP_QUIC
#include "nng/mqtt/mqtt_quic_client.h"
#include "nng/supplemental/nanolib/utils.h"
#endif

#ifdef NNG_SUPP_TLS
#include "nng/supplemental/tls/tls.h"
static int init_dialer_tls(nng_dialer d, const char *cacert, const char *cert,
    const char *key, const char *pass, const char *sni, bool verify_peer);
#endif

static const char *quic_scheme = "mqtt-quic";
static const char *tcp_scheme  = "mqtt-tcp";
static const char *tls_scheme  = "tls+mqtt-tcp";

// lock is necessary for protecting nni_sock
static nng_mtx *reload_lock = NULL;

static void bridge_tcp_connect_cb(nng_pipe p, nng_pipe_ev ev, void *arg);
static void bridge_tcp_disconnect_cb(nng_pipe p, nng_pipe_ev ev, void *arg);

#if defined(SUPP_QUIC)
static void bridge_quic_connect_cb(nng_pipe p, nng_pipe_ev ev, void *arg);
static void bridge_quic_disconnect_cb(nng_pipe p, nng_pipe_ev ev, void *arg);
#endif

static property *sub_property(conf_bridge_sub_properties *conf_prop);
static property *conn_property(conf_bridge_conn_properties *conf_prop);
static property *will_property(conf_bridge_conn_will_properties *will_prop);

static nng_thread *hybrid_thr;

static void bridge_resend_cb(void *arg);

static void
bridge_aio_fini(conf_bridge_node *node)
{
	for (size_t i = 0; i < node->bridge_aio_count; ++i)
		nng_aio_free(node->bridge_aio[i]);
	nng_free(node->bridge_aio,
	    node->bridge_aio_count * sizeof(*node->bridge_aio));
	node->bridge_aio = NULL;
	node->bridge_aio_count = 0;
	nng_aio_free(node->resend_aio);
	node->resend_aio = NULL;
}

// Publish the array only after all senders and the shared retry AIO exist.
static int
bridge_aio_init(conf_bridge_node *node, uint64_t count)
{
	if (count == 0 || count > SIZE_MAX / sizeof(*node->bridge_aio))
		return NNG_EINVAL;
	size_t size = (size_t) count;
	nng_aio **aios = nng_zalloc(size * sizeof(*aios));
	if (aios == NULL) return NNG_ENOMEM;
	int rv = nng_aio_alloc(&node->resend_aio, bridge_resend_cb, node);
	if (rv != 0) {
		nng_free(aios, size * sizeof(*aios));
		return rv;
	}
	for (size_t i = 0; i < size; ++i) {
		if ((rv = nng_aio_alloc(&aios[i], bridge_send_cb, node)) != 0) {
			while (i > 0) nng_aio_free(aios[--i]);
			nng_free(aios, size * sizeof(*aios));
			nng_aio_free(node->resend_aio);
			node->resend_aio = NULL;
			return rv;
		}
	}
	node->bridge_aio = aios;
	node->bridge_aio_count = size;
	return 0;
}

// Called with node->mtx held. Leave the send to a task outside the pipe
// notification. An in-flight resend will observe the new connected state.
static void
bridge_resend_on_connect(conf_bridge_node *node)
{
	if (!node->busy && node->ctx_msgs != NULL && !nng_lmq_empty(node->ctx_msgs)) {
		node->busy = true;
		nng_sleep_aio(0, node->resend_aio);
	}
}

static int
apply_sqlite_config(
    nng_socket *sock, conf *parent, conf_bridge_node *config,
    const char *db_prefix)
{
	// Whether flush qos 0 msg to disk for retrying
	nng_socket_set_bool(*sock, NNG_OPT_MQTT_RETRY_QOS_0, config->retry_qos_0);
#if defined(NNG_SUPP_SQLITE)
	int  rv;
	char db_name[BRIDGE_CACHE_NAME_MAX + 32]    = { 0 };
	char legacy_name[BRIDGE_CACHE_NAME_MAX + 32] = { 0 };

	// Every Bridge Node owns its own Bridge Cache database file.
	if (bridge_cache_db_name(db_prefix, config->name, db_name,
	        sizeof(db_name)) < 0) {
		log_error("Bridge '%s': cannot derive a cache file name",
		    config->name != NULL ? config->name : "<unnamed>");
		return NNG_EINVAL;
	}
	// A disabled cache opens no file, so say nothing about it.
	if (config->sqlite.enable) {
		if (config->sqlite.mounted_file_path == NULL) {
			log_warn("Bridge '%s': Bridge Cache path is not set, "
			         "falling back to the current directory (%s)",
			    config->name, db_name);
		} else {
			log_info("Bridge '%s': Bridge Cache file '%s%s'",
			    config->name, config->sqlite.mounted_file_path,
			    db_name);
		}
	}
	// create sqlite option
	nng_mqtt_sqlite_option *opt;
	if ((rv = nng_mqtt_alloc_sqlite_opt(&opt)) != 0) {
		NANO_NNG_FATAL("Initializing SQLite with nng_mqtt_alloc_sqlite_opt", rv);
	}

	nng_mqtt_set_sqlite_conf(opt, config, config->name, config->proto_ver, &config->sqlite);

	// init sqlite db; on the first start of a per-node file, carry over what
	// this node had cached in the pre-per-node shared database.
	snprintf(legacy_name, sizeof(legacy_name), "%s.db", db_prefix);
	nng_mqtt_sqlite_db_init_legacy(opt, db_name,
	    parent != NULL ? parent->bridge.sqlite.mounted_file_path : NULL,
	    legacy_name);

	// set sqlite option pointer to socket
	return nng_socket_set_ptr(*sock, NNG_OPT_MQTT_SQLITE, opt);
#else
	return (0);
#endif
}
#if defined(SUPP_QUIC)
static void
nano_set_quic_config(nng_socket *sock, conf_bridge_node *node, nng_dialer *dialer)
{
	if (0 != nng_socket_set_ptr(*sock, NNG_OPT_MQTT_BRIDGE_CONF, node)) {
		log_warn("Error in updating bridge config to socket");
	}
	nng_dialer_set_bool(*dialer, NNG_OPT_QUIC_ENABLE_0RTT, node->quic_0rtt);
	nng_dialer_set_bool(*dialer, NNG_OPT_QUIC_ENABLE_MULTISTREAM, node->multi_stream);
	nng_dialer_set_uint64(*dialer, NNG_OPT_QUIC_IDLE_TIMEOUT, node->qidle_timeout);
	nng_dialer_set_uint64(*dialer, NNG_OPT_QUIC_CONNECT_TIMEOUT, node->qconnect_timeout);
	nng_dialer_set_int(*dialer, NNG_OPT_QUIC_DISCONNECT_TIMEOUT, node->qdiscon_timeout);
	nng_dialer_set_int(*dialer, NNG_OPT_QUIC_KEEPALIVE, node->qkeepalive);
	nng_dialer_set_int(*dialer, NNG_OPT_QUIC_SEND_IDLE_TIMEOUT, node->qsend_idle_timeout);
	nng_dialer_set_int(*dialer, NNG_OPT_QUIC_INITIAL_RTT_MS, node->qinitial_rtt_ms);
	nng_dialer_set_int(*dialer, NNG_OPT_QUIC_MAX_ACK_DELAY_MS, node->qmax_ack_delay_ms);

	// NNG_OPT_QUIC_PRIORITY
	// TLS section
	if (!node->tls.enable)
		return;
	if (node->tls.keyfile && strlen(node->tls.keyfile) > 0) {
		if (0 != nng_dialer_set_string(
		        *dialer, NNG_OPT_QUIC_TLS_KEY_PATH, node->tls.keyfile)) {
			log_warn("Error in updating NNG_OPT_QUIC_TLS_KEY_PATH");
		}
	}
	if (node->tls.certfile && strlen(node->tls.certfile) > 0) {
		if (0 != nng_dialer_set_string(
		        *dialer, NNG_OPT_QUIC_TLS_CACERT_PATH, node->tls.certfile)) {
			log_warn("Error in updating NNG_OPT_QUIC_TLS_CACERT_PATH");
		}
	}
	if (node->tls.key_password && strlen(node->tls.key_password) > 0) {
		if (0 != nng_dialer_set_string(*dialer, NNG_OPT_QUIC_TLS_KEY_PASSWORD,
		        node->tls.key_password)) {
			log_warn("Error in updating NNG_OPT_QUIC_TLS_KEY_PASSWORD");
		}
	}
	if (node->tls.cafile && strlen(node->tls.cafile) > 0) {
		if (0 != nng_dialer_set_string(
		        *dialer, NNG_OPT_QUIC_TLS_CA_PATH, node->tls.cafile)) {
			log_warn("Error in updating NNG_OPT_QUIC_TLS_CA_PATH");
		}
	}
	if (0 !=
	    nng_dialer_set_bool(*dialer, NNG_OPT_QUIC_TLS_VERIFY_PEER,
	        node->tls.verify_peer)) {
		log_warn("Error in updating NNG_OPT_QUIC_TLS_VERIFY_PEER");
	}
}
#endif

nng_msg *
create_connect_msg(conf_bridge_node *node)
{
	// create a CONNECT message
	/* CONNECT */
	nng_msg *connmsg;
	nng_mqtt_msg_alloc(&connmsg, 0);
	nng_mqtt_msg_set_packet_type(connmsg, NNG_MQTT_CONNECT);
	nng_mqtt_msg_set_connect_keep_alive(connmsg, node->keepalive);
	nng_mqtt_msg_set_connect_proto_version(connmsg, node->proto_ver);
	nng_mqtt_msg_set_connect_clean_session(connmsg, node->clean_start);
	if (node->clientid) {
		nng_mqtt_msg_set_connect_client_id(connmsg, node->clientid);
	}
	if (node->username) {
		nng_mqtt_msg_set_connect_user_name(connmsg, node->username);
	}
	if (node->password) {
		nng_mqtt_msg_set_connect_password(connmsg, node->password);
	}
	if (node->will_flag) {
		nng_mqtt_msg_set_connect_will_topic(connmsg, node->will_topic);
		nng_mqtt_msg_set_connect_will_msg(connmsg,
		    (uint8_t *) node->will_payload,
		    strlen(node->will_payload));
		nng_mqtt_msg_set_connect_will_qos(connmsg, node->will_qos);
		nng_mqtt_msg_set_connect_will_retain(
		    connmsg, node->will_retain);
	}

	if (node->proto_ver == MQTT_PROTOCOL_VERSION_v5) {
		property *properties = conn_property(node->conn_properties);
		nng_mqtt_msg_set_connect_property(connmsg, properties);
		if (node->will_flag) {
			property *will_properties =
			    will_property(node->will_properties);
			nng_mqtt_msg_set_connect_will_property(
			    connmsg, will_properties);
		}
		nng_mqttv5_msg_encode(connmsg);
	} else if (node->proto_ver == MQTT_PROTOCOL_VERSION_v311){
		nng_mqtt_msg_encode(connmsg);
	}
	
	return connmsg;
}

nng_msg *
create_disconnect_msg()
{
	nng_msg *msg;
	if (0 != nng_mqtt_msg_alloc(&msg, 0))
		return NULL;

	nng_mqtt_msg_set_packet_type(msg, NNG_MQTT_DISCONNECT);
	nng_mqtt_msg_set_disconnect_reason_code(msg, NORMAL_DISCONNECTION);

	return msg;
}

// only deal with PUBLISH msg from bridging channel.
void
bridge_downward_msg_coding(nano_work *work)
{
	int               rv     = 0;
	char             *topic_body;
	reason_code       result = NNG_MQTT_SUCCESS;
	conf_bridge_node *node   = work->node;
	mqtt_string      *topic;

	work->pub_packet = (struct pub_packet_struct *) nng_zalloc(
	    sizeof(struct pub_packet_struct));
	work->pid       = nng_msg_get_pipe(work->msg);
	work->cparam    = nng_msg_get_conn_param(work->msg);
	work->proto_ver = conn_param_get_protover(work->cparam);
	work->flag      = nng_msg_cmd_type(work->msg);

	result = decode_pub_message(work, work->proto_ver);
	topic_body = work->pub_packet->var_header.publish.topic_name.body;
	if (NNG_MQTT_SUCCESS != result) {
		log_warn("decode message failed.");
		return;
	}
	if (topic_body == NULL) {
		log_info("NULL topic found! Topic remaping is not \
				  compatible with Topic alias!");
		return;
	}
	topic = nng_zalloc(sizeof(*topic));
	if (topic == NULL || node == NULL) {
		log_error("Mem error!");
		return;
	}
	topic->body = topic_body;
	topic->len  = work->pub_packet->var_header.publish.topic_name.len;
	for (size_t i = 0; i < node->sub_count; i++) {
		if (node->sub_list[i]->remote_topic == NULL) {
			continue;
		}
		if (topic_filter(
		        node->sub_list[i]->remote_topic, topic->body)) {
			topics *sub_topic = node->sub_list[i];
			if (sub_topic->local_topic_len != 0) {
				char *new_topic = generate_repub_topic(
				    sub_topic, topic->body, true);
				if (new_topic == NULL) {
					log_warn("Process local_topic failed! "
					         "Stay with original.");
				} else {
					topic->body = new_topic;
					topic->len  = strlen(new_topic);
					rv = NNG_STAT_STRING; // mark it for free
				}
			}
			/* check prefix/suffix */
			if (sub_topic->prefix != NULL) {
				char *tmp = topic->body;
				topic->body =
				    nng_strnins(topic->body, sub_topic->prefix,
				        topic->len, sub_topic->prefix_len);
				topic->len = strlen(topic->body);
				if (rv == NNG_STAT_STRING)
					nng_free(tmp, strlen(tmp));
				rv = NNG_STAT_STRING; // mark it for free
			}
			if (node->sub_list[i]->suffix != NULL) {
				char *tmp = topic->body;
				topic->body =
				    nng_strncat(topic->body, sub_topic->suffix,
				        topic->len, sub_topic->suffix_len);
				topic->len = strlen(topic->body);
				if (rv == NNG_STAT_STRING)
					nng_free(tmp, strlen(tmp));
				rv = NNG_STAT_STRING; // mark it for free
			}
			work->pub_packet->fixed_header.retain =
			    sub_topic->retain == NO_RETAIN
			    ? work->pub_packet->fixed_header.retain
			    : sub_topic->retain;
			/* release old topic area */
			if (rv != 0) {
				uint32_t plen;
				uint8_t *payload;
				nng_strfree(work->pub_packet->var_header
				        .publish.topic_name.body);
				work->pub_packet->var_header.publish.topic_name
				    .body = topic->body;
				work->pub_packet->var_header.publish.topic_name
				    .len = topic->len;
				// due to is_copied design
				// have to copy publish payload as well
				payload = nng_mqtt_msg_get_publish_payload(
				    work->msg, &plen);
				// encode msg to replace the old one.
				nng_mqtt_msg_set_publish_topic(
				    work->msg, topic->body);
				nng_mqtt_msg_set_publish_topic_len(
				    work->msg, topic->len);
				nng_mqtt_msg_set_publish_payload(
				    work->msg, payload, plen);
				if (work->proto_ver == MQTT_PROTOCOL_VERSION_v311) {
					nng_mqtt_msg_encode(work->msg);
				} else if (work->proto_ver == MQTT_PROTOCOL_VERSION_v5) {
					nng_mqttv5_msg_encode(work->msg);
				}
				nng_mqtt_msg_free_publish_buf(work->msg);
			}
			nng_free(topic, sizeof(topic));
			return;
		}
	}
	nng_free(topic, sizeof(topic));
}

nng_msg *
bridge_publish_msg(const char *topic, uint8_t *payload, uint32_t len, bool dup,
    uint8_t qos, bool retain, property *props)
{
	// create a PUBLISH message
	nng_msg *pubmsg;
	if (topic == NULL || topic[0] == '\0' || strlen(topic) > UINT16_MAX ||
	    nng_mqtt_msg_alloc(&pubmsg, 0) != 0) {
		property_free(props);
		return NULL;
	}
	nng_mqtt_msg_set_packet_type(pubmsg, NNG_MQTT_PUBLISH);
	nng_mqtt_msg_set_publish_dup(pubmsg, qos != 0 && dup);
	nng_mqtt_msg_set_publish_qos(pubmsg, qos);
	nng_mqtt_msg_set_publish_retain(pubmsg, retain);
	if (props) {
		nng_mqtt_msg_set_publish_property(pubmsg, props);
	}
	// An empty retained PUBLISH clears the retained message.
	if ((len != 0 && (payload == NULL ||
	        nng_mqtt_msg_set_publish_payload(pubmsg, payload, len) != 0)) ||
	    nng_mqtt_msg_set_publish_topic(pubmsg, topic) != 0) {
		nng_mqtt_msg_free_publish_buf(pubmsg);
		nng_msg_free(pubmsg);
		return NULL;
	}
	log_debug("bridge: publish to '%s'", topic);

	return pubmsg;
}

static void
send_callback(nng_mqtt_client *client, nng_msg *msg, void *obj)
{
	nng_aio *aio = client->send_aio;
	uint32_t count;
	uint8_t *code;
	uint8_t  type;

	if (nng_aio_result(aio) != 0 || msg == NULL) {
		return;
	}
	type = nng_msg_get_type(msg);
	if (type == CMD_SUBACK) {
		code = nng_mqtt_msg_get_suback_return_codes(msg, &count);
		log_info("bridge: subscribe aio result %d", nng_aio_result(aio));
		for (int i=0; i<count; ++i) {
			log_info("bridge: suback code %d ", *(code + i));
		}
		nng_msg_free(msg);
	} else if(type == CMD_CONNECT) {
		log_debug("send bridge connect msg complete");
	} else if(type == CMD_SUBSCRIBE) {
		log_debug("send bridge sub msg complete");
	} else if(type == CMD_UNSUBSCRIBE) {
		log_debug("send bridge unsub msg complete");
	} else if(type == CMD_UNSUBACK) {
		code = nng_mqtt_msg_get_unsuback_return_codes(msg, &count);
		log_info("bridge: unsubscribe aio result %d", nng_aio_result(aio));
		for (int i=0; i<count; ++i) {
			log_info("bridge: unsuback code %d ", *(code + i));
		}
		nng_msg_free(msg);
	}
}

#ifdef NNG_SUPP_TLS
static int
init_dialer_tls(nng_dialer d, const char *cacert, const char *cert,
    const char *key, const char *pass, const char *sni, bool verify_peer)
{
	const nng_url  *url;
	nng_tls_config *cfg;
	int             rv;

	if ((rv = nng_tls_config_alloc(&cfg, NNG_TLS_MODE_CLIENT)) != 0) {
		return (rv);
	}

	nng_tls_auth_mode auth_mode =
	    verify_peer ? NNG_TLS_AUTH_MODE_REQUIRED : NNG_TLS_AUTH_MODE_NONE;

	if ((rv = nng_tls_config_auth_mode(cfg, auth_mode)) != 0) {
		goto out;
	}

	if (cert != NULL && key != NULL) {
		if ((rv = nng_tls_config_own_cert(cfg, cert, key, pass)) != 0) {
			goto out;
		}
	}
	if (cacert != NULL) {
		if ((rv = nng_tls_config_ca_chain(cfg, cacert, NULL)) != 0) {
			goto out;
		}
	}
	if (sni != NULL) {
		if ((rv = nng_tls_config_server_name(cfg, sni)) != 0) {
			goto out;
		}
	} else {
		nng_dialer_get_url(d, &url);
		nng_tls_config_server_name(cfg, url->u_hostname);
	}
	rv = nng_dialer_set_ptr(d, NNG_OPT_TLS_CONFIG, cfg);

out:
	nng_tls_config_free(cfg);
	return (rv);
}

#endif

static property *
sub_property(conf_bridge_sub_properties *conf_prop)
{
	if (conf_prop) {
		property *link_list = mqtt_property_alloc();
		property *prop;

		if (conf_prop->identifier != 0xffffffff) {
			prop = mqtt_property_set_value_varint(
			    SUBSCRIPTION_IDENTIFIER, conf_prop->identifier);
			mqtt_property_append(link_list, prop);
		}

		if (conf_prop->user_property_size > 0 &&
		    conf_prop->user_property) {
			for (size_t i = 0; i < conf_prop->user_property_size;
			     i++) {
				prop = mqtt_property_set_value_strpair(
				    USER_PROPERTY,
				    conf_prop->user_property[i]->key,
				    strlen(conf_prop->user_property[i]->key),
				    conf_prop->user_property[i]->value,
				    strlen(conf_prop->user_property[i]->value),
				    false);
				mqtt_property_append(link_list, prop);
			}
		}
		return link_list;
	}
	return NULL;
}

static property *
will_property(conf_bridge_conn_will_properties *will_prop)
{
	if (will_prop) {
		property *link_list = mqtt_property_alloc();
		property *prop;
		if (will_prop->payload_format_indicator != 0) {
			prop = mqtt_property_set_value_u8(
			    PAYLOAD_FORMAT_INDICATOR,
			    will_prop->payload_format_indicator);
			mqtt_property_append(link_list, prop);
		}
		if (will_prop->message_expiry_interval != 0) {
			prop = mqtt_property_set_value_u32(
			    MESSAGE_EXPIRY_INTERVAL,
			    will_prop->message_expiry_interval);
			mqtt_property_append(link_list, prop);
		}
		if (will_prop->content_type) {
			prop = mqtt_property_set_value_str(CONTENT_TYPE,
			    will_prop->content_type,
			    strlen(will_prop->content_type), false);
			mqtt_property_append(link_list, prop);
		}
		if (will_prop->response_topic) {
			prop = mqtt_property_set_value_str(RESPONSE_TOPIC,
			    will_prop->response_topic,
			    strlen(will_prop->response_topic), false);
			mqtt_property_append(link_list, prop);
		}
		if (will_prop->correlation_data) {
			prop = mqtt_property_set_value_str(CORRELATION_DATA,
			    will_prop->correlation_data,
			    strlen(will_prop->correlation_data), false);
			mqtt_property_append(link_list, prop);
		}
		if (will_prop->will_delay_interval != 0) {
			prop = mqtt_property_set_value_u32(WILL_DELAY_INTERVAL,
			    will_prop->will_delay_interval);
			mqtt_property_append(link_list, prop);
		}
		if (will_prop->user_property_size > 0 &&
		    will_prop->user_property) {
			for (size_t i = 0; i < will_prop->user_property_size;
			     i++) {
				prop = mqtt_property_set_value_strpair(
				    USER_PROPERTY,
				    will_prop->user_property[i]->key,
				    strlen(will_prop->user_property[i]->key),
				    will_prop->user_property[i]->value,
				    strlen(will_prop->user_property[i]->value),
				    false);
				mqtt_property_append(link_list, prop);
			}
		}
		return link_list;
	}
	return NULL;
}

static property *
conn_property(conf_bridge_conn_properties *conf_prop)
{
	if (conf_prop) {
		property *link_list = mqtt_property_alloc();
		property *prop;
		if (conf_prop->maximum_packet_size != 0) {
			prop = mqtt_property_set_value_u32(MAXIMUM_PACKET_SIZE,
			    conf_prop->maximum_packet_size);
			mqtt_property_append(link_list, prop);
		}
		if (conf_prop->receive_maximum != 65535) {
			prop = mqtt_property_set_value_u16(
			    RECEIVE_MAXIMUM, conf_prop->receive_maximum);
			mqtt_property_append(link_list, prop);
		}
		if (conf_prop->topic_alias_maximum != 0) {
			prop = mqtt_property_set_value_u16(TOPIC_ALIAS_MAXIMUM,
			    conf_prop->topic_alias_maximum);
			mqtt_property_append(link_list, prop);
		}
		if (conf_prop->request_response_info != 0) {
			prop = mqtt_property_set_value_u8(
			    REQUEST_RESPONSE_INFORMATION,
			    conf_prop->request_response_info);
			mqtt_property_append(link_list, prop);
		}
		if (conf_prop->request_problem_info != 1) {
			prop = mqtt_property_set_value_u8(
			    REQUEST_PROBLEM_INFORMATION,
			    conf_prop->request_problem_info);
			mqtt_property_append(link_list, prop);
		}
		if (conf_prop->session_expiry_interval != 0) {
			prop = mqtt_property_set_value_u32(
			    SESSION_EXPIRY_INTERVAL,
			    conf_prop->session_expiry_interval);
			mqtt_property_append(link_list, prop);
		}
		if (conf_prop->user_property_size > 0 &&
		    conf_prop->user_property) {
			for (size_t i = 0; i < conf_prop->user_property_size;
			     i++) {
				prop = mqtt_property_set_value_strpair(
				    USER_PROPERTY,
				    conf_prop->user_property[i]->key,
				    strlen(conf_prop->user_property[i]->key),
				    conf_prop->user_property[i]->value,
				    strlen(conf_prop->user_property[i]->value),
				    false);
				mqtt_property_append(link_list, prop);
			}
		}
		return link_list;
	}
	return NULL;
}

static void
hybrid_tcp_connect_cb(nng_pipe p, nng_pipe_ev ev, void *arg)
{
	bridge_tcp_connect_cb(p, ev, arg);
}

// Disconnect message callback function for hybrid bridging
static void
hybrid_tcp_disconnect_cb(nng_pipe p, nng_pipe_ev ev, void *arg)
{
	int reason = 0;
	// get connect reason
	nng_pipe_get_int(p, NNG_OPT_MQTT_DISCONNECT_REASON, &reason);
	log_warn("bridge client disconnected! RC [%d] \n", reason);
	bridge_param *bridge_arg = arg;

	// node->connected is swapped to NULL during REST hot reload
	// (rest_api.c); node->mtx guards that pointer, not the atomic value.
	conf_bridge_node *node = bridge_arg->config;
	if (!nng_atomic_get_bool(bridge_arg->reloading)) {
		nng_mtx_lock(node->mtx);
		nng_atomic_set_bool(node->connected, false);
		nng_mtx_unlock(node->mtx);
	}
	nng_mtx_lock(bridge_arg->switch_mtx);
	nng_cv_wake1(bridge_arg->switch_cv);
	nng_mtx_unlock(bridge_arg->switch_mtx);
}

// Send and resend callbacks read this handle under node->mtx. Publish the
// replacement before retiring the old socket, whose close may run callbacks.
static void
hybrid_install_socket(bridge_param *param, nng_socket next, nng_dialer *dialer,
    nng_mqtt_client *client)
{
	conf_bridge_node *node = param->config;
	nng_mtx_lock(node->mtx);
	nng_socket old = *param->sock;
	nng_dialer *old_dialer = node->dialer;
	if (old.id != 0) {
		nng_sock_replace(old, next);
	}
	*param->sock = next;
	param->client = client;
	param->cancel_timeout = node->cancel_timeout;
	node->dialer = dialer;
	nng_mtx_unlock(node->mtx);

	if (old.id != 0) nng_close(old);
	if (old_dialer != NULL) nng_free(old_dialer, sizeof(*old_dialer));
}

static int
hybrid_tcp_client(bridge_param *bridge_arg)
{
	int               rv;
	nng_dialer       *dialer = nng_zalloc(sizeof(*dialer));
	conf_bridge_node *node = bridge_arg->config;
	nng_socket        next = NNG_SOCKET_INITIALIZER;
	if (dialer == NULL) return NNG_ENOMEM;

	if (node->proto_ver == MQTT_PROTOCOL_VERSION_v5) {
		if ((rv = nng_mqttv5_client_open(&next)) != 0) {
			log_error("Initializing mqttv5 client failed %d", rv);
			goto error;
		}
	} else {
		if ((rv = nng_mqtt_client_open(&next)) != 0) {
			log_error("Initializing mqtt client failed %d", rv);
			goto error;
		}
	}

	apply_sqlite_config(&next, bridge_arg->conf, node, "mqtt_client");
	nng_socket_set_string(next, NNG_OPT_SOCKNAME, node->name);

	if ((rv = nng_dialer_create(dialer, next, node->address))) {
		log_error("nng_dialer_create %d", rv);
		goto error;
	}

#ifdef NNG_SUPP_TLS
	if (node->tls.enable) {
		if ((rv = init_dialer_tls(*dialer, node->tls.ca,
		         node->tls.cert, node->tls.key, node->tls.key_password,
		         node->tls.sni, node->tls.verify_peer)) != 0) {
			log_error("init_dialer_tls %d", rv);
			goto error;
		}
	}
#endif

	nng_mqtt_client *client = nng_mqtt_client_alloc(next, &send_callback, true);
	if (client == NULL) {
		rv = NNG_ENOMEM;
		goto error;
	}

	nng_msg *connmsg   = create_connect_msg(node);
	bridge_arg->connmsg = connmsg;

	// TCP bridge does not support hot update of connmsg
	if (0 != nng_dialer_set_ptr(*dialer, NNG_OPT_MQTT_CONNMSG, connmsg)) {
		log_warn("Error in updating connmsg");
	}
	if (0 != nng_socket_set_ptr(next, NNG_OPT_MQTT_CONNMSG, connmsg)) {
		log_warn("Error in updating connmsg");
	}
	if (0 != nng_dialer_set_bool(
	        *dialer, NNG_OPT_MQTT_NO_LOCAL_V4, node->no_local_v4)) {
		log_warn("Error in updating MQTT Version");
	}
	nng_mqtt_set_connect_cb(next, hybrid_tcp_connect_cb, bridge_arg);
	nng_mqtt_set_disconnect_cb(next, hybrid_tcp_disconnect_cb, bridge_arg);

	hybrid_install_socket(bridge_arg, next, dialer, client);
	if (node->enable && (rv = nng_dialer_start(*dialer, NNG_FLAG_ALLOC)) != 0) {
		log_error("nng dialer start failed %d", rv);
		nng_mtx_lock(node->mtx);
		bridge_arg->client = NULL;
		nng_mtx_unlock(node->mtx);
		nng_mqtt_client_free(client, true);
		return rv;
	}
	return 0;
error:
	if (next.id != 0) nng_close(next);
	nng_free(dialer, sizeof(*dialer));
	return rv;
}

#if defined(SUPP_QUIC)
// Disconnect message callback function
static void
hybrid_quic_disconnect_cb(nng_pipe p, nng_pipe_ev ev, void *arg)
{
	int reason = 0;
	nng_pipe_get_int(p, NNG_OPT_MQTT_DISCONNECT_REASON, &reason);
	log_warn("quic bridge client disconnected! RC [%d] \n", reason);
	bridge_param *bridge_arg = arg;
	// node->connected is swapped to NULL during REST hot reload
	// (rest_api.c); node->mtx guards that pointer, not the atomic value.
	conf_bridge_node *node = bridge_arg->config;
	if (!nng_atomic_get_bool(bridge_arg->reloading)) {
		nng_mtx_lock(node->mtx);
		nng_atomic_set_bool(node->connected, false);
		nng_mtx_unlock(node->mtx);
	}
	nng_mtx_lock(bridge_arg->switch_mtx);
	nng_cv_wake1(bridge_arg->switch_cv);
	nng_mtx_unlock(bridge_arg->switch_mtx);
}

static void
hybrid_quic_connect_cb(nng_pipe p, nng_pipe_ev ev, void *arg)
{
	bridge_quic_connect_cb(p, ev, arg);
}

static int
hybrid_quic_client(bridge_param *bridge_arg)
{
	int               rv;
	nng_dialer       *dialer = nng_zalloc(sizeof(*dialer));
	conf_bridge_node *node = bridge_arg->config;
	nng_socket        next = NNG_SOCKET_INITIALIZER;
	if (dialer == NULL) return NNG_ENOMEM;

	if (node->proto_ver == MQTT_PROTOCOL_VERSION_v5) {
		if ((rv = nng_mqttv5_quic_client_open(&next)) != 0) {
			log_error("Initializing mqttv5 QUIC client failed %d", rv);
			goto error;
		}
	} else {
		if ((rv = nng_mqtt_quic_client_open(&next)) != 0) {
			log_error("Initializing mqtt quic client failed %d", rv);
			goto error;
		}
	}

	apply_sqlite_config(&next, bridge_arg->conf, node, "mqtt_quic_client");
	nng_socket_set_string(next, NNG_OPT_SOCKNAME, node->name);

	if ((rv = nng_dialer_create(dialer, next, node->address))) {
		log_error("dialer create failed %d", rv);
		goto error;
	}

	nng_mqtt_client *client = nng_mqtt_client_alloc(next, &send_callback, true);
	if (client == NULL) {
		rv = NNG_ENOMEM;
		goto error;
	}

	nng_msg *connmsg   = create_connect_msg(node);
	bridge_arg->connmsg = connmsg;

	nng_atomic_set_bool(bridge_arg->quic_subscribed, false);

	// TCP bridge does not support hot update of connmsg
	nng_dialer_set_ptr(*dialer, NNG_OPT_MQTT_CONNMSG, connmsg);
	nng_socket_set_ptr(next, NNG_OPT_MQTT_CONNMSG, connmsg);
	nng_dialer_set_bool(*dialer, NNG_OPT_MQTT_NO_LOCAL_V4, node->no_local_v4);
	nano_set_quic_config(&next, node, dialer);
	nng_mqtt_set_connect_cb(next, hybrid_quic_connect_cb, bridge_arg);
	nng_mqtt_set_disconnect_cb(next, hybrid_quic_disconnect_cb, bridge_arg);

	hybrid_install_socket(bridge_arg, next, dialer, client);
	if (node->enable && (rv = nng_dialer_start(*dialer, NNG_FLAG_ALLOC)) != 0) {
		log_error("nng dialer start failed %d", rv);
		nng_mtx_lock(node->mtx);
		bridge_arg->client = NULL;
		nng_mtx_unlock(node->mtx);
		nng_mqtt_client_free(client, true);
		return rv;
	}
	return 0;
error:
	if (next.id != 0) nng_close(next);
	nng_free(dialer, sizeof(*dialer));
	return rv;
}

#endif

static int
gen_fallback_url(char *url, char *new) {
	int pos_ip = 0;
	int len_ip = 0;
	for (int i=0; i<strlen(url)-1; ++i)
		if (url[i] == '/' && url[i+1] == '/')
			pos_ip = i+2;
	for (int i=pos_ip; i<strlen(url); ++i) {
		if (url[i] == ':')
			break;
		len_ip ++;
	}
	if (len_ip < 2)
		return -1;
	strncpy(new, "mqtt-tcp://", 11);
	strncpy(new+11, url+pos_ip, len_ip);
	strncpy(new+11+len_ip, ":1883", 5);
	return 0;
}

static void
hybrid_cb(void *arg)
{
	bridge_param *bridge_arg = arg;
	conf_bridge_node *node = bridge_arg->config;

	int rv = nng_mtx_alloc(&bridge_arg->switch_mtx);
	if (rv != 0) {
		NANO_NNG_FATAL("nng_mtx_alloc mem error", rv);
		return;
	}
	rv = nng_cv_alloc(&bridge_arg->switch_cv, bridge_arg->switch_mtx);
	if (rv != 0) {
		NANO_NNG_FATAL("nng_cv_alloc mem error", rv);
		return;
	}
	if ((rv = bridge_aio_init(node, bridge_arg->conf->total_ctx)) != 0)
		NANO_NNG_FATAL("bridge sender allocation", rv);

	cvector_insert(node->hybrid_servers, 0, nng_strdup(node->address));
	char **addrs = node->hybrid_servers;
	int    addrslen = cvector_size(addrs);
	int    idx = -1;
	for (;;) {
		// Get next bridge node
		idx = (idx + 1) % addrslen;
		char *address = nng_strdup(addrs[idx]);
		if (address == NULL) NANO_NNG_FATAL("hybrid bridge address", NNG_ENOMEM);
		nng_mtx_lock(node->mtx);
		nng_strfree(node->address);
		node->address = address;
		nng_mtx_unlock(node->mtx);
		log_warn("!! Bridge has switched to [%d]%s", idx, node->address);

		if (0 == strncmp(node->address, tcp_scheme, strlen(tcp_scheme)) ||
		    0 == strncmp(node->address, tls_scheme, strlen(tls_scheme))) {
			if (0 != hybrid_tcp_client(bridge_arg)) {
				continue;
			}
#if defined(SUPP_QUIC)
		} else if (0 ==
		    strncmp(node->address, quic_scheme, strlen(quic_scheme))) {
			if (0 != hybrid_quic_client(bridge_arg)) {
				continue;
			}
#endif
		} else {
			log_error("Unsupported bridge protocol.");
		}
		nng_mtx_lock(bridge_arg->exec_mtx);
		if (bridge_arg->exec_cv) nng_cv_wake1(bridge_arg->exec_cv);
		nng_mtx_unlock(bridge_arg->exec_mtx);
		nng_mtx_lock(bridge_arg->switch_mtx);
		nng_cv_wait(bridge_arg->switch_cv);
		nng_mtx_unlock(bridge_arg->switch_mtx);
		nng_mtx_lock(node->mtx);
		nng_mqtt_client *client = bridge_arg->client;
		bridge_arg->client = NULL;
		nng_mtx_unlock(node->mtx);
		if (client != NULL) nng_mqtt_client_free(client, true);
	}

	log_warn("Hybrid thread is done");
	nng_cv_free(bridge_arg->switch_cv);
	nng_mtx_free(bridge_arg->switch_mtx);
	bridge_arg->switch_cv = NULL;
	bridge_arg->switch_mtx = NULL;
}

int
hybrid_bridge_client(nng_socket *sock, conf *config, conf_bridge_node *node)
{
	if (node->hybrid_servers == NULL || node->address == NULL) return NNG_EINVAL;
	bridge_param *bridge_arg = NULL;
	if ((bridge_arg = nng_zalloc(sizeof(bridge_param))) == NULL) {
		log_error("memory error in allocating bridge client");
		return NNG_ENOMEM;
	}
	bridge_arg->exec_mtx = NULL;
	bridge_arg->exec_cv  = NULL;
	if (nng_atomic_alloc_bool(&bridge_arg->quic_subscribed) != 0 ||
	    nng_atomic_alloc_bool(&bridge_arg->reloading) != 0) {
		log_error("memory error in allocating bridge status flags");
		nng_atomic_free_bool(bridge_arg->quic_subscribed);
		nng_atomic_free_bool(bridge_arg->reloading);
		nng_free(bridge_arg, sizeof(bridge_param));
		return NNG_ENOMEM;
	}
	nng_atomic_set_bool(bridge_arg->quic_subscribed, false);

	bridge_arg->config = node;
	bridge_arg->sock   = sock;
	bridge_arg->conf   = config;
	bridge_arg->client = NULL;
	if (reload_lock == NULL) {
		nng_mtx_alloc(&reload_lock);
	}

	int rv = nng_mtx_alloc(&bridge_arg->exec_mtx);
	if (rv != 0) {
		NANO_NNG_FATAL("nng_mtx_alloc", rv);
		goto error;
	}
	rv = nng_cv_alloc(&bridge_arg->exec_cv, bridge_arg->exec_mtx);
	if (rv != 0) {
		NANO_NNG_FATAL("nng_cv_alloc", rv);
		goto error;
	}

	// Hold the mutex until the wait begins so the first signal cannot be lost.
	node->bridge_arg = bridge_arg;
	nng_mtx_lock(bridge_arg->exec_mtx);
	rv = nng_thread_create(&hybrid_thr, hybrid_cb, (void *)bridge_arg);
	if (rv != 0) {
		nng_mtx_unlock(bridge_arg->exec_mtx);
		node->bridge_arg = NULL;
		NANO_NNG_FATAL("nng_thread_create", rv);
		goto error;
	}

	nng_cv_wait(bridge_arg->exec_cv);
	nng_cv_free(bridge_arg->exec_cv);
	bridge_arg->exec_cv = NULL;
	nng_mtx_unlock(bridge_arg->exec_mtx);
	return 0;

error:
	if(bridge_arg->exec_cv != NULL) {
		nng_cv_free(bridge_arg->exec_cv);
	}
	if(bridge_arg->exec_mtx != NULL) {
		nng_mtx_free(bridge_arg->exec_mtx);
	}
	if(bridge_arg != NULL) {
		nng_atomic_free_bool(bridge_arg->quic_subscribed);
		nng_atomic_free_bool(bridge_arg->reloading);
		nng_free(bridge_arg, sizeof(bridge_param));
	}

	return rv;
}

#if defined(SUPP_QUIC)

// Connack message callback function
static void
bridge_quic_connect_cb(nng_pipe p, nng_pipe_ev ev, void *arg)
{
	// Connected succeed
	bridge_param *param  = arg;
	conf_bridge_node *node = param->config;
	int           reason = 0;
	char         *addr;
	uint16_t      port;

	nng_mtx_lock(node->mtx);
	if (nng_atomic_get_bool(param->quic_subscribed)) {
		nng_mtx_unlock(node->mtx);
		return;
	}

	// get connect reason
	nng_pipe_get_int(p, NNG_OPT_MQTT_CONNECT_REASON, &reason);
	if (reason != 0) {
		nng_mtx_unlock(node->mtx);
		return;
	}
	nng_atomic_set_bool(node->connected, true);
	addr = nano_pipe_get_local_address(p);
	port = nano_pipe_get_local_port(p);
	// get property for MQTT V5
	// property *prop;
	// nng_pipe_get_ptr(p, NNG_OPT_MQTT_CONNECT_PROPERTY, &prop);
	log_info("Bridge client connected! RC [%d]", reason);
	log_info("Local ip4 address [%s] port [%d]", addr, port);

	if (param->config->sub_count > 0) {
		nng_mqtt_client *client = param->client;
		if (client == NULL) {
			log_info("Orphaned bridge client ignored during connect callback.");
			if (addr)
				free(addr);
			nng_mtx_unlock(node->mtx);
			return;
		}
		for (size_t i = 0; i < param->config->sub_count; i++) {
			nng_mqtt_topic_qos *topic_qos =
			    nng_mqtt_topic_qos_array_create(1);
			nng_mqtt_topic_qos_array_set(topic_qos, 0,
			    param->config->sub_list[i]->remote_topic,
			    param->config->sub_list[i]->qos,
				param->config->sub_list[i]->nolocal? 1:0,
				param->config->sub_list[i]->retain_as_published,
			    param->config->sub_list[i]->retain_handling);
			log_info("Quic bridge client subscribe to "
			         "topic (QoS %d)%s.",
			    param->config->sub_list[i]->qos,
			    param->config->sub_list[i]->remote_topic);

			property *properties = NULL;
			if (param->config->proto_ver ==
			    MQTT_PROTOCOL_VERSION_v5) {
				properties = sub_property(
				    param->config->sub_properties);
			}
			nng_aio_set_timeout(client->send_aio, param->cancel_timeout);
			nng_mqtt_subscribe_async(
			    client, topic_qos, 1, properties);
			nng_mqtt_topic_qos_array_free(topic_qos, 1);
		}
		nng_atomic_set_bool(param->quic_subscribed, true);
	}
	if (param->config->sub_count == 0) {
		log_info("No subscriptions were set.");
	}
	if (addr)
		free(addr);

	bridge_resend_on_connect(node);
	nng_mtx_unlock(node->mtx);
}

// Disconnect message callback function
static void
bridge_quic_disconnect_cb(nng_pipe p, nng_pipe_ev ev, void *arg)
{
	int reason = 0;
	// get connect reason
	nng_pipe_get_int(p, NNG_OPT_MQTT_DISCONNECT_REASON, &reason);
	// property *prop;
	// nng_pipe_get_ptr(p, NNG_OPT_MQTT_DISCONNECT_PROPERTY, &prop);
	log_warn("bridge client disconnected! RC [%d] \n", reason);

	bridge_param *bridge_arg = arg;
	conf_bridge_node *node = bridge_arg->config;
	if (!nng_atomic_get_bool(bridge_arg->reloading)) {
		nng_mtx_lock(node->mtx);
		nng_atomic_set_bool(node->connected, false);
		nng_atomic_set_bool(bridge_arg->quic_subscribed, false);
		nng_mtx_unlock(node->mtx);
	}
	// Free cparam kept
	// void *cparam = nng_msg_get_conn_param(bridge_arg->connmsg);
	// if (cparam != NULL)
	//  conn_param_free(cparam);
	// nng_msg_free(bridge_arg->connmsg);
	// bridge_arg->connmsg = NULL;

}

static int
bridge_quic_reload(nng_socket *sock, conf *config, conf_bridge_node *node, bridge_param *bridge_arg)
{
	int           rv;
	nng_dialer    *dialer = (nng_dialer *) nng_zalloc(sizeof(*dialer));;
	bool          sock_opened = false;

	if (node->proto_ver == MQTT_PROTOCOL_VERSION_v5) {
		if ((rv = nng_mqttv5_quic_client_open(sock)) != 0) {
			log_error("Initializing mqttv5 quic client failed %d", rv);
			goto error;
		}
	} else {
		if ((rv = nng_mqtt_quic_client_open(sock)) != 0) {
			log_error("Initializing mqttv quic client failed %d", rv);
			goto error;
		}
	}
	sock_opened = true;

	apply_sqlite_config(sock, config, node, "mqtt_quic_client");
	nng_socket_set_string(*sock, NNG_OPT_SOCKNAME, node->name);

	if ((rv = nng_dialer_create(dialer, *sock, node->address))) {
		log_error("nng_dialer_create failed %d", rv);
		goto error;
	}
	node->dialer = dialer;

	nng_duration duration = (nng_duration) node->backoff_max * 1000;
	nng_dialer_set(*dialer, NNG_OPT_MQTT_RECONNECT_BACKOFF_MAX, &duration, sizeof(nng_duration));

	bridge_arg->client = nng_mqtt_client_alloc(*sock, &send_callback, true);
	if (bridge_arg->client == NULL) {
		rv = NNG_ENOMEM;
		goto error;
	}
	bridge_arg->cancel_timeout = node->cancel_timeout;

	// create a CONNECT message
	nng_msg *connmsg           = create_connect_msg(node);
	bridge_arg->connmsg        = connmsg;
	bridge_arg->cancel_timeout = node->cancel_timeout;
	nng_atomic_set_bool(bridge_arg->quic_subscribed, false);

	// TCP bridge does not support hot update of connmsg
	if (0 != nng_dialer_set_ptr(*dialer, NNG_OPT_MQTT_CONNMSG, connmsg)) {
		log_warn("Error in updating connmsg");
	}
	if (0 != nng_socket_set_ptr(*sock, NNG_OPT_MQTT_CONNMSG, connmsg)) {
		log_warn("Error in updating connmsg");
	}
	if (0 != nng_dialer_set_bool(*dialer, NNG_OPT_MQTT_NO_LOCAL_V4, node->no_local_v4)) {
		log_warn("Error in updating MQTT Version");
	}
	nano_set_quic_config(sock, node, dialer);
	nng_mqtt_set_connect_cb(*sock, bridge_quic_connect_cb, bridge_arg);
	nng_mqtt_set_disconnect_cb(*sock, bridge_quic_disconnect_cb, bridge_arg);

	if (node->enable) {
		rv = nng_dialer_start(*dialer, NNG_FLAG_NONBLOCK);
		if (rv != 0) {
			log_error("nng dialer start failed %d", rv);
			goto error;
		}
	}

	return 0;

error:
	if (bridge_arg->client != NULL) {
		nng_mqtt_client_free(bridge_arg->client, true);
		bridge_arg->client = NULL;
	}
	if (node->dialer == dialer) {
		nng_dialer_close(*dialer);
		node->dialer = NULL;
	}
	if (dialer != NULL) {
		nng_free(dialer, sizeof(*dialer));
	}
	if (sock_opened) {
		nng_close(*sock);
	}
	return rv;
}

static int
bridge_quic_client(nng_socket *sock, conf *config, conf_bridge_node *node, bridge_param *bridge_arg)
{
	int           rv;
	nng_dialer    *dialer = (nng_dialer *) nng_zalloc(sizeof(*dialer));
	bool          sock_opened = false;
	log_debug("Quic bridge service start.\n");

	if (dialer == NULL) return NNG_ENOMEM;
	if (node->proto_ver == MQTT_PROTOCOL_VERSION_v5) {
		if ((rv = nng_mqttv5_quic_client_open(sock)) != 0) {
			log_error("Initializing mqttv5 quic client failed %d", rv);
			goto error;
		}
	} else {
		if ((rv = nng_mqtt_quic_client_open(sock)) != 0) {
			log_error("Initializing mqtt quic client failed %d", rv);
			goto error;
		}
	}

	sock_opened = true;
	apply_sqlite_config(sock, config, node, "mqtt_quic_client");
	nng_socket_set_string(*sock, NNG_OPT_SOCKNAME, node->name);

	if ((rv = nng_dialer_create(dialer, *sock, node->address))) {
		log_error("nng_dialer_create failed %d", rv);
		goto error;
	}
	node->dialer = dialer;

	nng_duration duration = (nng_duration) node->backoff_max * 1000;
	nng_dialer_set(*dialer, NNG_OPT_MQTT_RECONNECT_BACKOFF_MAX, &duration, sizeof(nng_duration));
	nng_dialer_set_bool(*dialer, NNG_OPT_QUIC_ENABLE_0RTT, true);
	if (node->multi_stream) {
		//better remove the option from dialer
		nng_dialer_set_bool(*dialer, NNG_OPT_QUIC_ENABLE_MULTISTREAM, true);
		nng_socket_set_bool(*sock, NNG_OPT_QUIC_ENABLE_MULTISTREAM, true);
	}
	bridge_arg->client = nng_mqtt_client_alloc(*sock, &send_callback, true);
	if (bridge_arg->client == NULL) {
		rv = NNG_ENOMEM;
		goto error;
	}
	bridge_arg->cancel_timeout = node->cancel_timeout;

	// create a CONNECT message
	nng_msg *connmsg           = create_connect_msg(node);
	bridge_arg->connmsg        = connmsg;
	bridge_arg->cancel_timeout = node->cancel_timeout;

	// QUIC bridge does not support hot update of connmsg as well
	if (0 != nng_dialer_set_ptr(*dialer, NNG_OPT_MQTT_CONNMSG, connmsg)) {
		log_warn("Error in updating connmsg");
	}
	if (0 != nng_dialer_set_bool(*dialer, NNG_OPT_MQTT_NO_LOCAL_V4, node->no_local_v4)) {
		log_warn("Error in updating MQTT Version");
	}
	if (0 != nng_socket_set_ptr(*sock, NNG_OPT_MQTT_CONNMSG, connmsg)) {
		log_warn("Error in updating connmsg");
	}
	nano_set_quic_config(sock, node, dialer);
	nng_mqtt_set_connect_cb(*sock, bridge_quic_connect_cb, bridge_arg);
	nng_mqtt_set_disconnect_cb(*sock, bridge_quic_disconnect_cb, bridge_arg);

	if (node->enable) {
		rv = nng_dialer_start(*dialer, NNG_FLAG_NONBLOCK);
		if (rv != 0) {
			log_error("nng dialer start failed %d", rv);
			goto error;
		}
	}
	return 0;
error:
	if (bridge_arg->client != NULL) {
		nng_mqtt_client_free(bridge_arg->client, true);
		bridge_arg->client = NULL;
	}
	if (node->dialer == dialer) {
		nng_dialer_close(*dialer);
		node->dialer = NULL;
	}
	if (dialer != NULL) {
		nng_free(dialer, sizeof(*dialer));
	}
	if (sock_opened) {
		nng_close(*sock);
	}
	return rv;
}
#endif

// Connack message callback function
static void
bridge_tcp_connect_cb(nng_pipe p, nng_pipe_ev ev, void *arg)
{
	// Connected succeed
	bridge_param *param  = arg;
	conf_bridge_node *node = param->config;
	int           reason = 0;

	nng_mtx_lock(node->mtx);
	// get connect reason
	nng_pipe_get_int(p, NNG_OPT_MQTT_CONNECT_REASON, &reason);
	if (reason != 0) {
		nng_mtx_unlock(node->mtx);
		return;
	}
	nng_atomic_set_bool(param->config->connected, true);
	// get property for MQTT V5
	// property *prop;
	// nng_pipe_get_ptr(p, NNG_OPT_MQTT_CONNECT_PROPERTY, &prop);
	log_info("Bridge [%s] connected! RC [%d]", param->config->address, reason);

	/* MQTT SUBSCRIBE */
	if (param->config->sub_count > 0) {
		nng_mqtt_client *client = param->client;
		if (client == NULL) {
			log_info("Orphaned bridge client ignored during connect callback.");
			nng_mtx_unlock(node->mtx);
			return;
		}
		nng_mqtt_topic_qos *topic_qos =
		    nng_mqtt_topic_qos_array_create(param->config->sub_count);
		for (size_t i = 0; i < param->config->sub_count; i++) {
			nng_mqtt_topic_qos_array_set(topic_qos, i,
			    param->config->sub_list[i]->remote_topic,
			    param->config->sub_list[i]->qos,
				param->config->sub_list[i]->nolocal? 1:0,
			    param->config->sub_list[i]->retain_as_published,
			    param->config->sub_list[i]->retain_handling);
			log_info("Bridge client subscribed topic %s (qos %d rap %d rh %d).",
			    param->config->sub_list[i]->remote_topic,
			    param->config->sub_list[i]->qos,
				param->config->sub_list[i]->retain_as_published,
				param->config->sub_list[i]->retain_handling);
		}
		// Property
		property *properties = NULL;
		if (param->config->proto_ver == MQTT_PROTOCOL_VERSION_v5) {
			properties =
			    sub_property(param->config->sub_properties);
		}
		nng_aio_set_timeout(client->send_aio, param->cancel_timeout);
		nng_mqtt_subscribe_async(
		    client, topic_qos, param->config->sub_count, properties);
		nng_mqtt_topic_qos_array_free(
		    topic_qos, param->config->sub_count);
	}
	if (param->config->sub_count == 0) {
		log_info("No subscriptions were set.");
	}

	bridge_resend_on_connect(node);
	nng_mtx_unlock(node->mtx);
}

// Disconnect message callback function
static void
bridge_tcp_disconnect_cb(nng_pipe p, nng_pipe_ev ev, void *arg)
{
	int reason = 0;
	// get disconnect reason
	nng_pipe_get_int(p, NNG_OPT_MQTT_DISCONNECT_REASON, &reason);
	// property *prop;
	// nng_pipe_get_ptr(p, NNG_OPT_MQTT_DISCONNECT_PROPERTY, &prop);
	log_warn("bridge client disconnected! RC [%d] \n", reason);

	bridge_param *bridge_arg = arg;
	conf_bridge_node *node = bridge_arg->config;
	// The atomic value is lock-free; the mutex guards the connected pointer,
	// which REST hot reload swaps to NULL across conf_bridge_node_destroy.
	// Ignore notifications from the retiring connection during replacement.
	if (!nng_atomic_get_bool(bridge_arg->reloading)) {
		nng_mtx_lock(node->mtx);
		nng_atomic_set_bool(node->connected, false);
		nng_mtx_unlock(node->mtx);
	}
	// Free cparam kept
	// void *cparam = nng_msg_get_conn_param(bridge_arg->connmsg);
	// if (cparam != NULL)
	//  conn_param_free(cparam);
	// nng_msg_free(bridge_arg->connmsg);
	// bridge_arg->connmsg = NULL;
}


static int
bridge_tcp_reload(nng_socket *sock, conf *config, conf_bridge_node *node, bridge_param *bridge_arg)
{
	int           rv;
	nng_dialer    *dialer = (nng_dialer *) nng_zalloc(sizeof(*dialer));
	bool          sock_opened = false;

	if (node->proto_ver == MQTT_PROTOCOL_VERSION_v5) {
		if ((rv = nng_mqttv5_client_open(sock)) != 0) {
			log_error(" nng_mqttv5_client_open failed %d", rv);
			goto error;
		}
	} else {
		if ((rv = nng_mqtt_client_open(sock)) != 0) {
			log_error(" nng_mqtt_client_open failed %d", rv);
			goto error;
		}
	}
	sock_opened = true;

	apply_sqlite_config(sock, config, node, "mqtt_client");
	nng_socket_set_string(*sock, NNG_OPT_SOCKNAME, node->name);

	if ((rv = nng_dialer_create(dialer, *sock, node->address))) {
		log_error("nng_dialer_create failed %d", rv);
		goto error;
	}
	node->dialer = dialer;

	nng_duration duration = (nng_duration) node->backoff_max * 1000;
	nng_dialer_set(*dialer, NNG_OPT_MQTT_RECONNECT_BACKOFF_MAX, &duration, sizeof(nng_duration));

	// Set TCP options as well
	if (node->tcp.enable) {
		// set bridge dialer tcp options
		bool nodelay   = node->tcp.nodelay == 1 ? true : false;
		bool keepalive = node->tcp.keepalive == 1 ? true : false;
		nng_dialer_set(
		    *dialer, NNG_OPT_TCP_NODELAY, &nodelay, sizeof(bool));
		nng_dialer_set(
		    *dialer, NNG_OPT_TCP_KEEPALIVE, &keepalive, sizeof(bool));
		if (node->tcp.bind_interface)
			nng_dialer_set_string(*dialer,
			    NNG_OPT_TCP_BINDTODEVICE, node->tcp.bind_interface);
		if (node->tcp.keepalive == 1) {
			nng_dialer_set(*dialer, NNG_OPT_TCP_QUICKACK,
			    &(node->tcp.quickack), sizeof(int));
			nng_dialer_set(*dialer, NNG_OPT_TCP_KEEPIDLE,
			    &(node->tcp.keepidle), sizeof(int));
			nng_dialer_set(*dialer, NNG_OPT_TCP_KEEPINTVL,
			    &(node->tcp.keepintvl), sizeof(int));
			nng_dialer_set(*dialer, NNG_OPT_TCP_KEEPCNT,
			    &(node->tcp.keepcnt), sizeof(int));
			nng_dialer_set(*dialer, NNG_OPT_TCP_SENDTIMEO,
			    &(node->tcp.sendtimeo), sizeof(int));
			nng_dialer_set(*dialer, NNG_OPT_TCP_RECVTIMEO,
			    &(node->tcp.recvtimeo), sizeof(int));
		}
	}

#ifdef NNG_SUPP_TLS
	if (node->tls.enable) {
		if ((rv = init_dialer_tls(*dialer, node->tls.ca,
		         node->tls.cert, node->tls.key, node->tls.key_password,
		         node->tls.sni, node->tls.verify_peer)) != 0) {
			log_error("init_dialer_tls failed %d", rv);
			goto error;
		}
	}
#endif

	bridge_arg->client = nng_mqtt_client_alloc(*sock, &send_callback, true);
	if (bridge_arg->client == NULL) {
		rv = NNG_ENOMEM;
		goto error;
	}
	bridge_arg->cancel_timeout = node->cancel_timeout;

	// create a CONNECT message
	nng_msg *connmsg           = create_connect_msg(node);
	bridge_arg->connmsg        = connmsg;
	bridge_arg->cancel_timeout = node->cancel_timeout;
	// TCP bridge does not support hot update of connmsg
	if (0 != nng_dialer_set_ptr(*dialer, NNG_OPT_MQTT_CONNMSG, connmsg)) {
		log_warn("Error in updating connmsg");
	}
	if (0 != nng_dialer_set_bool(*dialer, NNG_OPT_MQTT_NO_LOCAL_V4, node->no_local_v4)) {
		log_warn("Error in updating MQTT Version");
	}
	if (0 != nng_socket_set_ptr(*sock, NNG_OPT_MQTT_CONNMSG, connmsg)) {
		log_warn("Error in updating connmsg");
	}
	nng_duration retry = node->resend_interval;
	nng_socket_set_ms(*sock, NNG_OPT_MQTT_RETRY_INTERVAL, retry);
	nng_time retry_wait = node->resend_wait;
	nng_socket_set_uint64(*sock, NNG_OPT_MQTT_RETRY_WAIT_TIME, retry_wait);
	nng_mqtt_set_connect_cb(*sock, bridge_tcp_connect_cb, bridge_arg);
	nng_mqtt_set_disconnect_cb(*sock, bridge_tcp_disconnect_cb, bridge_arg);

	if (node->enable) {
		rv = nng_dialer_start(*dialer, NNG_FLAG_NONBLOCK);
		if (rv != 0) {
			log_warn("nng_dialer_start %d %s", rv, node->clientid);
			goto error;
		}
	}
	return 0;
error:
	if (bridge_arg->client != NULL) {
		nng_mqtt_client_free(bridge_arg->client, true);
		bridge_arg->client = NULL;
	}
	if (node->dialer == dialer) {
		nng_dialer_close(*dialer);
		node->dialer = NULL;
	}
	if (dialer) {
		nng_free(dialer, sizeof(*dialer));
	}
	if (sock_opened) {
		nng_close(*sock);
	}
	return rv;
}


static int
bridge_tcp_client(nng_socket *sock, conf *config, conf_bridge_node *node, bridge_param *bridge_arg)
{
	int           rv;
	nng_dialer    *dialer = (nng_dialer *) nng_zalloc(sizeof(*dialer));
	bool          sock_opened = false;

	if (dialer == NULL) return NNG_ENOMEM;
	if (node->proto_ver == MQTT_PROTOCOL_VERSION_v5) {
		if ((rv = nng_mqttv5_client_open(sock)) != 0) {
			log_error("nng_mqttv5_client_open failed %d", rv);
			goto error;
		}
	} else {
		if ((rv = nng_mqtt_client_open(sock)) != 0) {
			log_error("nng_mqtt_client_open failed %d", rv);
			goto error;
		}
	}
	sock_opened = true;

	apply_sqlite_config(sock, config, node, "mqtt_client");
	nng_socket_set_string(*sock, NNG_OPT_SOCKNAME, node->name);

	if ((rv = nng_dialer_create(dialer, *sock, node->address))) {
		log_error("nng_dialer_create failed %d", rv);
		goto error;
	}
	node->dialer = dialer;

	nng_duration duration = (nng_duration) node->backoff_max * 1000;
	nng_dialer_set(*dialer, NNG_OPT_MQTT_RECONNECT_BACKOFF_MAX, &duration, sizeof(nng_duration));

	if (node->tcp.enable) {
		// set bridge dialer tcp options
		bool nodelay   = node->tcp.nodelay == 1 ? true : false;
		bool keepalive = node->tcp.keepalive == 1 ? true : false;
		nng_dialer_set(
		    *dialer, NNG_OPT_TCP_NODELAY, &nodelay, sizeof(bool));
		nng_dialer_set(
		    *dialer, NNG_OPT_TCP_KEEPALIVE, &keepalive, sizeof(bool));
		if (node->tcp.bind_interface)
			nng_dialer_set_string(*dialer,
			    NNG_OPT_TCP_BINDTODEVICE, node->tcp.bind_interface);
		if (node->tcp.keepalive == 1) {
			nng_dialer_set(*dialer, NNG_OPT_TCP_QUICKACK,
			    &(node->tcp.quickack), sizeof(int));
			nng_dialer_set(*dialer, NNG_OPT_TCP_KEEPIDLE,
			    &(node->tcp.keepidle), sizeof(int));
			nng_dialer_set(*dialer, NNG_OPT_TCP_KEEPINTVL,
			    &(node->tcp.keepintvl), sizeof(int));
			nng_dialer_set(*dialer, NNG_OPT_TCP_KEEPCNT,
			    &(node->tcp.keepcnt), sizeof(int));
			nng_dialer_set(*dialer, NNG_OPT_TCP_SENDTIMEO,
			    &(node->tcp.sendtimeo), sizeof(int));
			nng_dialer_set(*dialer, NNG_OPT_TCP_RECVTIMEO,
			    &(node->tcp.recvtimeo), sizeof(int));
		}
	}

#ifdef NNG_SUPP_TLS
	if (node->tls.enable) {
		if ((rv = init_dialer_tls(*dialer, node->tls.ca,
		         node->tls.cert, node->tls.key, node->tls.key_password,
		         node->tls.sni, node->tls.verify_peer)) != 0) {
			log_error("init_dialer_tls failed %d", rv);
			goto error;
		}
	}
#endif

	bridge_arg->client = nng_mqtt_client_alloc(*sock, &send_callback, true);
	if (bridge_arg->client == NULL) {
		rv = NNG_ENOMEM;
		goto error;
	}
	// set retry interval
	nng_duration retry = node->resend_interval;
	nng_socket_set_ms(*sock, NNG_OPT_MQTT_RETRY_INTERVAL, retry);
	nng_time retry_wait = node->resend_wait;
	nng_socket_set_uint64(*sock, NNG_OPT_MQTT_RETRY_WAIT_TIME, retry_wait);
	// create a CONNECT message
	nng_msg *connmsg = create_connect_msg(node);
	bridge_arg->connmsg = connmsg;
	bridge_arg->cancel_timeout = node->cancel_timeout;

	// TCP bridge does not support hot update of connmsg
	if (0 != nng_dialer_set_ptr(*dialer, NNG_OPT_MQTT_CONNMSG, connmsg)) {
		log_warn("Error in updating connmsg");
	}
	if (0 != nng_dialer_set_bool(*dialer, NNG_OPT_MQTT_NO_LOCAL_V4, node->no_local_v4)) {
		log_warn("Error in updating MQTT Version");
	}
	if (0 != nng_socket_set_ptr(*sock, NNG_OPT_MQTT_CONNMSG, connmsg)) {
		log_warn("Error in updating connmsg");
	}
	nng_mqtt_set_connect_cb(*sock, bridge_tcp_connect_cb, bridge_arg);
	nng_mqtt_set_disconnect_cb(*sock, bridge_tcp_disconnect_cb, bridge_arg);


	if (node->enable) {
		rv = nng_dialer_start(*dialer, NNG_FLAG_NONBLOCK);
		if (rv != 0) {
			log_error("nng dialer start failed %d", rv);
			goto error;
		}
	}
	return 0;
error:
	if (bridge_arg->client != NULL) {
		nng_mqtt_client_free(bridge_arg->client, true);
		bridge_arg->client = NULL;
	}
	if (node->dialer == dialer) {
		nng_dialer_close(*dialer);
		node->dialer = NULL;
	}
	if (dialer) {
		nng_free(dialer, sizeof(*dialer));
	}
	if (sock_opened) {
		nng_close(*sock);
	}
	return rv;
}

// Call with node->mtx held. SQLite can accept sends while disconnected.
static bool
bridge_can_send(conf_bridge_node *node)
{
#if defined(NNG_SUPP_SQLITE)
	if (node->sqlite.enable)
		return true;
#endif
	return nng_atomic_get_bool(node->connected);
}

// Only a resend completion may release the shared AIO. A normal worker
// completion can start draining a queue, but cannot interrupt a resend.
static void
bridge_resend_next_locked(conf_bridge_node *node)
{
	nng_msg *msg;
	if (node->busy || node->ctx_msgs == NULL || !bridge_can_send(node) ||
	    nng_lmq_get(node->ctx_msgs, &msg) != 0)
		return;
	node->busy = true;
	nng_aio_set_msg(node->resend_aio, msg);
	nng_aio_set_timeout(node->resend_aio, node->cancel_timeout);
	nng_send_aio(*(nng_socket *) node->sock, node->resend_aio);
}

void
bridge_send_cb(void *arg)
{
	conf_bridge_node *node = arg;
	nng_mtx_lock(node->mtx);
	bridge_param *param = node->bridge_arg;
	if (param->pending_sends > 0) param->pending_sends--;
	bridge_resend_next_locked(node);
	nng_mtx_unlock(node->mtx);
}

static void
bridge_resend_cb(void *arg)
{
	conf_bridge_node *node = arg;
	nng_mtx_lock(node->mtx);
	node->busy = false;
	bridge_resend_next_locked(node);
	nng_mtx_unlock(node->mtx);
}

// let bridge client sub to topics according to config file
int
bridge_client(nng_socket *sock, conf *config, conf_bridge_node *node)
{
	int rv;

	bridge_param *bridge_arg;
	bridge_arg = (bridge_param *) nng_zalloc(sizeof(bridge_param));
	if (bridge_arg == NULL) {
		log_error("memory error in allocating bridge client");
		return NNG_ENOMEM;
	}
	if (nng_atomic_alloc_bool(&bridge_arg->quic_subscribed) != 0 ||
	    nng_atomic_alloc_bool(&bridge_arg->reloading) != 0) {
		log_error("memory error in allocating bridge status flags");
		nng_atomic_free_bool(bridge_arg->quic_subscribed);
		nng_atomic_free_bool(bridge_arg->reloading);
		nng_free(bridge_arg, sizeof(bridge_param));
		return NNG_ENOMEM;
	}
	bridge_arg->config = node;
	bridge_arg->sock   = sock;
	bridge_arg->conf   = config;
	nng_atomic_set_bool(bridge_arg->quic_subscribed, false);
	if (node->address == NULL) {
		log_error("invalid bridging config! node address is null!");
		nng_atomic_free_bool(bridge_arg->quic_subscribed);
		nng_atomic_free_bool(bridge_arg->reloading);
		nng_free(bridge_arg, sizeof(bridge_param));
		return -1;
	}
	if (reload_lock == NULL) {
		nng_mtx_alloc(&reload_lock);
	}
	if ((rv = bridge_aio_init(node, config->total_ctx)) != 0) {
		nng_atomic_free_bool(bridge_arg->quic_subscribed);
		nng_atomic_free_bool(bridge_arg->reloading);
		nng_free(bridge_arg, sizeof(bridge_param));
		return rv;
	}
	node->sock = (void *) sock;
	node->bridge_arg = (void *) bridge_arg;

	if (0 == strncmp(node->address, tcp_scheme, strlen(tcp_scheme)) ||
	    0 == strncmp(node->address, tls_scheme, strlen(tls_scheme))) {
		rv = bridge_tcp_client(sock, config, node, bridge_arg);
#if defined(SUPP_QUIC)
	} else if (0 == strncmp(node->address, quic_scheme, strlen(quic_scheme))) {
		rv = bridge_quic_client(sock, config, node, bridge_arg);
#endif
	} else {
		log_error("Unsupported bridge protocol.\n");
		rv = NNG_EINVAL;
	}
	if (rv != 0) {
		nng_atomic_free_bool(bridge_arg->quic_subscribed);
		nng_atomic_free_bool(bridge_arg->reloading);
		bridge_aio_fini(node);
		nng_free(bridge_arg, sizeof(bridge_param));
		node->bridge_arg = NULL;
		node->sock = NULL;
		return rv;
	}

	log_debug("bridge sender slots %zu", node->bridge_aio_count);
	return 0;
}

int
bridge_subscribe(nng_socket *sock, conf_bridge_node *node,
        nng_mqtt_topic_qos *topic_qos, size_t sub_count, property *properties)
{
	int rv = 0;
	nng_msg *msg = NULL;
	uint8_t *rc = NULL;
	uint32_t rcsz;
	nng_socket send_sock;
	bridge_param *bridge_arg;

	(void) sock;

	if (sub_count < 1)
		return -1;

	for (size_t i = 0; i < sub_count; i++) {
		log_info("Bridge client subscribed topic %.*s (qos %d).",
		    topic_qos[i].topic.length, topic_qos[i].topic.buf, topic_qos[i].qos);
	}
	nng_mtx_lock(reload_lock);
	bridge_arg = (bridge_param *)node->bridge_arg;
	if (bridge_arg == NULL || bridge_arg->client == NULL ||
	    bridge_arg->client->send_aio == NULL || bridge_arg->sock == NULL) {
		nng_mtx_unlock(reload_lock);
		return NNG_EINVAL;
	}
	send_sock = *bridge_arg->sock;
	if (nng_aio_busy(bridge_arg->client->send_aio)) {
		nng_mtx_unlock(reload_lock);
		return NNG_EBUSY;
	}
	// create a SUBSCRIBE message
	nng_msg *submsg;
	if (nng_mqtt_msg_alloc(&submsg, 0) != 0) {
		nng_mtx_unlock(reload_lock);
		return NNG_ENOMEM;
	}
	nng_mqtt_msg_set_packet_type(submsg, NNG_MQTT_SUBSCRIBE);
	nng_mqtt_msg_set_subscribe_topics(submsg, topic_qos, sub_count);
	if (properties)
		nng_mqtt_msg_set_subscribe_property(submsg, properties);

	// Send message
	nng_aio *aio;
	if ((rv = nng_aio_alloc(&aio, NULL, NULL)) != 0) {
		nng_msg_free(submsg);
		nng_mtx_unlock(reload_lock);
		return rv;
	}
	nng_aio_set_msg(aio, submsg);
	nng_aio_set_timeout(aio, 5000);
	nng_send_aio(send_sock, aio);
	nng_mtx_unlock(reload_lock);

	// Hold to get suback without blocking bridge reload.
	nng_aio_wait(aio);

	rv = nng_aio_result(aio);
	if (rv != 0 || (msg = nng_aio_get_msg(aio)) == NULL) {
		// Connection lost
		log_warn("Can't get suback: %s (%d). Maybe connection of bridge was closed.",
		    nng_strerror(rv), rv);
		rv = -3;
		goto done;
	}

	if (nng_mqtt_msg_get_packet_type(msg) != NNG_MQTT_SUBACK) {
		log_warn("Unknown error in handle bridge subscribe");
		goto done;
	}
	rc = nng_mqtt_msg_get_suback_return_codes(msg, &rcsz);
	for (int i=0; i<rcsz; ++i) {
		log_info("SUBACK reason code %d", rc[i]);
		if (rc[i] == 0x80)
			rv = -2;
	}

done:
	nng_aio_free(aio);
	if (msg)
		nng_msg_free(msg);

	return rv;
}

int
bridge_unsubscribe(nng_socket *sock, conf_bridge_node *node,
        nng_mqtt_topic *topics, size_t unsub_count, property *properties)
{
	int rv = 0;
	nng_msg *msg = NULL;
	uint8_t *rc = NULL;
	uint32_t rcsz;
	nng_socket send_sock;
	bridge_param *bridge_arg;

	(void) sock;

	if (unsub_count < 1)
		return -1;

	for (size_t i = 0; i < unsub_count; i++) {
		log_info("Bridge client unsubscribed topic %.*s.",
		    topics[i].length, topics[i].buf);
	}
	nng_mtx_lock(reload_lock);
	bridge_arg = (bridge_param *)node->bridge_arg;
	if (bridge_arg == NULL || bridge_arg->client == NULL ||
	    bridge_arg->client->send_aio == NULL || bridge_arg->sock == NULL) {
		nng_mtx_unlock(reload_lock);
		return NNG_EINVAL;
	}
	send_sock = *bridge_arg->sock;
	if (nng_aio_busy(bridge_arg->client->send_aio)) {
		nng_mtx_unlock(reload_lock);
		return NNG_EBUSY;
	}
	// create a UNSUBSCRIBE message
	nng_msg *unsubmsg;
	if (nng_mqtt_msg_alloc(&unsubmsg, 0) != 0) {
		nng_mtx_unlock(reload_lock);
		return NNG_ENOMEM;
	}
	nng_mqtt_msg_set_packet_type(unsubmsg, NNG_MQTT_UNSUBSCRIBE);
	nng_mqtt_msg_set_unsubscribe_topics(unsubmsg, topics, unsub_count);
	if (properties)
		nng_mqtt_msg_set_unsubscribe_property(unsubmsg, properties);

	// Send message
	nng_aio *aio;
	if ((rv = nng_aio_alloc(&aio, NULL, NULL)) != 0) {
		nng_msg_free(unsubmsg);
		nng_mtx_unlock(reload_lock);
		return rv;
	}
	nng_aio_set_msg(aio, unsubmsg);
	nng_aio_set_timeout(aio, 5000);
	nng_send_aio(send_sock, aio);
	nng_mtx_unlock(reload_lock);

	// Hold to get unsuback without blocking bridge reload.
	nng_aio_wait(aio);

	rv = nng_aio_result(aio);
	if (rv != 0 || (msg = nng_aio_get_msg(aio)) == NULL) {
		// Connection lost
		log_warn("Can't get unsuback: %s (%d). Maybe connection of bridge was closed.",
		    nng_strerror(rv), rv);
		rv = -3;
		goto done;
	}

	if (nng_mqtt_msg_get_packet_type(msg) != NNG_MQTT_UNSUBACK) {
		log_warn("Unknown error in handle bridge unsubscribe");
		goto done;
	}
	rc = nng_mqtt_msg_get_unsuback_return_codes(msg, &rcsz);
	for (int i=0; i<rcsz; ++i) {
		log_info("SUBACK reason code %d", rc[i]);
		if (rc[i] == 0x80)
			rv = -2;
	}

done:
	nng_aio_free(aio);
	if (msg)
		nng_msg_free(msg);

	return rv;
}

// On success the caller owns the old socket and client and closes them
// after releasing any lock that their completion callbacks acquire.
int
bridge_replace_socket(conf *config, conf_bridge_node *node,
    nng_socket *retired_sock, nng_mqtt_client **retired_client)
{
	int rv = 0;
	if (node->address == NULL)
		return -1;

	if (0 == strncmp(node->address, tcp_scheme, strlen(tcp_scheme)) ||
	    0 == strncmp(node->address, tls_scheme, strlen(tls_scheme))) {
#if defined(SUPP_QUIC)
	} else if (0 ==
	    strncmp(node->address, quic_scheme, strlen(quic_scheme))) {
		log_info("Hot update quic bridge is an experimental function so far.");
#endif
	} else {
		log_error("Unsupported bridge protocol.\n");
		return -2;
	}
#if defined(SUPP_QUIC)
	if (node->hybrid == true) {
		log_error("Not allow to reload if hybrid is turned on.");
		return -3;
	}
#endif

	nng_socket *tsock;
	nng_socket *new = (nng_socket *) nng_alloc(sizeof(nng_socket));
	if (new == NULL) {
		return -1;
	}

	bridge_param    *bridge_arg = (bridge_param *) node->bridge_arg;
	nng_mqtt_client *old_client = bridge_arg->client;
	tsock                       = bridge_arg->sock;

	nng_mtx_lock(reload_lock);
	bool _enable = node->enable;
	node->enable = false;
	bridge_arg->client = NULL;

	// socket reuse and open a new mqtt connection
	if (0 == strncmp(node->address, tcp_scheme, strlen(tcp_scheme)) ||
	    0 == strncmp(node->address, tls_scheme, strlen(tls_scheme))) {
		rv = bridge_tcp_reload(new, config, node, bridge_arg);
#if defined(SUPP_QUIC)
	} else if (0 ==
	    strncmp(node->address, quic_scheme, strlen(quic_scheme))) {
		rv = bridge_quic_reload(new, config, node, bridge_arg);
#endif
	} else {
		log_error("Unsupported bridge protocol.\n");
		bridge_arg->client = old_client;
		node->enable       = _enable;
		nng_mtx_unlock(reload_lock);
		nng_free(new, sizeof(nng_socket));
		return -1;
	}
	if (rv != 0) {
		log_error("Bridge reload failed on initialization: %d", rv);
		bridge_arg->client = old_client;
		node->enable       = _enable;
		nng_mtx_unlock(reload_lock);
		nng_free(new, sizeof(nng_socket));
		return rv;
	}
	nng_sock_replace(*tsock, *new);
	node->sock       = new;
	node->enable     = _enable;
	bridge_arg->sock = new;
	*retired_sock    = *tsock;
	*retired_client  = old_client;
	nng_free(tsock, sizeof(*tsock));
	nng_mtx_unlock(reload_lock);
	return 0;
}

int
bridge_reload(nng_socket *sock, conf *config, conf_bridge_node *node)
{
	nng_socket       retired_sock;
	nng_mqtt_client *retired_client;
	int              rv;
	(void) sock;
	if ((rv = bridge_replace_socket(
	         config, node, &retired_sock, &retired_client)) != 0) {
		return rv;
	}
	nng_close(retired_sock);
	if (retired_client != NULL) {
		nng_mqtt_client_free(retired_client, true);
	}
	return 0;
}

// for transparent bridging only, deal with sub/unsub
bool
bridge_sub_handler(nano_work *work)
{
	nng_mqtt_topic_qos *topic_qos;
	topic_node 		   *tnode;

	if (work->flag  == CMD_SUBSCRIBE) {
		tnode = work->sub_pkt->node;
	} else if (work->flag == CMD_UNSUBSCRIBE) {
		tnode = work->unsub_pkt->node;
	} else {
		return false;
	}

	while (tnode != NULL) {
		// filters rejected locally must not reach the remote broker
		if (work->flag == CMD_SUBSCRIBE &&
		    tnode->reason_code >= UNSPECIFIED_ERROR) {
			tnode = tnode->next;
			continue;
		}
		// keep no_local to 1, we dont want looping msg
		nng_mqtt_topic topic[] = {
			{
			    .buf    = (uint8_t *) tnode->topic.body,
			    .length = tnode->topic.len,
			},
		};
		nng_mqtt_topic_qos subscriptions[] = {
			{ .qos               = tnode->qos,
			    .rap             = tnode->rap,
			    .nolocal         = 1,
			    .retain_handling = tnode->retain_handling
			},
		};
		subscriptions->topic = topic[0];

		for (size_t t = 0; t < work->config->bridge.count; t++) {
			conf_bridge_node *node = work->config->bridge.nodes[t];
			bridge_param *param = node->bridge_arg;
			nng_mtx_lock(node->mtx);
			// Reload can temporarily detach the MQTT client.
			if (!node->enable || !node->transparent || param == NULL ||
			    param->client == NULL) {
				nng_mtx_unlock(node->mtx);
				continue;
			}
			// TODO enhance performance, reuse same Subscribe msg
			// TODO carry the property as well
			if (work->flag  == CMD_SUBSCRIBE)
				nng_mqtt_subscribe_async(param->client, subscriptions, 1, NULL);
			else if (work->flag  == CMD_UNSUBSCRIBE)
				nng_mqtt_unsubscribe_async(param->client, topic, 1, NULL);
			nng_mtx_unlock(node->mtx);
		}
		tnode = tnode->next;
	}

	return true;
}

void
bridge_pub_handler(nano_work *work)
{
	size_t    index = work->work_id;

	// Skip $SYS topics
	if ((work->pub_packet->var_header.publish.topic_name.len > strlen("$SYS")) &&
	    strncmp(work->pub_packet->var_header.publish.topic_name.body, "$SYS", strlen("$SYS")) == 0) {
		return;
	}

	for (size_t t = 0; t < work->config->bridge.count; t++) {
		conf_bridge_node *node = work->config->bridge.nodes[t];
		nng_mtx_lock(node->mtx);
		if (!node->enable) {
			nng_mtx_unlock(node->mtx);
			continue;
		}
		bridge_param *param = node->bridge_arg;
		if (node->bridge_aio == NULL || index >= node->bridge_aio_count ||
		    node->bridge_aio[index] == NULL || param == NULL) {
			log_error("bridge work index %zu outside sender capacity %zu",
			    index, node->bridge_aio_count);
			nng_mtx_unlock(node->mtx);
			continue;
		}

		for (size_t i = 0; i < node->forwards_count; i++) {
			topics *topic_map = node->forwards_list[i];

			const char *local_topic = topic_map->local_topic;
			mqtt_string *pub_topic = &work->pub_packet->var_header.publish.topic_name;

			if (!topic_filter(local_topic, pub_topic->body)) {
				continue;
			}

			work->state = SEND;

			// Keep the original topic borrowed unless a mapping replaces it.
			char *mapped = NULL;
			char *topic = pub_topic->body;
			if (topic_map->remote_topic_len != 0) {
				mapped = generate_repub_topic(topic_map, topic, false);
				if (mapped == NULL) continue;
				topic = mapped;
			}
			if (topic_map->prefix != NULL || topic_map->suffix != NULL) {
				size_t len = strlen(topic);
				size_t pre = topic_map->prefix ? topic_map->prefix_len : 0;
				size_t post = topic_map->suffix ? topic_map->suffix_len : 0;
				if (len > UINT16_MAX || pre > UINT16_MAX - len ||
				    post > UINT16_MAX - len - pre) {
					nng_strfree(mapped);
					continue;
				}
				char *full = nng_alloc(pre + len + post + 1);
				if (full == NULL) {
					nng_strfree(mapped);
					continue;
				}
				if (pre) memcpy(full, topic_map->prefix, pre);
				memcpy(full + pre, topic, len);
				if (post) memcpy(full + pre + len, topic_map->suffix, post);
				full[pre + len + post] = '\0';
				nng_strfree(mapped);
				topic = mapped = full;
			}

			property *node_props = NULL;
			property *props = work->pub_packet->var_header.publish.properties;
			if (work->proto_ver == MQTT_PROTOCOL_VERSION_v5 &&
			    node->proto_ver == MQTT_PROTOCOL_VERSION_v5 && props != NULL &&
			    mqtt_property_dup(&node_props, props) != 0) {
				nng_strfree(mapped);
				continue;
			}
			uint8_t retain = (topic_map->retain == NO_RETAIN)
			                 ? work->pub_packet->fixed_header.retain
			                 : topic_map->retain;
			uint8_t qos    = (topic_map->qos == NO_QOS)
			                 ? work->pub_packet->fixed_header.qos
			                 : topic_map->qos;

			// The first send on the bridge link always has DUP=0.
			// bridge_publish_msg takes ownership of node_props.
			nng_msg *bridge_msg = bridge_publish_msg(
			    topic,
			    work->pub_packet->payload.data,
			    work->pub_packet->payload.len,
			    false, qos, retain, node_props);

			nng_strfree(mapped);
			if (bridge_msg == NULL) continue;

			int encode_rv = node->proto_ver == MQTT_PROTOCOL_VERSION_v5 ?
			    nng_mqttv5_msg_encode(bridge_msg) : nng_mqtt_msg_encode(bridge_msg);
			if (encode_rv != 0) {
				nng_msg_free(bridge_msg);
				continue;
			}

			nng_socket *socket = node->sock;
			if (nng_aio_busy(node->bridge_aio[index]) ||
			    !bridge_can_send(node)) {
				if (qos == 0) {
					nng_msg_free(bridge_msg);
					log_warn(
						"bridging to %s aio busy! "
						"msg lost! Ctx: %d drop qos 0 msg",
						node->address, work->ctx.id);
				} else if (node->ctx_msgs != NULL) {
					if (nng_lmq_full(node->ctx_msgs)) {
						log_warn("Cached Message in ctx_msgs is lost!");
						nng_msg *tmsg = NULL;
						if (nng_lmq_get(node->ctx_msgs, &tmsg) == 0)
							nng_msg_free(tmsg);
					}
					if (nng_lmq_put(node->ctx_msgs, bridge_msg) != 0) {
						log_warn("Msg lost! put msg to ctx_msgs failed!");
						nng_msg_free(bridge_msg);
					} else if (param->pending_sends == 0) {
						// A worker AIO stays busy briefly after its callback
						// unlocks. No later completion will wake this queue.
						bridge_resend_next_locked(node);
					}
				} else {
					nng_msg_free(bridge_msg);
				}
			} else {
				nng_aio_set_timeout(node->bridge_aio[index],
									node->cancel_timeout);
				nng_aio_set_msg(node->bridge_aio[index], bridge_msg);
				param->pending_sends++;
				nng_send_aio(*socket, node->bridge_aio[index]);
			}
		}
		nng_mtx_unlock(node->mtx);
	}
}
