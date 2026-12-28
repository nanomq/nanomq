//
// Copyright 2023 NanoMQ Team, Inc. <jaylin@emqx.io>
//
// This software is supplied under the terms of the MIT License, a
// copy of which should be located in the distribution where this
// file was obtained (LICENSE.txt).  A copy of the license may also be
// found online at https://opensource.org/licenses/MIT.
//
#include <string.h>
#if defined(NANO_PLATFORM_POSIX) && !defined(__ZEPHYR__)
#include <sys/un.h>
#endif
#ifdef NANO_PLATFORM_WINDOWS
#include <winsock.h>
#else
#include <unistd.h>
#endif

#include "mqtt_api.h"
#include "nanomq.h"
#include "nng/nng.h"
#include "nng/protocol/mqtt/mqtt_parser.h"
#include "nng/supplemental/nanolib/file.h"
#include "nng/supplemental/nanolib/log.h"

#if defined(SUPP_SYSLOG)
#include <syslog.h>
#endif

int
nano_uds_prepare_path(const char *path)
{
#if defined(NANO_PLATFORM_POSIX) && !defined(__ZEPHYR__)
	size_t len = path != NULL ? strlen(path) : 0;
	if (len < 2 || len >= sizeof(((struct sockaddr_un *) 0)->sun_path) ||
	    path[0] != '/' || path[len - 1] == '/' || strpbrk(path, "?#") != NULL) {
		return NNG_EADDRINVAL;
	}
	return nng_make_parent_dirs(path);
#else
	(void) path;
	return NNG_ENOTSUP;
#endif
}

static int
listen_impl(nng_socket sid, const char *addr, nng_listener *lp, int flags,
    conf *config, const char *mount_point, int permissions)
{
	int          rv;
	nng_listener l;
	if ((rv = nng_listener_create(&l, sid, addr)) != 0) {
		return rv;
	}
	// The inproc listener has no MQTT-specific options.
	rv = nng_listener_set(l, NANO_CONF, config, sizeof(conf));
	if (rv != 0 && (rv != NNG_ENOTSUP || permissions >= 0)) {
		goto fail;
	}
	if (mount_point != NULL &&
	    (rv = nng_listener_set(l, NANO_MOUNT_POINT, mount_point, 0)) != 0) {
		goto fail;
	}
	if (permissions >= 0 &&
	    (rv = nng_listener_set_int(l, NNG_OPT_IPC_PERMISSIONS, permissions)) != 0) {
		goto fail;
	}
	if ((rv = nng_listener_start(l, flags)) != 0) {
		goto fail;
	}
	if (lp != NULL) {
		*lp = l;
	}
	return 0;

fail:
	nng_listener_close(l);
	return rv;
}

int
nano_listen_uds(nng_socket sid, const char *addr, conf *config,
    const char *mount_point, int permissions)
{
	const char prefix[] = BROKER_NMQ_UDS_URL_PREFIX "://";
	int        rv;
	if (addr == NULL || permissions < 0 || permissions > 0777 ||
	    strncmp(addr, prefix, sizeof(prefix) - 1) != 0) {
		return NNG_EADDRINVAL;
	}
	if ((rv = nano_uds_prepare_path(addr + sizeof(prefix) - 1)) != 0) {
		return rv;
	}
	rv = listen_impl(sid, addr, NULL, 0, config, mount_point, permissions);
	if (rv == 0) {
		log_warn("Serving MQTT UDS on %s", addr);
	}
	return rv;
}

int
nano_listen(nng_socket sid, const char *addr, nng_listener *lp, int flags,
    conf *config, const char *mount_point)
{
	// UDS listeners require the path and permission checks above.
	if (addr == NULL || strncmp(addr, BROKER_NMQ_UDS_URL_PREFIX "://",
	        sizeof(BROKER_NMQ_UDS_URL_PREFIX "://") - 1) == 0) {
		return NNG_EADDRINVAL;
	}
	return listen_impl(sid, addr, lp, flags, config, mount_point, -1);
}

int
init_listener_tls(nng_listener l, conf_tls *tls)
{
	nng_tls_config *cfg;
	int             rv;

	enum nng_tls_auth_mode mode = NNG_TLS_AUTH_MODE_NONE;

	if ((rv = nng_tls_config_alloc(&cfg, NNG_TLS_MODE_SERVER)) != 0) {
		return (rv);
	}

	if (tls->verify_peer) {
		if (tls->set_fail) {
			mode = NNG_TLS_AUTH_MODE_REQUIRED;
		} else {
			mode = NNG_TLS_AUTH_MODE_OPTIONAL;
		}
	}

	rv = nng_tls_config_auth_mode(cfg, mode);

	if ((rv == 0) && tls->cert != NULL) {
		char *cert;
		char *key;

		if ((rv = nng_tls_config_own_cert(cfg, tls->cert,
		         tls->key ? tls->key : tls->cert,
		         tls->key_password)) != 0) {
			goto out;
		}
	}

	if ((rv == 0) && (tls->ca != NULL)) {
		if ((rv = nng_tls_config_ca_chain(cfg, tls->ca, NULL)) != 0) {
			goto out;
		}
	}

	rv = nng_listener_set_ptr(l, NNG_OPT_TLS_CONFIG, cfg);
	if ((rv == 0) &&
	    (tls->peer_cert_as_username != PEER_CERT_AS_USERNAME_DISABLE)) {
		rv = nng_listener_set_int(
		    l, NANO_PEER_CERT_AS_USERNAME, tls->peer_cert_as_username);
	}

out:
	nng_tls_config_free(cfg);
	return (rv);
}

static conn_param *
create_cparam(const char *clientid, uint8_t proto_ver)
{
	conn_param *cparam = NULL;
	if (conn_param_alloc(&cparam) != 0) {
		return NULL;
	}
	conn_param_set_clientid(cparam, clientid);
	if (conn_param_get_clientid(cparam) == NULL) {
		conn_param_free(cparam);
		return NULL;
	}
	conn_param_set_proto_ver(cparam, proto_ver);
	return cparam;
}

/* Length-delimited fields from the HTTP/AWS internal envelope. */
static bool
common_field(const uint8_t **cursor, size_t *left,
    const uint8_t **data, uint32_t *len)
{
	if (*left < 4) {
		return false;
	}
	NNI_GET32(*cursor, *len);
	*cursor += 4;
	*left -= 4;
	if (*len > *left) {
		return false;
	}
	*data = *cursor;
	*cursor += *len;
	*left -= *len;
	return true;
}

int
decode_common_mqtt_msg(nng_msg **dest, nng_msg *src)
{
	int      rv  = NNG_EINVAL;
	nng_msg *msg = NULL;
	if (dest != NULL) {
		*dest = NULL;
	}
	if (dest == NULL || src == NULL) {
		goto done;
	}
	const uint8_t *p = nng_msg_body(src), *header, *body, *clientid;
	size_t         left = nng_msg_len(src);
	uint32_t       hlen, blen, clen;
	if (!common_field(&p, &left, &header, &hlen) ||
	    !common_field(&p, &left, &body, &blen) ||
	    !common_field(&p, &left, &clientid, &clen) || left != 1 ||
	    hlen < 2 || hlen > 5 || clen > UINT16_MAX ||
	    memchr(clientid, 0, clen) != NULL) {
		goto done;
	}
	uint8_t proto = *p;
	if (proto != MQTT_PROTOCOL_VERSION_v311 &&
	    proto != MQTT_PROTOCOL_VERSION_v5) {
		goto done;
	}
	/* Check the fixed header before the MQTT decoder can inspect the body. */
	uint32_t remaining = 0;
	for (uint32_t i = 1; i < hlen; i++) {
		uint8_t b = header[i];
		if (((b & 0x80) != 0) != (i + 1 < hlen)) {
			goto done;
		}
		remaining |= (uint32_t) (b & 0x7f) << ((i - 1) * 7);
	}
	if (remaining != blen) {
		goto done;
	}
	if ((rv = nng_mqtt_msg_alloc(&msg, 0)) != 0 ||
	    (rv = nng_msg_header_append(msg, header, hlen)) != 0 ||
	    (rv = nng_msg_append(msg, body, blen)) != 0) {
		goto done;
	}
	rv = proto == MQTT_PROTOCOL_VERSION_v5 ? nng_mqttv5_msg_decode(msg)
	                                       : nng_mqtt_msg_decode(msg);
	if (rv != 0) {
		goto done;
	}
	char *cid = nng_strndup((const char *) clientid, clen);
	if (cid == NULL) {
		rv = NNG_ENOMEM;
		goto done;
	}
	conn_param *cp = create_cparam(cid, proto);
	nng_strfree(cid);
	if (cp == NULL) {
		rv = NNG_ENOMEM;
		goto done;
	}
	nng_msg_set_conn_param(msg, cp);
	/* The transport pipe belongs to the REP peer. */
	nng_msg_set_pipe(msg, (nng_pipe) { 0 });
	*dest = msg;
	msg   = NULL;
done:
	nng_msg_free(msg);
	nng_msg_free(src);
	return rv;
}

int
encode_common_mqtt_msg(
    nng_msg **dest, nng_msg *src, const char *clientid, uint8_t proto_ver)
{
	int      rv  = NNG_EINVAL;
	nng_msg *msg = NULL;
	if (dest != NULL) {
		*dest = NULL;
	}
	if (dest == NULL || src == NULL || clientid == NULL) {
		goto done;
	}
	size_t clen = strlen(clientid);
	if (clen > UINT16_MAX ||
	    (proto_ver != MQTT_PROTOCOL_VERSION_v311 &&
	        proto_ver != MQTT_PROTOCOL_VERSION_v5)) {
		goto done;
	}
	rv = proto_ver == MQTT_PROTOCOL_VERSION_v5 ? nng_mqttv5_msg_encode(src)
	                                           : nng_mqtt_msg_encode(src);
	if (rv != 0) {
		goto done;
	}
	size_t hlen = nng_msg_header_len(src);
	size_t blen = nng_msg_len(src);
	if (blen > UINT32_MAX) {
		rv = NNG_EMSGSIZE;
		goto done;
	}
	if ((rv = nng_msg_alloc(&msg, 0)) != 0 ||
	    (rv = nng_msg_append_u32(msg, (uint32_t) hlen)) != 0 ||
	    (rv = nng_msg_append(msg, nng_msg_header(src), hlen)) != 0 ||
	    (rv = nng_msg_append_u32(msg, (uint32_t) blen)) != 0 ||
	    (rv = nng_msg_append(msg, nng_msg_body(src), blen)) != 0 ||
	    (rv = nng_msg_append_u32(msg, (uint32_t) clen)) != 0 ||
	    (rv = nng_msg_append(msg, clientid, clen)) != 0 ||
	    (rv = nng_msg_append(msg, &proto_ver, 1)) != 0) {
		goto done;
	}
	*dest = msg;
	msg   = NULL;
done:
	nng_msg_free(msg);
	nng_msg_free(src);
	return rv;
}

static nng_mtx *log_file_mtx = NULL;

static int
log_file_init(conf_log *log)
{
	if (log->dir != NULL && !nng_file_is_dir(log->dir)) {
		if (nng_make_parent_dirs(log->dir) != 0){
			log_fatal("NanoMQ cannot touch path %s ", log->dir);
			return NNG_EINVAL;
		}
	}
#if !defined(NANO_PLATFORM_WINDOWS) && !defined(__ZEPHYR__) // no W_OK in picolibc; file logging is off there anyway
	if (nng_access(log->dir, W_OK) < 0) {
        log_fatal("Write %s failed, please check path\n", log->dir);
        return NNG_EINVAL;
    }
#endif
	log->dir   = log->dir == NULL ? nng_strdup("./") : log->dir;
	log->file  = log->file == NULL ? nng_strdup("nanomq.log") : log->file;
	char *path = nano_concat_path(log->dir, log->file);
	log->fp    = fopen(path, "a");
	if (log->fp == NULL) {
		log_fatal("open log file '%s' failed", path);
		nng_strfree(path);
		return NNG_EINVAL;
	}
	log->abs_path = path;
	return 0;
}

int
log_init(conf_log *log)
{
	int rv = 0;

	log_set_level(log->level);

	if (0 != (log->type & LOG_TO_CONSOLE)) {
		log_add_console(log->level, NULL);
	}

	if (0 != (log->type & LOG_TO_FILE)) {
		if (0 != (rv = log_file_init(log)) ||
		    0 != (rv = nng_mtx_alloc(&log_file_mtx))) {
			return rv;
		}
		log_add_fp(log->fp, log->level, log_file_mtx, log);
	}

#if defined(SUPP_SYSLOG)
	if (0 != (log->type & LOG_TO_SYSLOG)) {
		log_add_syslog("nng-nanomq", log->level, NULL);
	}
#endif

	return 0;
}

int
log_fini(conf_log *log)
{
	if (0 != (log->type & LOG_TO_FILE)) {
		nng_mtx_free(log_file_mtx);
	}

#if defined(SUPP_SYSLOG)
	if (0 != (log->type & LOG_TO_SYSLOG)) {
		closelog();
	}
#endif
	log_clear_callback();

	return 0;
}

char *
nano_pipe_get_local_address(nng_pipe p)
{
	int           rv;
	nng_sockaddr  addr;
	uint8_t      *arr;
	char         *res;

	rv = nng_pipe_get_addr(p, NNG_OPT_LOCADDR, &addr);
	if (rv != 0 || addr.s_family != NNG_AF_INET)
		return NULL;

	arr = (uint8_t *)&addr.s_in.sa_addr;

	if ((res = malloc(sizeof(char) * 16)) == NULL)
		return NULL;

	sprintf(res, "%d.%d.%d.%d", arr[0], arr[1], arr[2], arr[3]);
	return res;
}

uint8_t *
nano_pipe_get_local_address6(nng_pipe p)
{
	int           rv;
	nng_sockaddr  addr;
	uint8_t      *arr;
	uint8_t      *res;

	rv = nng_pipe_get_addr(p, NNG_OPT_LOCADDR, &addr);
	if (rv != 0 || addr.s_family != NNG_AF_INET6)
		return NULL;

	arr = (uint8_t *) &addr.s_in6.sa_addr;

	if ((res = malloc(sizeof(uint8_t) * 16)) == NULL)
		return NULL;

	memcpy(res, arr, 16);

	return res;
}

#if defined(SUPP_ICEORYX)

#include "nng/iceoryx_shm/iceoryx_shm.h"

bool
nano_iceoryx_topic_filter(char *icetopic, char *topic, uint32_t topicsz)
{
	if (topicsz == 0 || topic == NULL) {
		return false;
	}
	int icetopicsz = strlen(icetopic);
	if (icetopicsz != topicsz) {
		return false;
	}
	return (0 == strncmp(icetopic, topic, topicsz));
}

int
nano_iceoryx_send_nng_msg(nng_iceoryx_puber *puber, nng_msg *msg, nng_socket *sock)
{
	int      rv;
	nng_msg *icemsg;
	size_t   icehdrlen = nng_msg_header_len(msg);
	size_t   icelen = nng_msg_len(msg);
	uint8_t  icehdrbuf[1];
	uint8_t  icebuf[4];

	log_debug("iceoryx send a msg sz %d", icehdrlen + icelen + 5);
	rv = nng_msg_iceoryx_alloc(&icemsg, puber, (int)(icehdrlen + icelen + 5));
	if (rv != 0)
		return rv;

	// append header
	icehdrbuf[0] = (uint8_t)icehdrlen;
	nng_msg_iceoryx_append(icemsg, icehdrbuf, 1);
	nng_msg_iceoryx_append(icemsg, nng_msg_header(msg), icehdrlen);

	// append body
	NNI_PUT32(icebuf, icelen);
	nng_msg_iceoryx_append(icemsg, icebuf, 4);
	nng_msg_iceoryx_append(icemsg, nng_msg_body(msg), icelen);

	nng_aio *aio;
	nng_aio_alloc(&aio, NULL, NULL);
	nng_aio_set_prov_data(aio, puber);
	nng_aio_set_msg(aio, icemsg);
	nng_send_aio(*sock, aio);
	log_debug("iceoryx sending and wait");
	nng_aio_wait(aio);
	rv = nng_aio_result(aio);
	nng_aio_free(aio);

	return rv;
}

int
nano_iceoryx_recv_nng_msg(nng_iceoryx_suber *suber, nng_msg *icemsg, nng_msg **msgp)
{
	int      rv;
	nng_msg *msg;
	size_t   icehdrlen;
	size_t   icebodylen;
	uint8_t *icebuf;

	log_debug("iceoryx recving msg");

	rv = nng_mqtt_msg_alloc(&msg, 0);
	if (rv != 0)
		return rv;

	icebuf = nng_msg_payload_ptr(icemsg);
	// decode header
	icehdrlen = *(uint8_t *)icebuf;
	rv = nng_msg_header_append(msg, icebuf + 1, icehdrlen);
	if (rv != 0)
		return rv;

	// decode body
	NNI_GET32(icebuf + 1 + icehdrlen, icebodylen);
	rv = nng_msg_append(msg, icebuf + 1 + icehdrlen + 4, icebodylen);
	if (rv != 0)
		return rv;

	// Create a cparam ...
	conn_param *cparam = create_cparam("atestclientid", MQTT_PROTOCOL_VERSION_v311);
	nng_mqtt_msg_decode(msg);
	nng_msg_set_conn_param(msg, cparam);

	*msgp = msg;
	return 0;
}

#endif

