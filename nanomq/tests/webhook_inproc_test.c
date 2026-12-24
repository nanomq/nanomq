//
// Copyright 2026 NanoMQ Team, Inc. <jaylin@emqx.io>
//
// This software is supplied under the terms of the MIT License, a
// copy of which should be located in the distribution where this
// file was obtained (LICENSE.txt).  A copy of the license may also be
// found online at https://opensource.org/licenses/MIT.
//

// Unit tests for webhook_inproc.c error handling, queue draining and LMQ shrink.
#undef NDEBUG
#include <assert.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../webhook_inproc.c"

#define CHECK(expr)                                                          \
	do {                                                                 \
		if (!(expr)) {                                               \
			fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__,   \
			    #expr);                                          \
			abort();                                             \
		}                                                            \
	} while (0)

typedef struct fake_obj {
	uint32_t magic;
} fake_obj;

#define FAKE_CLIENT_MAGIC 0x434c4931u
#define FAKE_CONN_MAGIC   0x434f4e31u

static nng_mtx *test_mtx;
static nng_cv  *test_cv;

static int      inject_client_alloc_err;
static int      inject_req_alloc_err;
static bool     auto_complete_connect;
static int      auto_connect_rv;
static bool     auto_connect_null_conn;
static bool     auto_complete_write;
static int      auto_write_rv;

static unsigned client_allocs;
static unsigned client_frees;
static unsigned conn_allocs;
static unsigned conn_closes;
static unsigned connect_calls;
static unsigned write_calls;

static nng_aio *inflight_connect_aio;
static char     last_connect_payload[64];
static char     connect_payloads[64][32];

int __real_nng_http_req_alloc(nng_http_req **, const nng_url *);

static void
reset_fakes(void)
{
	nng_mtx_lock(test_mtx);
	inject_client_alloc_err = 0;
	inject_req_alloc_err    = 0;
	auto_complete_connect   = false;
	auto_connect_rv         = 0;
	auto_connect_null_conn  = false;
	auto_complete_write     = false;
	auto_write_rv           = 0;
	client_allocs           = 0;
	client_frees            = 0;
	conn_allocs             = 0;
	conn_closes             = 0;
	connect_calls           = 0;
	write_calls             = 0;
	inflight_connect_aio    = NULL;
	memset(last_connect_payload, 0, sizeof(last_connect_payload));
	memset(connect_payloads, 0, sizeof(connect_payloads));
	nng_mtx_unlock(test_mtx);
}

static nng_http_conn *
make_fake_conn(void)
{
	fake_obj *obj = nng_alloc(sizeof(*obj));
	CHECK(obj != NULL);
	obj->magic = FAKE_CONN_MAGIC;
	conn_allocs++;
	return (nng_http_conn *) obj;
}

int
__wrap_nng_http_client_alloc(nng_http_client **clip, const nng_url *url)
{
	(void) url;
	nng_mtx_lock(test_mtx);
	if (inject_client_alloc_err != 0) {
		int err                 = inject_client_alloc_err;
		inject_client_alloc_err = 0;
		nng_mtx_unlock(test_mtx);
		return err;
	}
	fake_obj *obj = nng_alloc(sizeof(*obj));
	CHECK(obj != NULL);
	obj->magic = FAKE_CLIENT_MAGIC;
	*clip      = (nng_http_client *) obj;
	client_allocs++;
	nng_mtx_unlock(test_mtx);
	return 0;
}

void
__wrap_nng_http_client_free(nng_http_client *cli)
{
	if (cli == NULL) {
		return;
	}
	fake_obj *obj = (fake_obj *) cli;
	CHECK(obj->magic == FAKE_CLIENT_MAGIC);
	obj->magic = 0;
	nng_free(obj, sizeof(*obj));
	nng_mtx_lock(test_mtx);
	client_frees++;
	nng_cv_wake(test_cv);
	nng_mtx_unlock(test_mtx);
}

void
__wrap_nng_http_conn_close(nng_http_conn *conn)
{
	if (conn == NULL) {
		return;
	}
	fake_obj *obj = (fake_obj *) conn;
	CHECK(obj->magic == FAKE_CONN_MAGIC);
	obj->magic = 0;
	nng_free(obj, sizeof(*obj));
	nng_mtx_lock(test_mtx);
	conn_closes++;
	nng_cv_wake(test_cv);
	nng_mtx_unlock(test_mtx);
}

int
__wrap_nng_http_req_alloc(nng_http_req **reqp, const nng_url *url)
{
	nng_mtx_lock(test_mtx);
	if (inject_req_alloc_err != 0) {
		int err              = inject_req_alloc_err;
		inject_req_alloc_err = 0;
		nng_mtx_unlock(test_mtx);
		return err;
	}
	nng_mtx_unlock(test_mtx);
	return __real_nng_http_req_alloc(reqp, url);
}

void
__wrap_nng_http_client_connect(nng_http_client *cli, nng_aio *aio)
{
	CHECK(cli != NULL);
	CHECK(((fake_obj *) cli)->magic == FAKE_CLIENT_MAGIC);

	nng_msg *msg = nng_aio_get_msg(aio);
	CHECK(msg != NULL);

	nng_mtx_lock(test_mtx);
	unsigned idx = connect_calls++;
	size_t   len = nng_msg_len(msg);
	if (len >= sizeof(last_connect_payload)) {
		len = sizeof(last_connect_payload) - 1;
	}
	memcpy(last_connect_payload, nng_msg_body(msg), len);
	last_connect_payload[len] = '\0';
	if (idx < 64) {
		size_t clen = len < 31 ? len : 31;
		memcpy(connect_payloads[idx], nng_msg_body(msg), clen);
		connect_payloads[idx][clen] = '\0';
	}

	bool do_auto   = auto_complete_connect;
	int  rv        = auto_connect_rv;
	bool null_conn = auto_connect_null_conn;

	// Start a real NNG async operation so aio stays legitimately busy.
	nng_sleep_aio(5000, aio);

	if (do_auto) {
		if (rv == 0 && !null_conn) {
			nng_aio_set_output(aio, 0, make_fake_conn());
		}
		nng_mtx_unlock(test_mtx);
		nng_aio_abort(aio, rv);
		nng_mtx_lock(test_mtx);
	} else {
		inflight_connect_aio = aio;
	}
	nng_cv_wake(test_cv);
	nng_mtx_unlock(test_mtx);
}

void
__wrap_nng_http_conn_write_req(
    nng_http_conn *conn, nng_http_req *req, nng_aio *aio)
{
	CHECK(conn != NULL);
	CHECK(((fake_obj *) conn)->magic == FAKE_CONN_MAGIC);
	CHECK(req != NULL);

	nng_mtx_lock(test_mtx);
	write_calls++;
	bool do_auto = auto_complete_write;
	int  rv      = auto_write_rv;

	nng_sleep_aio(5000, aio);
	nng_cv_wake(test_cv);
	nng_mtx_unlock(test_mtx);

	if (do_auto) {
		nng_aio_abort(aio, rv);
	}
}

static bool
wait_for_connects(unsigned target, nng_duration timeout_ms)
{
	nng_time deadline = nng_clock() + timeout_ms;
	nng_mtx_lock(test_mtx);
	while (connect_calls < target) {
		if (nng_cv_until(test_cv, deadline) == NNG_ETIMEDOUT) {
			break;
		}
	}
	bool ok = (connect_calls >= target);
	nng_mtx_unlock(test_mtx);
	return ok;
}

static bool
wait_for_client_frees(unsigned target, nng_duration timeout_ms)
{
	nng_time deadline = nng_clock() + timeout_ms;
	nng_mtx_lock(test_mtx);
	while (client_frees < target) {
		if (nng_cv_until(test_cv, deadline) == NNG_ETIMEDOUT) {
			break;
		}
	}
	bool ok = (client_frees >= target);
	nng_mtx_unlock(test_mtx);
	return ok;
}

static nng_msg *
make_msg(const char *payload)
{
	nng_msg *msg = NULL;
	CHECK(nng_msg_alloc(&msg, 0) == 0);
	CHECK(nng_msg_append(msg, payload, strlen(payload)) == 0);
	return msg;
}

static struct hook_work *
make_work(conf_web_hook *conf)
{
	nng_socket sock = NNG_SOCKET_INITIALIZER;
	memset(conf, 0, sizeof(*conf));
	conf->enable         = true;
	conf->url            = "http://127.0.0.1:8888/hook";
	conf->cancel_timeout = 5000;
	return alloc_work(sock, conf);
}

static void
destroy_work(struct hook_work *w)
{
	nng_aio_stop(w->http_aio);
	nng_aio_stop(w->aio);
	nng_aio_free(w->http_aio);
	nng_aio_free(w->aio);
	if (w->conn != NULL) {
		nng_http_conn_close(w->conn);
		w->conn = NULL;
	}
	if (w->req != NULL) {
		nng_http_req_free(w->req);
		w->req = NULL;
	}
	if (w->client != NULL) {
		nng_http_client_free(w->client);
		w->client = NULL;
	}
	nng_lmq_free(w->lmq);
	nng_mtx_free(w->mtx);
	nng_url_free(w->url);
	nng_free(w, sizeof(*w));
}

// Defect A: send_msg() must free msg when nng_http_client_alloc() fails.
static void
test_send_msg_client_alloc_failure_no_leak(void)
{
	reset_fakes();
	conf_web_hook     conf;
	struct hook_work *w = make_work(&conf);

	inject_client_alloc_err = NNG_ENOMEM;
	send_msg(w, make_msg("alloc_fail"));

	CHECK(connect_calls == 0);
	CHECK(client_allocs == 0);
	CHECK(w->client == NULL);
	CHECK(nng_lmq_empty(w->lmq));

	destroy_work(w);
	puts("PASS test_send_msg_client_alloc_failure_no_leak");
}

// Defect B (aio error path): HTTP connect/write error must drain queued lmq msgs.
static void
test_http_error_drains_queued_messages(void)
{
	reset_fakes();
	conf_web_hook     conf;
	struct hook_work *w = make_work(&conf);

	// First request stays in flight while M2 and M3 enqueue.
	send_msg(w, make_msg("m1"));
	CHECK(wait_for_connects(1, 2000));

	send_msg(w, make_msg("m2"));
	send_msg(w, make_msg("m3"));

	nng_mtx_lock(w->mtx);
	CHECK(nng_lmq_len(w->lmq) == 2);
	nng_mtx_unlock(w->mtx);

	// Subsequent drained requests complete normally.
	nng_mtx_lock(test_mtx);
	auto_complete_connect = true;
	auto_connect_rv       = 0;
	auto_complete_write   = true;
	auto_write_rv         = 0;
	nng_aio *aio1         = inflight_connect_aio;
	inflight_connect_aio  = NULL;
	nng_mtx_unlock(test_mtx);

	// Fail M1 with a timeout error.
	nng_aio_abort(aio1, NNG_ETIMEDOUT);

	// M2 and M3 must be drained automatically without a new incoming message.
	CHECK(wait_for_connects(3, 2000));
	CHECK(wait_for_client_frees(3, 2000));
	nng_aio_wait(w->http_aio);

	CHECK(strcmp(connect_payloads[0], "m1") == 0);
	CHECK(strcmp(connect_payloads[1], "m2") == 0);
	CHECK(strcmp(connect_payloads[2], "m3") == 0);
	CHECK(write_calls == 2);
	CHECK(client_allocs == 3 && client_frees == 3);
	CHECK(conn_allocs == 2 && conn_closes == 2);
	CHECK(nng_lmq_empty(w->lmq));

	destroy_work(w);
	puts("PASS test_http_error_drains_queued_messages");
}

// Defect B (req alloc failure and NULL conn): must clean up and drain queued msgs.
static void
test_connect_cb_errors_drain_queued_messages(void)
{
	// Case 1: nng_http_req_alloc fails while M2 is queued.
	reset_fakes();
	conf_web_hook     conf;
	struct hook_work *w = make_work(&conf);

	send_msg(w, make_msg("req_fail_1"));
	CHECK(wait_for_connects(1, 2000));
	send_msg(w, make_msg("after_req_fail"));

	nng_mtx_lock(test_mtx);
	inject_req_alloc_err  = NNG_ENOMEM;
	auto_complete_connect = true;
	auto_connect_rv       = 0;
	auto_complete_write   = true;
	auto_write_rv         = 0;
	nng_aio *aio1         = inflight_connect_aio;
	inflight_connect_aio  = NULL;
	nng_aio_set_output(aio1, 0, make_fake_conn());
	nng_mtx_unlock(test_mtx);

	nng_aio_abort(aio1, 0);

	CHECK(wait_for_connects(2, 2000));
	CHECK(wait_for_client_frees(2, 2000));
	nng_aio_wait(w->http_aio);

	CHECK(strcmp(connect_payloads[1], "after_req_fail") == 0);
	CHECK(write_calls == 1);
	CHECK(client_allocs == 2 && client_frees == 2);
	CHECK(conn_allocs == 2 && conn_closes == 2);
	CHECK(nng_lmq_empty(w->lmq));
	destroy_work(w);

	// Case 2: connect returns NULL conn while M2 is queued.
	reset_fakes();
	w = make_work(&conf);

	send_msg(w, make_msg("null_conn_1"));
	CHECK(wait_for_connects(1, 2000));
	send_msg(w, make_msg("after_null_conn"));

	nng_mtx_lock(test_mtx);
	auto_complete_connect = true;
	auto_connect_rv       = 0;
	auto_complete_write   = true;
	auto_write_rv         = 0;
	aio1                  = inflight_connect_aio;
	inflight_connect_aio  = NULL;
	// Leave output 0 as NULL.
	nng_mtx_unlock(test_mtx);

	nng_aio_abort(aio1, 0);

	CHECK(wait_for_connects(2, 2000));
	CHECK(wait_for_client_frees(2, 2000));
	nng_aio_wait(w->http_aio);

	CHECK(strcmp(connect_payloads[1], "after_null_conn") == 0);
	CHECK(write_calls == 1);
	CHECK(client_allocs == 2 && client_frees == 2);
	CHECK(conn_allocs == 1 && conn_closes == 1);
	CHECK(nng_lmq_empty(w->lmq));
	destroy_work(w);

	puts("PASS test_connect_cb_errors_drain_queued_messages");
}

// Defect C: lmq capacity must shrink once the queue drains empty after a burst.
static void
test_lmq_shrinks_after_burst_drains(void)
{
	reset_fakes();
	conf_web_hook     conf;
	struct hook_work *w = make_work(&conf);

	// Hold the first request in flight and queue 40 messages (> 2 * NANO_LMQ_INIT_CAP).
	send_msg(w, make_msg("burst_0"));
	CHECK(wait_for_connects(1, 2000));

	const unsigned burst = 40;
	for (unsigned i = 0; i < burst; i++) {
		char buf[32];
		snprintf(buf, sizeof(buf), "burst_%u", i + 1);
		send_msg(w, make_msg(buf));
	}

	nng_mtx_lock(w->mtx);
	size_t peak_cap = nng_lmq_cap(w->lmq);
	CHECK(nng_lmq_len(w->lmq) == burst);
	CHECK(peak_cap > (NANO_LMQ_INIT_CAP * 2));
	nng_mtx_unlock(w->mtx);

	// Let all requests succeed and drain the queue.
	nng_mtx_lock(test_mtx);
	auto_complete_connect = true;
	auto_connect_rv       = 0;
	auto_complete_write   = true;
	auto_write_rv         = 0;
	nng_aio *aio1         = inflight_connect_aio;
	inflight_connect_aio  = NULL;
	nng_aio_set_output(aio1, 0, make_fake_conn());
	nng_mtx_unlock(test_mtx);

	nng_aio_abort(aio1, 0);

	CHECK(wait_for_connects(burst + 1, 5000));
	CHECK(wait_for_client_frees(burst + 1, 5000));
	nng_aio_wait(w->http_aio);

	nng_mtx_lock(w->mtx);
	CHECK(nng_lmq_empty(w->lmq));
	size_t cap_after_drain = nng_lmq_cap(w->lmq);
	nng_mtx_unlock(w->mtx);

	CHECK(cap_after_drain < peak_cap);
	CHECK(cap_after_drain >= NANO_LMQ_INIT_CAP);

	// Additional single idle-draining messages keep shrinking down to <= 2*INIT_CAP
	// and never drop below NANO_LMQ_INIT_CAP.
	for (unsigned round = 0; round < 4; round++) {
		send_msg(w, make_msg("idle_probe"));
		CHECK(wait_for_client_frees(burst + 2 + round, 2000));
		nng_aio_wait(w->http_aio);
	}
	nng_mtx_lock(w->mtx);
	size_t final_cap = nng_lmq_cap(w->lmq);
	nng_mtx_unlock(w->mtx);
	CHECK(final_cap <= (NANO_LMQ_INIT_CAP * 2));
	CHECK(final_cap >= NANO_LMQ_INIT_CAP);

	destroy_work(w);
	puts("PASS test_lmq_shrinks_after_burst_drains");
}

// Teardown safety: stopping http_aio (NNG_ECANCELED) must not start a new request.
static void
test_canceled_aio_does_not_restart_when_stopped(void)
{
	reset_fakes();
	conf_web_hook     conf;
	struct hook_work *w = make_work(&conf);

	send_msg(w, make_msg("inflight"));
	CHECK(wait_for_connects(1, 2000));
	send_msg(w, make_msg("queued_on_stop"));

	nng_aio_stop(w->http_aio);
	CHECK(connect_calls == 1);
	CHECK(client_allocs == 1 && client_frees == 1);

	destroy_work(w);
	puts("PASS test_canceled_aio_does_not_restart_when_stopped");
}

// Recovery: client alloc failure during drain clears busy and preserves FIFO.
static void
test_drain_client_alloc_failure_clears_busy_and_preserves_fifo(void)
{
	reset_fakes();
	conf_web_hook     conf;
	struct hook_work *w = make_work(&conf);

	send_msg(w, make_msg("m1"));
	CHECK(wait_for_connects(1, 2000));
	send_msg(w, make_msg("m2"));
	send_msg(w, make_msg("m3"));

	nng_mtx_lock(test_mtx);
	inject_client_alloc_err = NNG_ENOMEM;
	auto_complete_connect   = true;
	auto_connect_rv         = 0;
	auto_complete_write     = true;
	auto_write_rv           = 0;
	nng_aio *aio1           = inflight_connect_aio;
	inflight_connect_aio    = NULL;
	nng_mtx_unlock(test_mtx);

	nng_aio_abort(aio1, NNG_ETIMEDOUT);
	CHECK(wait_for_client_frees(1, 2000));
	nng_aio_wait(w->http_aio);

	nng_mtx_lock(w->mtx);
	CHECK(!w->busy);
	CHECK(nng_lmq_len(w->lmq) == 1);
	nng_mtx_unlock(w->mtx);

	// Next send_msg must send the older queued m3 before m4.
	send_msg(w, make_msg("m4"));
	CHECK(wait_for_connects(3, 2000));
	CHECK(wait_for_client_frees(3, 2000));
	nng_aio_wait(w->http_aio);

	CHECK(strcmp(connect_payloads[0], "m1") == 0);
	CHECK(strcmp(connect_payloads[1], "m3") == 0);
	CHECK(strcmp(connect_payloads[2], "m4") == 0);
	CHECK(write_calls == 2);
	CHECK(client_allocs == 3 && client_frees == 3);
	CHECK(conn_allocs == 2 && conn_closes == 2);
	CHECK(nng_lmq_empty(w->lmq));

	destroy_work(w);
	puts("PASS test_drain_client_alloc_failure_clears_busy_and_preserves_fifo");
}

int
main(void)
{
	CHECK(nng_mtx_alloc(&test_mtx) == 0);
	CHECK(nng_cv_alloc(&test_cv, test_mtx) == 0);

	test_send_msg_client_alloc_failure_no_leak();
	test_http_error_drains_queued_messages();
	test_connect_cb_errors_drain_queued_messages();
	test_lmq_shrinks_after_burst_drains();
	test_canceled_aio_does_not_restart_when_stopped();
	test_drain_client_alloc_failure_clears_busy_and_preserves_fifo();

	nng_cv_free(test_cv);
	nng_mtx_free(test_mtx);
	nng_fini();
	puts("ALL webhook_inproc_test PASSED");
	return 0;
}
