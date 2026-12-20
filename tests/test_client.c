/* Tests against a real HTTP server on loopback (no external network).
 * POSIX only (sockets + pthreads). Run through CTest: ctest --test-dir build */
#include "sisa_alert_sdk.h"

#include <arpa/inet.h>
#include <curl/curl.h>
#include <netinet/in.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

/* Shared test vector for every SISA alert SDK (computed with OpenSSL, not with this code):
 *   printf '%s' "$BODY" | openssl dgst -sha256 -hmac "$KEY" */
#define KEY "whk_test_0123456789abcdef"
#define SU "su_0196f3a1c2d37e5f8a9b0c1d2e3f4a5b"
#define TITLE "水位が警戒値を超えました"
#define DESCRIPTION "2.31 m（警戒値 2.00 m）"
#define VECTOR_BODY \
    "{\"situation_unit_id\":\"" SU "\",\"level\":\"high\",\"title\":\"" TITLE \
    "\",\"description\":\"" DESCRIPTION "\"}"
#define VECTOR_SIGNATURE "b912f64d4538f46572f74962abace5415b3ad21017794a12410a4fdc7b578225"
#define CREATED \
    "{\"alert_event_id\":\"ae_01a0933c8f1e7d2b9c4a5e6f7a8b9c0d\",\"status\":\"created\"," \
    "\"auth_status\":{\"api_key\":\"verified\",\"hmac_signature\":\"verified\"}," \
    "\"warnings\":[],\"cooldown_seconds\":60,\"retry_after_seconds\":null}"

static int failures = 0;
static int checks = 0;
#define CHECK(cond) \
    do { \
        checks++; \
        if (!(cond)) { \
            failures++; \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
        } \
    } while (0)
#define STR_EQ(a, b) ((a) != NULL && strcmp((a), (b)) == 0)

/* ---------- a tiny HTTP server ---------- */

static struct {
    int listen_fd;
    int port;
    pthread_mutex_t lock;
    const char *status_line;
    const char *extra_headers;
    const char *body;
    int delay_ms;
    int requests;
    char head[4096];
    char request_body[8192];
} server = {.lock = PTHREAD_MUTEX_INITIALIZER};

static void *serve(void *unused) {
    (void)unused;
    for (;;) {
        int fd = accept(server.listen_fd, NULL, NULL);
        if (fd < 0) return NULL;
        char buf[16384];
        size_t len = 0;
        char *end = NULL;
        while (!end && len < sizeof buf - 1) {
            ssize_t n = read(fd, buf + len, sizeof buf - 1 - len);
            if (n <= 0) break;
            len += (size_t)n;
            buf[len] = '\0';
            end = strstr(buf, "\r\n\r\n");
        }
        if (!end) { close(fd); continue; }
        size_t head_len = (size_t)(end - buf);
        size_t content_length = 0;
        for (char *line = buf; line && line < end; line = strstr(line, "\r\n") ? strstr(line, "\r\n") + 2 : NULL) {
            if (strncasecmp(line, "content-length:", 15) == 0) content_length = (size_t)atol(line + 15);
        }
        size_t body_start = head_len + 4;
        while (len < body_start + content_length && len < sizeof buf - 1) {
            ssize_t n = read(fd, buf + len, sizeof buf - 1 - len);
            if (n <= 0) break;
            len += (size_t)n;
        }
        buf[len] = '\0';

        pthread_mutex_lock(&server.lock);
        server.requests++;
        snprintf(server.head, sizeof server.head, "%.*s", (int)head_len, buf);
        snprintf(server.request_body, sizeof server.request_body, "%s", buf + body_start);
        char response[8192];
        int delay = server.delay_ms;
        int n = snprintf(response, sizeof response,
                         "HTTP/1.1 %s\r\n%sContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
                         server.status_line, server.extra_headers, strlen(server.body), server.body);
        pthread_mutex_unlock(&server.lock);

        if (delay) usleep((useconds_t)delay * 1000);
        ssize_t written = write(fd, response, (size_t)n);
        (void)written;
        close(fd);
    }
}

static void respond(const char *status_line, const char *extra_headers, const char *body, int delay_ms) {
    pthread_mutex_lock(&server.lock);
    server.status_line = status_line;
    server.extra_headers = extra_headers;
    server.body = body;
    server.delay_ms = delay_ms;
    server.requests = 0;
    server.head[0] = '\0';
    server.request_body[0] = '\0';
    pthread_mutex_unlock(&server.lock);
}

/* The value of a request header (case-insensitive name), or NULL. Not thread-safe; tests only. */
static const char *header(const char *name) {
    static char value[512];
    size_t name_len = strlen(name);
    for (const char *line = server.head; line; line = strstr(line, "\r\n") ? strstr(line, "\r\n") + 2 : NULL) {
        if (strncasecmp(line, name, name_len) == 0 && line[name_len] == ':') {
            const char *v = line + name_len + 1;
            while (*v == ' ') v++;
            size_t n = strcspn(v, "\r\n");
            snprintf(value, sizeof value, "%.*s", (int)n, v);
            return value;
        }
    }
    return NULL;
}

static char base_url[64];
static sisa_alert_result_t result;
static sisa_alert_error_t error;

static sisa_alert_status_t send_with(const sisa_alert_options_t *options, const char *su, const char *level,
                                     const char *title, const char *description) {
    sisa_alert_result_free(&result);
    sisa_alert_error_free(&error);
    return sisa_alert_send(KEY, options, su, level, title, description, &result, &error);
}

static sisa_alert_status_t send_default(void) {
    sisa_alert_options_t options = {0};
    options.base_url = base_url;
    return send_with(&options, SU, "high", TITLE, DESCRIPTION);
}

static char *repeat(const char *unit, int times) {
    size_t n = strlen(unit);
    char *out = malloc(n * (size_t)times + 1);
    for (int i = 0; i < times; i++) memcpy(out + n * (size_t)i, unit, n);
    out[n * (size_t)times] = '\0';
    return out;
}

/* ---------- tests ---------- */

static void test_signs_the_exact_bytes_on_the_wire(void) {
    respond("200 OK", "Content-Type: application/json\r\n", CREATED, 0);
    /* A zero-initialized options struct must still sign (the old `sign` field did not). */
    CHECK(send_default() == SISA_ALERT_OK);
    CHECK(STR_EQ(result.status, "created"));
    CHECK(STR_EQ(result.alert_event_id, "ae_01a0933c8f1e7d2b9c4a5e6f7a8b9c0d"));
    CHECK(STR_EQ(result.auth_api_key, "verified"));
    CHECK(STR_EQ(result.auth_hmac_signature, "verified"));
    CHECK(result.cooldown_seconds == 60);
    CHECK(result.retry_after_seconds == -1);
    CHECK(error.message == NULL);
    CHECK(strncmp(server.head, "POST /alert HTTP/1.1", 20) == 0);
    CHECK(strcmp(server.request_body, VECTOR_BODY) == 0);
    CHECK(STR_EQ(header("X-Sisa-Signature-256"), "sha256=" VECTOR_SIGNATURE));
    CHECK(STR_EQ(header("Authorization"), "Bearer " KEY));
    CHECK(STR_EQ(header("Content-Type"), "application/json"));
    CHECK(STR_EQ(header("User-Agent"), "sisa-alert-sdk-c/" SISA_ALERT_SDK_VERSION));
    CHECK(header("Expect") == NULL);
}

static void test_json_escaping_of_the_request(void) {
    respond("200 OK", "", CREATED, 0);
    sisa_alert_options_t options = {0};
    options.base_url = base_url;
    CHECK(send_with(&options, SU, "low", "a\"b\\c", "line1\nline2\ttab\x01") == SISA_ALERT_OK);
    CHECK(strstr(server.request_body, "\"title\":\"a\\\"b\\\\c\"") != NULL);
    CHECK(strstr(server.request_body, "\"description\":\"line1\\nline2\\ttab\\u0001\"") != NULL);
}

static void test_skipped_cooldown_is_not_an_error(void) {
    respond("200 OK", "",
            "{\"alert_event_id\":null,\"status\":\"skipped_cooldown\",\"auth_status\":{\"api_key\":\"verified\","
            "\"hmac_signature\":\"verified\"},\"warnings\":[],\"cooldown_seconds\":60,\"retry_after_seconds\":23}",
            0);
    CHECK(send_default() == SISA_ALERT_OK);
    CHECK(STR_EQ(result.status, "skipped_cooldown"));
    CHECK(result.alert_event_id == NULL);
    CHECK(result.cooldown_seconds == 60);
    CHECK(result.retry_after_seconds == 23);
}

static void test_response_parsing_does_not_depend_on_order_or_lookalikes(void) {
    /* A warning message that contains look-alike keys, keys in another order, whitespace, \u escapes. */
    respond("200 OK", "",
            "{ \"warnings\" : [ {\"code\":\"X\",\"message\":\"\\\"status\\\": \\\"skipped_cooldown\\\"\","
            "\"status\":\"nested\",\"alert_event_id\":\"ae_wrong\"} ],\n"
            "  \"auth_status\" : { \"hmac_signature\" : \"skipped\", \"api_key\" : \"veri\\u0066ied\" },\n"
            "  \"retry_after_seconds\" : null, \"cooldown_seconds\" : 0,\n"
            "  \"status\" : \"created\", \"alert_event_id\" : \"ae_\\u6c34\\ud83d\\udea8\" }",
            0);
    CHECK(send_default() == SISA_ALERT_OK);
    CHECK(STR_EQ(result.status, "created"));
    CHECK(STR_EQ(result.alert_event_id, "ae_水🚨"));
    CHECK(STR_EQ(result.auth_api_key, "verified"));
    CHECK(STR_EQ(result.auth_hmac_signature, "skipped"));
    CHECK(result.cooldown_seconds == 0);
    CHECK(result.retry_after_seconds == -1);
}

static void test_disable_signing_omits_the_header(void) {
    respond("200 OK", "", CREATED, 0);
    sisa_alert_options_t options = {0};
    options.base_url = base_url;
    options.disable_signing = 1;
    CHECK(send_with(&options, SU, "high", TITLE, DESCRIPTION) == SISA_ALERT_OK);
    CHECK(header("X-Sisa-Signature-256") == NULL);
    CHECK(header("Authorization") != NULL);
}

static void test_errors_carry_code_request_id_and_retryable(void) {
    static const struct {
        const char *line;
        long status;
        const char *code;
        const char *body;
        int retryable;
    } cases[] = {
        {"401 Unauthorized", 401, "UNAUTHORIZED", "{\"error\":{\"code\":\"UNAUTHORIZED\",\"message\":\"x\"},\"request_id\":\"req_1\"}", 0},
        {"401 Unauthorized", 401, "WEBHOOK_SIGNATURE_MISSING", "{\"error\":{\"message\":\"x\",\"code\":\"WEBHOOK_SIGNATURE_MISSING\"},\"request_id\":\"req_1\"}", 0},
        {"410 Gone", 410, "ORGANIZATION_CANCELED", "{\"request_id\":\"req_1\",\"error\":{\"code\":\"ORGANIZATION_CANCELED\",\"message\":\"x\"}}", 0},
        {"422 Unprocessable Entity", 422, "VALIDATION_ERROR", "{\"error\":{\"code\":\"VALIDATION_ERROR\",\"message\":\"x\",\"details\":[{\"code\":\"inner\"}]},\"request_id\":\"req_1\"}", 0},
        {"500 Internal Server Error", 500, "INTERNAL_ERROR", "{\"error\":{\"code\":\"INTERNAL_ERROR\",\"message\":\"x\"},\"request_id\":\"req_1\"}", 1},
    };
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        respond(cases[i].line, "Content-Type: application/json\r\n", cases[i].body, 0);
        CHECK(send_default() == SISA_ALERT_ERR_HTTP_STATUS);
        CHECK(error.code == SISA_ALERT_ERR_HTTP_STATUS);
        CHECK(error.http_status == cases[i].status);
        CHECK(STR_EQ(error.error_code, cases[i].code));
        CHECK(STR_EQ(error.request_id, "req_1"));
        CHECK(error.retryable == cases[i].retryable);
        CHECK(STR_EQ(error.response_body, cases[i].body));
        CHECK(error.message && strstr(error.message, cases[i].code));
        CHECK(result.status == NULL);
    }
}

static void test_non_json_429_and_502_are_retryable(void) {
    static const struct { const char *line; long status; } cases[] = {{"429 Too Many Requests", 429}, {"502 Bad Gateway", 502}};
    for (size_t i = 0; i < 2; i++) {
        respond(cases[i].line, "Content-Type: text/html\r\n", "<html>nope</html>", 0);
        CHECK(send_default() == SISA_ALERT_ERR_HTTP_STATUS);
        CHECK(error.http_status == cases[i].status);
        CHECK(error.error_code == NULL);
        CHECK(error.request_id == NULL);
        CHECK(error.retryable == 1);
    }
}

static void test_a_2xx_that_is_not_an_alert_response_is_an_error(void) {
    static const char *const bodies[] = {"<html>captive portal</html>", "[]", "{\"status\":\"weird\"}", "", "{\"status\":", "{\"status\":\"created"};
    for (size_t i = 0; i < sizeof bodies / sizeof bodies[0]; i++) {
        respond("200 OK", "", bodies[i], 0);
        CHECK(send_default() == SISA_ALERT_ERR_PARSE);
        CHECK(error.http_status == 200);
        CHECK(error.retryable == 0);
        CHECK(result.status == NULL);
    }
}

static void test_network_failure_and_timeout_are_retryable(void) {
    /* a port nobody listens on */
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    bind(fd, (struct sockaddr *)&addr, sizeof addr);
    socklen_t addr_len = sizeof addr;
    getsockname(fd, (struct sockaddr *)&addr, &addr_len);
    close(fd);
    char dead[64];
    snprintf(dead, sizeof dead, "http://127.0.0.1:%d", ntohs(addr.sin_port));
    sisa_alert_options_t options = {0};
    options.base_url = dead;
    CHECK(send_with(&options, SU, "high", TITLE, DESCRIPTION) == SISA_ALERT_ERR_NETWORK);
    CHECK(error.http_status == 0);
    CHECK(error.retryable == 1);

    respond("200 OK", "", CREATED, 1500);
    options.base_url = base_url;
    options.timeout_ms = 200;
    time_t started = time(NULL);
    CHECK(send_with(&options, SU, "high", TITLE, DESCRIPTION) == SISA_ALERT_ERR_NETWORK);
    CHECK(error.retryable == 1);
    CHECK(error.message && strstr(error.message, "timed out"));
    CHECK(time(NULL) - started <= 1);
    usleep(1600 * 1000); /* let the server finish that request */
}

static void test_does_not_follow_redirects(void) {
    char location[128];
    snprintf(location, sizeof location, "Location: %s/elsewhere\r\n", base_url);
    respond("307 Temporary Redirect", location, "", 0);
    CHECK(send_default() == SISA_ALERT_ERR_HTTP_STATUS);
    CHECK(error.http_status == 307);
    CHECK(server.requests == 1);
}

static void test_invalid_input_is_rejected_before_any_network_call(void) {
    respond("200 OK", "", CREATED, 0);
    sisa_alert_options_t options = {0};
    options.base_url = base_url;
    char *title256 = repeat("あ", 256), *desc1001 = repeat("あ", 1001);
    CHECK(send_with(&options, "", "high", TITLE, DESCRIPTION) == SISA_ALERT_ERR_INVALID_INPUT);
    CHECK(send_with(&options, NULL, "high", TITLE, DESCRIPTION) == SISA_ALERT_ERR_INVALID_INPUT);
    CHECK(send_with(&options, SU, "urgent", TITLE, DESCRIPTION) == SISA_ALERT_ERR_INVALID_INPUT);
    CHECK(send_with(&options, SU, "High", TITLE, DESCRIPTION) == SISA_ALERT_ERR_INVALID_INPUT);
    CHECK(send_with(&options, SU, NULL, TITLE, DESCRIPTION) == SISA_ALERT_ERR_INVALID_INPUT);
    CHECK(send_with(&options, SU, "high", "", DESCRIPTION) == SISA_ALERT_ERR_INVALID_INPUT);
    CHECK(send_with(&options, SU, "high", title256, DESCRIPTION) == SISA_ALERT_ERR_INVALID_INPUT);
    CHECK(send_with(&options, SU, "high", "bad \xff utf8", DESCRIPTION) == SISA_ALERT_ERR_INVALID_INPUT);
    CHECK(send_with(&options, SU, "high", TITLE, "") == SISA_ALERT_ERR_INVALID_INPUT);
    CHECK(send_with(&options, SU, "high", TITLE, desc1001) == SISA_ALERT_ERR_INVALID_INPUT);
    CHECK(error.retryable == 0 && error.message != NULL);
    static const char *const bad_urls[] = {"http://example.com", "ftp://example.com", "http://localhost.evil.example", "https://", "example.com"};
    for (size_t i = 0; i < sizeof bad_urls / sizeof bad_urls[0]; i++) {
        options.base_url = bad_urls[i];
        CHECK(send_with(&options, SU, "high", TITLE, DESCRIPTION) == SISA_ALERT_ERR_INVALID_INPUT);
    }
    sisa_alert_result_free(&result);
    sisa_alert_error_free(&error);
    CHECK(sisa_alert_send("", NULL, SU, "high", TITLE, DESCRIPTION, &result, &error) == SISA_ALERT_ERR_INVALID_INPUT);
    sisa_alert_error_free(&error);
    CHECK(sisa_alert_send("key\r\nX-Injected: 1", NULL, SU, "high", TITLE, DESCRIPTION, &result, &error) == SISA_ALERT_ERR_INVALID_INPUT);
    CHECK(server.requests == 0);

    /* the limits count characters like the server (emoji = 1) */
    char *title255 = repeat("🚨", 255), *desc1000 = repeat("🚨", 1000);
    options.base_url = base_url;
    CHECK(send_with(&options, SU, "high", title255, desc1000) == SISA_ALERT_OK);
    CHECK(server.requests == 1);
    free(title256); free(desc1001); free(title255); free(desc1000);
}

static void test_the_key_does_not_leak_into_errors(void) {
    respond("401 Unauthorized", "", "{\"error\":{\"code\":\"UNAUTHORIZED\",\"message\":\"x\"}}", 0);
    CHECK(send_default() == SISA_ALERT_ERR_HTTP_STATUS);
    CHECK(error.message && strstr(error.message, KEY) == NULL);
    CHECK(error.response_body && strstr(error.response_body, KEY) == NULL);
}

static void test_free_is_safe_twice(void) {
    sisa_alert_result_t r = {0};
    sisa_alert_error_t e = {0};
    sisa_alert_result_free(&r);
    sisa_alert_result_free(&r);
    sisa_alert_error_free(&e);
    sisa_alert_error_free(&e);
    sisa_alert_result_free(NULL);
    sisa_alert_error_free(NULL);
    CHECK(1);
}

int main(void) {
    signal(SIGPIPE, SIG_IGN);
    curl_global_init(CURL_GLOBAL_DEFAULT);

    server.listen_fd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    socklen_t addr_len = sizeof addr;
    if (bind(server.listen_fd, (struct sockaddr *)&addr, sizeof addr) != 0 || listen(server.listen_fd, 16) != 0 ||
        getsockname(server.listen_fd, (struct sockaddr *)&addr, &addr_len) != 0) {
        perror("test server");
        return 2;
    }
    server.port = ntohs(addr.sin_port);
    snprintf(base_url, sizeof base_url, "http://127.0.0.1:%d", server.port);
    pthread_t thread;
    pthread_create(&thread, NULL, serve, NULL);

    test_signs_the_exact_bytes_on_the_wire();
    test_json_escaping_of_the_request();
    test_skipped_cooldown_is_not_an_error();
    test_response_parsing_does_not_depend_on_order_or_lookalikes();
    test_disable_signing_omits_the_header();
    test_errors_carry_code_request_id_and_retryable();
    test_non_json_429_and_502_are_retryable();
    test_a_2xx_that_is_not_an_alert_response_is_an_error();
    test_network_failure_and_timeout_are_retryable();
    test_does_not_follow_redirects();
    test_invalid_input_is_rejected_before_any_network_call();
    test_the_key_does_not_leak_into_errors();
    test_free_is_safe_twice();

    sisa_alert_result_free(&result);
    sisa_alert_error_free(&error);
    curl_global_cleanup();
    printf("%d checks, %d failures\n", checks, failures);
    return failures ? 1 : 0;
}
