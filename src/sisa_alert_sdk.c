#include "sisa_alert_sdk.h"

#include <curl/curl.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define TITLE_MAX 255
#define DESCRIPTION_MAX 1000
#define MAX_RESPONSE_BYTES (1024 * 1024)
#define JSON_MAX_DEPTH 32

/* ---------- small dynamic string buffer ---------- */

typedef struct {
    char *data;
    size_t len;
    size_t cap;
    int failed; /* sticky: set when an allocation failed */
} strbuf_t;

static void strbuf_init(strbuf_t *b) {
    b->data = NULL;
    b->len = 0;
    b->cap = 0;
    b->failed = 0;
}

static int strbuf_append(strbuf_t *b, const char *s, size_t n) {
    if (b->failed) return 0;
    if (b->len + n + 1 > b->cap) {
        size_t new_cap = b->cap ? b->cap * 2 : 64;
        while (new_cap < b->len + n + 1) new_cap *= 2;
        char *next = (char *)realloc(b->data, new_cap);
        if (!next) {
            b->failed = 1;
            return 0;
        }
        b->data = next;
        b->cap = new_cap;
    }
    memcpy(b->data + b->len, s, n);
    b->len += n;
    b->data[b->len] = '\0';
    return 1;
}

static int strbuf_append_cstr(strbuf_t *b, const char *s) {
    return strbuf_append(b, s, strlen(s));
}

static void strbuf_free(strbuf_t *b) {
    free(b->data);
    strbuf_init(b);
}

static char *dup_cstr(const char *s) {
    size_t n = strlen(s) + 1;
    char *copy = (char *)malloc(n);
    if (copy) memcpy(copy, s, n);
    return copy;
}

/* Append `s` as a JSON string literal (including surrounding quotes),
 * escaping the characters JSON requires. Other bytes (UTF-8) pass through. */
static void strbuf_append_json_string(strbuf_t *b, const char *s) {
    strbuf_append(b, "\"", 1);
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        switch (*p) {
            case '"': strbuf_append_cstr(b, "\\\""); break;
            case '\\': strbuf_append_cstr(b, "\\\\"); break;
            case '\n': strbuf_append_cstr(b, "\\n"); break;
            case '\r': strbuf_append_cstr(b, "\\r"); break;
            case '\t': strbuf_append_cstr(b, "\\t"); break;
            default:
                if (*p < 0x20) {
                    char esc[7];
                    snprintf(esc, sizeof esc, "\\u%04x", (unsigned)*p);
                    strbuf_append_cstr(b, esc);
                } else {
                    strbuf_append(b, (const char *)p, 1);
                }
        }
    }
    strbuf_append(b, "\"", 1);
}

/* Counts the code points of a UTF-8 string. Returns -1 if `s` is not valid
 * UTF-8 (overlong forms, surrogates and values above U+10FFFF included). */
static long utf8_count(const char *s) {
    const unsigned char *p = (const unsigned char *)s;
    long count = 0;
    while (*p) {
        unsigned char c = *p;
        int extra;
        unsigned long cp;
        if (c < 0x80) { extra = 0; cp = c; }
        else if (c >= 0xC2 && c <= 0xDF) { extra = 1; cp = c & 0x1Fu; }
        else if (c >= 0xE0 && c <= 0xEF) { extra = 2; cp = c & 0x0Fu; }
        else if (c >= 0xF0 && c <= 0xF4) { extra = 3; cp = c & 0x07u; }
        else return -1;
        for (int i = 1; i <= extra; i++) {
            if ((p[i] & 0xC0) != 0x80) return -1;
            cp = (cp << 6) | (p[i] & 0x3Fu);
        }
        if ((extra == 2 && cp < 0x800) || (extra == 3 && cp < 0x10000) ||
            (cp >= 0xD800 && cp <= 0xDFFF) || cp > 0x10FFFF) {
            return -1;
        }
        p += extra + 1;
        count++;
    }
    return count;
}

/* ---------- minimal JSON reader (enough for SISA's responses) ---------- */

static const char *json_skip_ws(const char *p) {
    while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r') p++;
    return p;
}

/* `p` points at the opening quote. Returns a pointer just past the closing
 * quote, or NULL. */
static const char *json_skip_string(const char *p) {
    if (*p != '"') return NULL;
    p++;
    while (*p && *p != '"') {
        if (*p == '\\') {
            if (!p[1]) return NULL;
            p += 2;
        } else {
            p++;
        }
    }
    return *p == '"' ? p + 1 : NULL;
}

/* Returns a pointer just past the JSON value at `p`, or NULL if malformed. */
static const char *json_skip_value(const char *p, int depth) {
    if (depth > JSON_MAX_DEPTH) return NULL;
    p = json_skip_ws(p);
    if (*p == '"') return json_skip_string(p);
    if (*p == '{' || *p == '[') {
        char open = *p;
        char close = open == '{' ? '}' : ']';
        p = json_skip_ws(p + 1);
        if (*p == close) return p + 1;
        for (;;) {
            if (open == '{') {
                p = json_skip_string(json_skip_ws(p));
                if (!p) return NULL;
                p = json_skip_ws(p);
                if (*p != ':') return NULL;
                p++;
            }
            p = json_skip_value(p, depth + 1);
            if (!p) return NULL;
            p = json_skip_ws(p);
            if (*p == close) return p + 1;
            if (*p != ',') return NULL;
            p++;
        }
    }
    /* number / true / false / null */
    const char *start = p;
    while (*p && *p != ',' && *p != '}' && *p != ']' && *p != ' ' && *p != '\t' &&
           *p != '\n' && *p != '\r') {
        p++;
    }
    return p > start ? p : NULL;
}

/* `object` points (after whitespace) at '{'. Returns a pointer to the value
 * of the member `key` of that object itself (not of nested objects), or
 * NULL. Keys are compared byte-for-byte (SISA's keys are plain ASCII). */
static const char *json_member(const char *object, const char *key) {
    if (!object) return NULL;
    const char *p = json_skip_ws(object);
    if (*p != '{') return NULL;
    p = json_skip_ws(p + 1);
    size_t key_len = strlen(key);
    while (*p == '"') {
        const char *key_start = p + 1;
        const char *after_key = json_skip_string(p);
        if (!after_key) return NULL;
        size_t this_len = (size_t)(after_key - 1 - key_start);
        p = json_skip_ws(after_key);
        if (*p != ':') return NULL;
        p = json_skip_ws(p + 1);
        if (this_len == key_len && memcmp(key_start, key, key_len) == 0) return p;
        p = json_skip_value(p, 1);
        if (!p) return NULL;
        p = json_skip_ws(p);
        if (*p != ',') return NULL;
        p = json_skip_ws(p + 1);
    }
    return NULL;
}

static int hex4(const char *p, unsigned long *out) {
    unsigned long v = 0;
    for (int i = 0; i < 4; i++) {
        char c = p[i];
        v <<= 4;
        if (c >= '0' && c <= '9') v |= (unsigned long)(c - '0');
        else if (c >= 'a' && c <= 'f') v |= (unsigned long)(c - 'a' + 10);
        else if (c >= 'A' && c <= 'F') v |= (unsigned long)(c - 'A' + 10);
        else return 0;
    }
    *out = v;
    return 1;
}

static void append_utf8(strbuf_t *b, unsigned long cp) {
    char out[4];
    size_t n;
    if (cp < 0x80) { out[0] = (char)cp; n = 1; }
    else if (cp < 0x800) {
        out[0] = (char)(0xC0 | (cp >> 6));
        out[1] = (char)(0x80 | (cp & 0x3F));
        n = 2;
    } else if (cp < 0x10000) {
        out[0] = (char)(0xE0 | (cp >> 12));
        out[1] = (char)(0x80 | ((cp >> 6) & 0x3F));
        out[2] = (char)(0x80 | (cp & 0x3F));
        n = 3;
    } else {
        out[0] = (char)(0xF0 | (cp >> 18));
        out[1] = (char)(0x80 | ((cp >> 12) & 0x3F));
        out[2] = (char)(0x80 | ((cp >> 6) & 0x3F));
        out[3] = (char)(0x80 | (cp & 0x3F));
        n = 4;
    }
    strbuf_append(b, out, n);
}

/* Decodes the JSON string at `value` into a new NUL-terminated string.
 * Returns NULL if `value` is NULL, is not a string (e.g. null), is
 * malformed, or memory ran out. */
static char *json_string(const char *value) {
    if (!value || *value != '"') return NULL;
    const char *p = value + 1;
    strbuf_t out;
    strbuf_init(&out);
    strbuf_append(&out, "", 0);
    while (*p && *p != '"') {
        if (*p != '\\') {
            strbuf_append(&out, p, 1);
            p++;
            continue;
        }
        p++;
        switch (*p) {
            case '"': strbuf_append(&out, "\"", 1); p++; break;
            case '\\': strbuf_append(&out, "\\", 1); p++; break;
            case '/': strbuf_append(&out, "/", 1); p++; break;
            case 'b': strbuf_append(&out, "\b", 1); p++; break;
            case 'f': strbuf_append(&out, "\f", 1); p++; break;
            case 'n': strbuf_append(&out, "\n", 1); p++; break;
            case 'r': strbuf_append(&out, "\r", 1); p++; break;
            case 't': strbuf_append(&out, "\t", 1); p++; break;
            case 'u': {
                unsigned long cp;
                if (!hex4(p + 1, &cp)) { strbuf_free(&out); return NULL; }
                p += 5;
                if (cp >= 0xD800 && cp <= 0xDBFF) {
                    unsigned long low;
                    if (p[0] == '\\' && p[1] == 'u' && hex4(p + 2, &low) &&
                        low >= 0xDC00 && low <= 0xDFFF) {
                        cp = 0x10000 + ((cp - 0xD800) << 10) + (low - 0xDC00);
                        p += 6;
                    } else {
                        cp = 0xFFFD;
                    }
                } else if ((cp >= 0xDC00 && cp <= 0xDFFF) || cp == 0) {
                    cp = 0xFFFD; /* lone surrogate, or NUL (cannot live in a C string) */
                }
                append_utf8(&out, cp);
                break;
            }
            default: strbuf_free(&out); return NULL;
        }
    }
    if (*p != '"' || out.failed) { strbuf_free(&out); return NULL; }
    return out.data;
}

/* Reads a non-negative JSON integer at `value`. Returns -1 if `value` is
 * NULL or not such a number (e.g. null). */
static long json_nonneg_long(const char *value) {
    if (!value || *value < '0' || *value > '9') return -1;
    long v = 0;
    const char *p = value;
    while (*p >= '0' && *p <= '9') {
        if (v > 100000000L) return -1;
        v = v * 10 + (*p - '0');
        p++;
    }
    if (*p == '.' || *p == 'e' || *p == 'E') return -1;
    return v;
}

/* ---------- curl response buffer ---------- */

static size_t curl_write_cb(void *contents, size_t size, size_t nmemb, void *userdata) {
    strbuf_t *b = (strbuf_t *)userdata;
    size_t n = size * nmemb;
    if (b->len + n > MAX_RESPONSE_BYTES) return 0;
    if (!strbuf_append(b, (const char *)contents, n)) return 0;
    return n;
}

/* ---------- helpers ---------- */

static sisa_alert_status_t fail(sisa_alert_error_t *out_error, sisa_alert_status_t code,
                                const char *message) {
    memset(out_error, 0, sizeof *out_error);
    out_error->code = code;
    out_error->retryable = code == SISA_ALERT_ERR_NETWORK;
    out_error->message = dup_cstr(message);
    return code;
}

static int starts_with(const char *s, const char *prefix) {
    return strncmp(s, prefix, strlen(prefix)) == 0;
}

/* https, or http to a loopback host: the key travels in the Authorization
 * header and must not cross a network in the clear. */
static int base_url_allowed(const char *url) {
    static const char *const loopback[] = {"http://localhost", "http://127.0.0.1", "http://[::1]"};
    if (starts_with(url, "https://") && url[8] != '\0') return 1;
    for (size_t i = 0; i < sizeof loopback / sizeof loopback[0]; i++) {
        if (starts_with(url, loopback[i])) {
            char next = url[strlen(loopback[i])];
            if (next == '\0' || next == ':' || next == '/') return 1;
        }
    }
    return 0;
}

static const char *check_text(const char *name, const char *value, long max, char *buf,
                              size_t buf_size) {
    if (!value || !*value) {
        snprintf(buf, buf_size, "%s is required", name);
        return buf;
    }
    long count = utf8_count(value);
    if (count < 0) {
        snprintf(buf, buf_size, "%s is not valid UTF-8", name);
        return buf;
    }
    if (count > max) {
        snprintf(buf, buf_size, "%s must be at most %ld characters (got %ld)", name, max, count);
        return buf;
    }
    return NULL;
}

/* ---------- public API ---------- */

sisa_alert_status_t sisa_alert_send(
    const char *api_key,
    const sisa_alert_options_t *options,
    const char *situation_unit_id,
    const char *level,
    const char *title,
    const char *description,
    sisa_alert_result_t *out_result,
    sisa_alert_error_t *out_error
) {
    memset(out_result, 0, sizeof *out_result);
    memset(out_error, 0, sizeof *out_error);

    const char *base_url = SISA_ALERT_DEFAULT_BASE_URL;
    int sign = 1;
    long timeout_ms = SISA_ALERT_DEFAULT_TIMEOUT_MS;
    if (options) {
        if (options->base_url && *options->base_url) base_url = options->base_url;
        sign = !options->disable_signing;
        if (options->timeout_ms != 0) timeout_ms = options->timeout_ms;
    }

    char why[96];
    const char *problem;
    if (!api_key || !*api_key || strpbrk(api_key, "\r\n")) {
        return fail(out_error, SISA_ALERT_ERR_INVALID_INPUT, "api_key is required");
    }
    if (!situation_unit_id || !*situation_unit_id || utf8_count(situation_unit_id) < 0) {
        return fail(out_error, SISA_ALERT_ERR_INVALID_INPUT, "situation_unit_id is required");
    }
    if (!level || (strcmp(level, "low") != 0 && strcmp(level, "medium") != 0 &&
                   strcmp(level, "high") != 0 && strcmp(level, "critical") != 0)) {
        return fail(out_error, SISA_ALERT_ERR_INVALID_INPUT,
                    "level must be one of \"low\", \"medium\", \"high\", \"critical\"");
    }
    if ((problem = check_text("title", title, TITLE_MAX, why, sizeof why)) != NULL) {
        return fail(out_error, SISA_ALERT_ERR_INVALID_INPUT, problem);
    }
    if ((problem = check_text("description", description, DESCRIPTION_MAX, why, sizeof why)) != NULL) {
        return fail(out_error, SISA_ALERT_ERR_INVALID_INPUT, problem);
    }
    if (!base_url_allowed(base_url)) {
        return fail(out_error, SISA_ALERT_ERR_INVALID_INPUT, "base_url must use https");
    }
    if (timeout_ms < 0) {
        return fail(out_error, SISA_ALERT_ERR_INVALID_INPUT, "timeout_ms must not be negative");
    }

    strbuf_t body, url, auth_header, sig_header, response;
    strbuf_init(&body);
    strbuf_init(&url);
    strbuf_init(&auth_header);
    strbuf_init(&sig_header);
    strbuf_init(&response);
    struct curl_slist *headers = NULL;
    CURL *curl = NULL;
    sisa_alert_status_t final_status;

    /* Build the JSON body exactly once -- the same bytes are both signed
     * and sent, so nothing can re-serialize the payload between signing
     * and transmission. */
    strbuf_append_cstr(&body, "{\"situation_unit_id\":");
    strbuf_append_json_string(&body, situation_unit_id);
    strbuf_append_cstr(&body, ",\"level\":");
    strbuf_append_json_string(&body, level);
    strbuf_append_cstr(&body, ",\"title\":");
    strbuf_append_json_string(&body, title);
    strbuf_append_cstr(&body, ",\"description\":");
    strbuf_append_json_string(&body, description);
    strbuf_append_cstr(&body, "}");

    size_t base_len = strlen(base_url);
    while (base_len > 0 && base_url[base_len - 1] == '/') base_len--;
    strbuf_append(&url, base_url, base_len);
    strbuf_append_cstr(&url, "/alert");

    strbuf_append_cstr(&auth_header, "Authorization: Bearer ");
    strbuf_append_cstr(&auth_header, api_key);

    if (sign && !body.failed) {
        unsigned char digest[EVP_MAX_MD_SIZE];
        unsigned int digest_len = 0;
        if (!HMAC(EVP_sha256(), api_key, (int)strlen(api_key), (const unsigned char *)body.data,
                  body.len, digest, &digest_len)) {
            final_status = fail(out_error, SISA_ALERT_ERR_INVALID_INPUT, "HMAC-SHA256 failed");
            goto cleanup;
        }
        strbuf_append_cstr(&sig_header, "X-Sisa-Signature-256: sha256=");
        for (unsigned int i = 0; i < digest_len; i++) {
            char byte_hex[3];
            snprintf(byte_hex, sizeof byte_hex, "%02x", (unsigned)digest[i]);
            strbuf_append(&sig_header, byte_hex, 2);
        }
    }

    /* Never send a body that an allocation failure left incomplete. */
    if (body.failed || url.failed || auth_header.failed || sig_header.failed) {
        final_status = fail(out_error, SISA_ALERT_ERR_NO_MEMORY, "out of memory");
        goto cleanup;
    }

    {
        static const char *const fixed[] = {
            "Content-Type: application/json",
            ("User-Agent: sisa-alert-sdk-c/" SISA_ALERT_SDK_VERSION),
            "Accept: application/json",
            "Expect:", /* no "100-continue" round trip */
        };
        const char *lines[6];
        size_t n = 0;
        for (size_t i = 0; i < sizeof fixed / sizeof fixed[0]; i++) lines[n++] = fixed[i];
        lines[n++] = auth_header.data;
        if (sign) lines[n++] = sig_header.data;
        for (size_t i = 0; i < n; i++) {
            struct curl_slist *next = curl_slist_append(headers, lines[i]);
            if (!next) {
                final_status = fail(out_error, SISA_ALERT_ERR_NO_MEMORY, "out of memory");
                goto cleanup;
            }
            headers = next;
        }
    }

    curl = curl_easy_init();
    if (!curl) {
        final_status = fail(out_error, SISA_ALERT_ERR_NO_MEMORY, "curl_easy_init failed");
        goto cleanup;
    }

    curl_easy_setopt(curl, CURLOPT_URL, url.data);
    curl_easy_setopt(curl, CURLOPT_POST, 1L);
    curl_easy_setopt(curl, CURLOPT_POSTFIELDS, body.data);
    curl_easy_setopt(curl, CURLOPT_POSTFIELDSIZE, (long)body.len);
    curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, curl_write_cb);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, &response);
    curl_easy_setopt(curl, CURLOPT_TIMEOUT_MS, timeout_ms);
    curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);       /* safe in multi-threaded programs */
    curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 0L); /* the key and the signed body stay with the first host */

    CURLcode res = curl_easy_perform(curl);

    if (res != CURLE_OK) {
        char msg[160];
        if (res == CURLE_OPERATION_TIMEDOUT) {
            snprintf(msg, sizeof msg, "SISA alert request timed out after %ld ms", timeout_ms);
        } else {
            snprintf(msg, sizeof msg, "SISA alert request failed (network error): %s",
                     curl_easy_strerror(res));
        }
        final_status = fail(out_error, SISA_ALERT_ERR_NETWORK, msg);
        goto cleanup;
    }

    long http_status = 0;
    curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &http_status);
    const char *json = response.data ? response.data : "";

    if (http_status < 200 || http_status >= 300) {
        /* A 429 or 502 from the front proxy is not JSON: then these stay NULL. */
        char *error_code = json_string(json_member(json_member(json, "error"), "code"));
        char msg[160];
        snprintf(msg, sizeof msg, "SISA alert request failed with status %ld%s%.64s%s", http_status,
                 error_code ? " (" : "", error_code ? error_code : "", error_code ? ")" : "");
        final_status = fail(out_error, SISA_ALERT_ERR_HTTP_STATUS, msg);
        out_error->http_status = http_status;
        out_error->retryable = http_status == 429 || http_status >= 500;
        out_error->error_code = error_code;
        out_error->request_id = json_string(json_member(json, "request_id"));
        out_error->response_body = response.data ? dup_cstr(response.data) : NULL;
        goto cleanup;
    }

    {
        const char *auth = json_member(json, "auth_status");
        char *status_field = json_string(json_member(json, "status"));
        if (!status_field || (strcmp(status_field, "created") != 0 &&
                              strcmp(status_field, "skipped_cooldown") != 0)) {
            free(status_field);
            char msg[96];
            snprintf(msg, sizeof msg, "SISA alert response was not understood (status %ld)", http_status);
            final_status = fail(out_error, SISA_ALERT_ERR_PARSE, msg);
            out_error->http_status = http_status;
            out_error->response_body = response.data ? dup_cstr(response.data) : NULL;
            goto cleanup;
        }
        out_result->status = status_field;
        out_result->alert_event_id = json_string(json_member(json, "alert_event_id"));
        out_result->auth_api_key = json_string(json_member(auth, "api_key"));
        out_result->auth_hmac_signature = json_string(json_member(auth, "hmac_signature"));
        if (!out_result->auth_api_key) out_result->auth_api_key = dup_cstr("verified");
        if (!out_result->auth_hmac_signature) {
            out_result->auth_hmac_signature = dup_cstr(sign ? "verified" : "skipped");
        }
        out_result->cooldown_seconds = json_nonneg_long(json_member(json, "cooldown_seconds"));
        out_result->retry_after_seconds = json_nonneg_long(json_member(json, "retry_after_seconds"));
        if (!out_result->auth_api_key || !out_result->auth_hmac_signature) {
            sisa_alert_result_free(out_result);
            final_status = fail(out_error, SISA_ALERT_ERR_NO_MEMORY, "out of memory");
            goto cleanup;
        }
        final_status = SISA_ALERT_OK;
    }

cleanup:
    curl_slist_free_all(headers);
    if (curl) curl_easy_cleanup(curl);
    strbuf_free(&url);
    strbuf_free(&auth_header);
    strbuf_free(&sig_header);
    strbuf_free(&response);
    strbuf_free(&body);
    return final_status;
}

void sisa_alert_result_free(sisa_alert_result_t *result) {
    if (!result) return;
    free(result->alert_event_id);
    free(result->status);
    free(result->auth_api_key);
    free(result->auth_hmac_signature);
    memset(result, 0, sizeof *result);
}

void sisa_alert_error_free(sisa_alert_error_t *error) {
    if (!error) return;
    free(error->message);
    free(error->error_code);
    free(error->request_id);
    free(error->response_body);
    memset(error, 0, sizeof *error);
}
