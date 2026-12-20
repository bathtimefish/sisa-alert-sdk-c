/* Client for the alert webhook (POST /alert) of SISA (https://sisa.jp).
 *
 * C99 API, usable from C or C++. Requires libcurl (HTTP) and OpenSSL
 * (HMAC-SHA256). All strings are UTF-8 / NUL-terminated.
 *
 * Call curl_global_init() once in your program before the first
 * sisa_alert_send(). After that, sisa_alert_send() may be called from
 * several threads at the same time.
 *
 * API reference: https://docs.sisa.jp/api/alert
 */
#ifndef SISA_ALERT_SDK_H
#define SISA_ALERT_SDK_H

#ifdef __cplusplus
extern "C" {
#endif

#define SISA_ALERT_SDK_VERSION "0.1.0"
#define SISA_ALERT_DEFAULT_BASE_URL "https://api.sisa.jp"
#define SISA_ALERT_DEFAULT_TIMEOUT_MS 10000L

/* Optional client configuration. A zero-initialized struct (or NULL) means
 * the defaults: https://api.sisa.jp, requests signed, 10 s timeout. */
typedef struct {
    /* NULL => SISA_ALERT_DEFAULT_BASE_URL. Must be https (plain http is
     * accepted for localhost / 127.0.0.1 / [::1] only). */
    const char *base_url;
    /* 0 (default) => send X-Sisa-Signature-256. Situation Units verify it by
     * default; set nonzero only for a unit with signature verification
     * disabled. */
    int disable_signing;
    /* Per-request timeout in milliseconds. 0 => SISA_ALERT_DEFAULT_TIMEOUT_MS. */
    long timeout_ms;
} sisa_alert_options_t;

/* Parsed response from an accepted request. String fields are
 * heap-allocated and owned by the struct; free with sisa_alert_result_free.
 *
 * status is "created" or "skipped_cooldown". The latter is not an error,
 * but the alert was NOT recorded and nobody was notified: if the condition
 * still holds, send the current state again after retry_after_seconds. */
typedef struct {
    char *alert_event_id;      /* "ae_…", or NULL when skipped */
    char *status;              /* "created" | "skipped_cooldown" */
    char *auth_api_key;        /* e.g. "verified" */
    char *auth_hmac_signature; /* "verified" | "missing" | "invalid" | "skipped" */
    long cooldown_seconds;     /* the unit's cooldown (0 = none); -1 if the server did not say */
    long retry_after_seconds;  /* only when skipped; otherwise -1 */
} sisa_alert_result_t;

typedef enum {
    SISA_ALERT_OK = 0,
    SISA_ALERT_ERR_INVALID_INPUT = 1, /* rejected before any network call */
    SISA_ALERT_ERR_NETWORK = 2,       /* no response: network failure or timeout */
    SISA_ALERT_ERR_HTTP_STATUS = 3,   /* the server answered with a non-2xx status */
    SISA_ALERT_ERR_PARSE = 4,         /* a 2xx that is not an alert response */
    SISA_ALERT_ERR_NO_MEMORY = 5
} sisa_alert_status_t;

/* Populated on failure. Owned heap-allocated fields; free with
 * sisa_alert_error_free. */
typedef struct {
    sisa_alert_status_t code;
    long http_status;    /* HTTP status when a response arrived, otherwise 0 */
    /* Nonzero for network failures, timeouts, 429 and 5xx. Zero otherwise:
     * resending the same request cannot succeed (401/422) or must stop for
     * good (410: the organization was canceled). */
    int retryable;
    char *message;       /* human-readable; NULL only if memory ran out */
    char *error_code;    /* SISA's error.code ("UNAUTHORIZED", "WEBHOOK_SIGNATURE_MISSING",
                            "ORGANIZATION_CANCELED", "VALIDATION_ERROR", …), or NULL */
    char *request_id;    /* SISA's request_id (for support), or NULL */
    char *response_body; /* raw response body, or NULL */
} sisa_alert_error_t;

/* Sends one alert. api_key must be a Situation Unit's Webhook API Key (not
 * an organization API key). level must be one of "low", "medium", "high",
 * "critical". title is 1-255 characters, description 1-1000.
 *
 * On success returns SISA_ALERT_OK and fills *out_result (free it with
 * sisa_alert_result_free). On failure returns a nonzero status and fills
 * *out_error (free it with sisa_alert_error_free). Exactly one of
 * out_result / out_error is populated. Neither pointer may be NULL.
 *
 * This function never retries by itself, and does not follow redirects. */
sisa_alert_status_t sisa_alert_send(
    const char *api_key,
    const sisa_alert_options_t *options, /* may be NULL for defaults */
    const char *situation_unit_id,
    const char *level,
    const char *title,
    const char *description,
    sisa_alert_result_t *out_result,
    sisa_alert_error_t *out_error
);

/* Safe to call on a zeroed or already-freed struct. */
void sisa_alert_result_free(sisa_alert_result_t *result);
void sisa_alert_error_free(sisa_alert_error_t *error);

#ifdef __cplusplus
}
#endif

#endif /* SISA_ALERT_SDK_H */
