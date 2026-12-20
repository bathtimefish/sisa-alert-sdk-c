/* Sends one REAL alert (the project's members get a push notification): use a
 * Situation Unit set up for testing.
 *
 * Usage: SISA_WEBHOOK_KEY=... SISA_SU_ID=su_... ./send_alert_example */
#include "sisa_alert_sdk.h"

#include <curl/curl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(void) {
    const char *api_key = getenv("SISA_WEBHOOK_KEY"); /* the Situation Unit's Webhook API Key */
    const char *su_id = getenv("SISA_SU_ID");
    if (!api_key || !su_id) {
        fprintf(stderr, "Set SISA_WEBHOOK_KEY and SISA_SU_ID first.\n");
        return 1;
    }

    curl_global_init(CURL_GLOBAL_DEFAULT);

    sisa_alert_result_t result;
    sisa_alert_error_t error;
    sisa_alert_status_t status = sisa_alert_send(
        api_key,
        NULL, /* default options */
        su_id,
        "low", /* "low" | "medium" | "high" | "critical" */
        "[TEST] sisa-alert-sdk-c example",
        "Sent from the sisa-alert-sdk-c example program.",
        &result,
        &error
    );

    int rc = 0;
    if (status != SISA_ALERT_OK) {
        /* error.retryable: network failure, timeout, 429 or 5xx -> retry later with backoff.
         * Otherwise fix the key, the signature or the input (401 / 422), or stop sending (410). */
        fprintf(stderr, "sisa_alert_send failed: %s (%s)\n", error.message ? error.message : "?",
                error.retryable ? "retryable" : "not retryable");
        if (error.request_id) fprintf(stderr, "request_id: %s\n", error.request_id);
        sisa_alert_error_free(&error);
        rc = 1;
    } else {
        if (strcmp(result.status, "skipped_cooldown") == 0) {
            /* Not an error, but the alert was NOT recorded and nobody was notified. */
            printf("skipped by the cooldown; next alert is accepted in %ld s\n", result.retry_after_seconds);
        } else {
            printf("created: %s\n", result.alert_event_id ? result.alert_event_id : "(null)");
        }
        printf("auth_status.hmac_signature: %s\n", result.auth_hmac_signature);
        sisa_alert_result_free(&result);
    }

    curl_global_cleanup();
    return rc;
}
