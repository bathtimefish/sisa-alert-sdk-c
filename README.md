# sisa-alert-sdk (C / C++)

C99 client for the alert webhook (`POST /alert`) of [SISA](https://sisa.jp), an
incident-response service for work sites. Use it to send alerts from sensors, IoT
gateways and monitoring systems to a SISA Situation Unit. The header works from C++ too.

- Depends on libcurl (HTTP) and OpenSSL (HMAC-SHA256).
- Signs every request (HMAC-SHA256) over the exact bytes it sends.
- API reference: <https://docs.sisa.jp/api/alert> · Design guide: <https://docs.sisa.jp/api/alert-design>
- For microcontrollers (ESP32 and the like) see the Arduino SDK instead.

日本語: [README-ja.md](README-ja.md)

## Build

Requires CMake 3.16+, libcurl and OpenSSL development packages
(Debian/Ubuntu: `libcurl4-openssl-dev libssl-dev`).

```sh
cmake -S . -B build
cmake --build build
ctest --test-dir build      # against a local HTTP server (no external network; POSIX only)
```

As part of your own CMake project (examples and tests are then off by default):

```cmake
add_subdirectory(third_party/sisa-alert-sdk-c)   # or FetchContent
target_link_libraries(your_app PRIVATE sisa_alert_sdk)
```

## Usage

```c
#include "sisa_alert_sdk.h"

#include <curl/curl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(void) {
    curl_global_init(CURL_GLOBAL_DEFAULT); /* once per program */

    sisa_alert_result_t result;
    sisa_alert_error_t error;
    sisa_alert_status_t status = sisa_alert_send(
        getenv("SISA_WEBHOOK_KEY"), /* the Situation Unit's Webhook API Key */
        NULL,                       /* default options */
        "su_...",
        "high",                     /* "low" | "medium" | "high" | "critical" */
        "Water level above the warning line (2.31 m)",
        "Warning line: 2.00 m. Gauge #3. Please check the pump on site.",
        &result, &error);

    if (status == SISA_ALERT_OK) {
        if (strcmp(result.status, "skipped_cooldown") == 0) {
            /* Not an error, but the alert was NOT recorded and nobody was notified.
             * If the condition still holds after result.retry_after_seconds, send the current state again. */
        }
        sisa_alert_result_free(&result);
    } else {
        if (error.retryable) {
            /* network failure, timeout, 429 or 5xx: retry later with backoff */
        } else {
            /* 401 / 422: fix the key, the signature or the input. 410: stop sending for good */
        }
        fprintf(stderr, "%s\n", error.message ? error.message : "error");
        sisa_alert_error_free(&error);
    }

    curl_global_cleanup();
    return status == SISA_ALERT_OK ? 0 : 1;
}
```

Keep the Webhook API Key out of your source code (read it from an environment variable
or a protected file) and out of your logs.

## API

### `sisa_alert_send(api_key, options, situation_unit_id, level, title, description, &result, &error)`

`api_key` is the target Situation Unit's Webhook API Key (not an organization API key).
`title` is 1–255 characters, `description` 1–1000; all strings are UTF-8. Returns
`SISA_ALERT_OK` and fills `result`, or another status and fills `error`. Free whichever
was filled with `sisa_alert_result_free` / `sisa_alert_error_free`.

`sisa_alert_options_t` (pass `NULL`, or zero-initialize, for the defaults):

| Field | Default | |
|---|---|---|
| `base_url` | `https://api.sisa.jp` | Must be `https` (plain `http` is accepted for loopback only). |
| `disable_signing` | `0` | Requests are signed (`X-Sisa-Signature-256`) unless this is nonzero. Situation Units verify the signature by default; set it only for a unit with signature verification disabled. |
| `timeout_ms` | `10000` | Per-request timeout. |

`sisa_alert_result_t`:

| Field | |
|---|---|
| `status` | `"created"`, or `"skipped_cooldown"` (suppressed by the unit's cooldown; not recorded). |
| `alert_event_id` | `"ae_…"`, or `NULL` when skipped. |
| `cooldown_seconds` | The unit's cooldown (`0` = none; `-1` if not reported). |
| `retry_after_seconds` | Only when skipped: seconds until the next alert is accepted. Otherwise `-1`. |
| `auth_api_key`, `auth_hmac_signature` | As reported by the server. |

`sisa_alert_error_t`:

| Field | |
|---|---|
| `code` | `SISA_ALERT_ERR_INVALID_INPUT` (nothing was sent), `_NETWORK` (no response: failure or timeout), `_HTTP_STATUS` (non-2xx), `_PARSE` (a 2xx that is not an alert response), `_NO_MEMORY`. |
| `http_status` | HTTP status when a response arrived, otherwise `0`. |
| `retryable` | Nonzero for network failures, timeouts, `429` and `5xx`. |
| `error_code` | SISA's `error.code`: `UNAUTHORIZED`, `WEBHOOK_SIGNATURE_MISSING`, `ORGANIZATION_CANCELED`, `VALIDATION_ERROR`, … or `NULL`. |
| `request_id` | SISA's `request_id` (quote it when contacting support), or `NULL`. |
| `message`, `response_body` | Human-readable message; raw response body or `NULL`. |

The function never retries by itself; retry policy (backoff, how long to keep an alert)
belongs to your device or system. Call `curl_global_init()` once before the first call;
after that `sisa_alert_send` may be called from several threads.

## Notes

- The cooldown applies per Situation Unit and ignores `level`: an escalation sent inside
  the window is skipped like any other alert. Resend the current state after `retry_after_seconds`.
- `/alert` has no monthly quota, but a burst from one source can get `429`.
- The request body is built exactly once (plain UTF-8); those same bytes are signed and sent.
- Redirects are not followed.

## License

[MIT](LICENSE)
