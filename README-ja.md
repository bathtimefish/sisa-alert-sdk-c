# sisa-alert-sdk（C / C++）

現場のインシデント対応サービス [SISA](https://sisa.jp) のアラート Webhook（`POST /alert`）を呼ぶ、
C99 のクライアントです。センサー・IoT ゲートウェイ・監視システムから、SISA の監視ユニットへ
アラートを送るのに使います。ヘッダーは C++ からも使えます。

- libcurl（HTTP）と OpenSSL（HMAC-SHA256）を使います。
- 送るバイト列そのものに、毎回 HMAC-SHA256 の署名を付けます。
- API の仕様: <https://docs.sisa.jp/api/alert> ／ 設計ガイド: <https://docs.sisa.jp/api/alert-design>
- マイコン（ESP32 など）には、Arduino 向けの SDK を使ってください。

English: [README.md](README.md)

## ビルド

CMake 3.16 以上と、libcurl・OpenSSL の開発用パッケージが必要です
（Debian／Ubuntu: `libcurl4-openssl-dev libssl-dev`）。

```sh
cmake -S . -B build
cmake --build build
ctest --test-dir build      # 手元の HTTP サーバーを相手にします（外部とは通信しません・POSIX だけ）
```

ご自分の CMake プロジェクトに組み込むとき（このときサンプルとテストは既定でオフです）:

```cmake
add_subdirectory(third_party/sisa-alert-sdk-c)   # または FetchContent
target_link_libraries(your_app PRIVATE sisa_alert_sdk)
```

## 使い方

```c
#include "sisa_alert_sdk.h"

#include <curl/curl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(void) {
    curl_global_init(CURL_GLOBAL_DEFAULT); /* プログラムで 1 回 */

    sisa_alert_result_t result;
    sisa_alert_error_t error;
    sisa_alert_status_t status = sisa_alert_send(
        getenv("SISA_WEBHOOK_KEY"), /* 監視ユニットの Webhook API Key */
        NULL,                       /* 既定のオプション */
        "su_...",
        "high",                     /* "low" | "medium" | "high" | "critical" */
        "水位が警戒値を超えました(2.31 m)",
        "警戒値 2.00 m。水位計 3 番。現地でポンプの運転を確認してください。",
        &result, &error);

    if (status == SISA_ALERT_OK) {
        if (strcmp(result.status, "skipped_cooldown") == 0) {
            /* エラーではありませんが、アラートは記録されず、誰にも通知されていません。
             * result.retry_after_seconds の後もまだ異常が続いていれば、いまの状況を送り直します。 */
        }
        sisa_alert_result_free(&result);
    } else {
        if (error.retryable) {
            /* 通信の失敗・タイムアウト・429・5xx: 間隔を空けて送り直す */
        } else {
            /* 401・422: キー・署名・入力を直す。410: 送信を止める */
        }
        fprintf(stderr, "%s\n", error.message ? error.message : "error");
        sisa_alert_error_free(&error);
    }

    curl_global_cleanup();
    return status == SISA_ALERT_OK ? 0 : 1;
}
```

Webhook API Key はソースコードに書かず（環境変数や保護したファイルから読みます）、ログにも出さないでください。

## API

### `sisa_alert_send(api_key, options, situation_unit_id, level, title, description, &result, &error)`

`api_key` は送り先の監視ユニットの Webhook API Key です（組織の API キーではありません）。
`title` は 1〜255 文字、`description` は 1〜1000 文字で、文字列はすべて UTF-8 です。
成功すると `SISA_ALERT_OK` を返して `result` を埋め、失敗するとそれ以外を返して `error` を埋めます。
埋まったほうを `sisa_alert_result_free`／`sisa_alert_error_free` で解放してください。

`sisa_alert_options_t`（`NULL` を渡すか、ゼロで初期化すると既定になります）:

| フィールド | 既定 | |
|---|---|---|
| `base_url` | `https://api.sisa.jp` | `https` だけ（`http` はループバックに限り使えます）。 |
| `disable_signing` | `0` | 0 以外にしない限り、署名（`X-Sisa-Signature-256`）を付けます。監視ユニットは既定で署名を検証します。署名検証を無効にした監視ユニットのときだけ指定してください。 |
| `timeout_ms` | `10000` | 1 回のリクエストのタイムアウト。 |

`sisa_alert_result_t`:

| フィールド | |
|---|---|
| `status` | `"created"`、または `"skipped_cooldown"`（監視ユニットのクールダウンで受け付けなかった。記録されません）。 |
| `alert_event_id` | `"ae_…"`。スキップされたときは `NULL`。 |
| `cooldown_seconds` | 監視ユニットのクールダウンの秒数（`0` はなし・応答に無ければ `-1`）。 |
| `retry_after_seconds` | スキップされたときだけ: 次のアラートが受け付けられるまでの秒数。それ以外は `-1`。 |
| `auth_api_key`・`auth_hmac_signature` | サーバーが返した値。 |

`sisa_alert_error_t`:

| フィールド | |
|---|---|
| `code` | `SISA_ALERT_ERR_INVALID_INPUT`（何も送っていません）・`_NETWORK`（応答なし: 通信の失敗・タイムアウト）・`_HTTP_STATUS`（2xx 以外）・`_PARSE`（2xx だがアラートの応答ではない）・`_NO_MEMORY`。 |
| `http_status` | 応答があったときの HTTP ステータス。無ければ `0`。 |
| `retryable` | 通信の失敗・タイムアウト・`429`・`5xx` のとき 0 以外。 |
| `error_code` | SISA の `error.code`: `UNAUTHORIZED`・`WEBHOOK_SIGNATURE_MISSING`・`ORGANIZATION_CANCELED`・`VALIDATION_ERROR` など。無ければ `NULL`。 |
| `request_id` | SISA の `request_id`（問い合わせのときに添えてください）。無ければ `NULL`。 |
| `message`・`response_body` | 人が読むためのメッセージ／応答の本文（無ければ `NULL`）。 |

この関数は自分では再送しません。再送の方針（間隔・どれだけ古いアラートまで送るか）は、
機器やシステムの側で決めてください。最初の呼び出しの前に `curl_global_init()` を 1 回呼んでください。
その後は、複数のスレッドから `sisa_alert_send` を呼べます。

## 知っておくこと

- クールダウンは監視ユニットごとに働き、`level` を見ません。クールダウン中は、重要度が上がったアラートも
  スキップされます。`retry_after_seconds` の後に、いまの状況を送り直してください。
- `/alert` に月間の回数の上限はありませんが、同じ接続元から短い時間に大量に送ると `429` が返ることがあります。
- リクエストの本文は 1 回だけ組み立て（UTF-8 のまま）、その同じバイト列に署名して送ります。
- リダイレクトは追いません。

## ライセンス

[MIT](LICENSE)
