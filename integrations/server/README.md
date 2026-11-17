# zkcard-verifier

Issues zkCard proof requests and verifies the phone's answers; a local demo.
Its page creates a request, shows it as a link and a QR code, and shows the outcome: the card's nullifier in the requested scope and the BIN attributes asked for.

```bash
make app-keys            # once; then build and install the app with these keys
make server              # http://localhost:8080, also on the phone through adb reverse
```

The server verifies with the app's own verifying keys, from `make app-keys`; keys prepared separately need not match the app's proving keys.
Open the page on the phone (single device) and tap "Open in zkCard", or open it on the computer and scan the QR code with the phone's camera app.

## Protocol

```text
browser                     server                                 zkCard
-------                     ------                                 ------
POST /requests  ---------->  issues a challenge under its origin
                <----------  {id, url, link, qr_svg}
                                                      <----------  GET <url>
                             {"challenge": hex}       ---------->  consent, tap, prove
                                                      <----------  POST <url>?rid=..&index=..
                             verifies                 ---------->  {"verified": true}, or an error
GET /requests/{id}/status -> {"state", "nullifier", "bin"}
```

The phone fetches the request and answers it at the same URL.

### Phone interface

`zkcard://request?u=<percent-encoded request URL>` opens a request in zkCard.

`GET <url>` replies `200 {"challenge": "<hex>"}`, `emv::Challenge::to_bytes`.
Read it with `Challenge::from_bytes(bytes, origin)`, where `origin` is the request URL's `host`, or `host:port` for a port other than the scheme's default, lowercased.
The origin comes from the URL the phone fetched, never from a response body.

`POST <url>?rid=<5 bytes hex>&index=<1 byte hex>` answers it.
The body is `emv::Proof::to_bytes`; `rid` and `index` are the card's RID and CA Public Key Index `8F`.
The RID decides the scheme.

| Status | Meaning |
| --- | --- |
| 200 `{"verified": true}` | The proof verifies. |
| 400 | Malformed query; the request stays open. |
| 404 | No such request. |
| 410 | The request expired, or was answered. |
| 413 | Body over 1 MiB; the request stays open. |
| 422 `{"error": "…"}` | The proof doesn't verify. The request is used up. |

zkCard accepts `https` from any host and plain `http` only from `localhost` and `127.0.0.1`, the computer at the other end of `adb reverse`.
It follows no redirects, and refuses a challenge whose month is not the phone's current month or one next to it.

### Page interface

`POST /requests` with `{"scope": "unlinkable" | "verifier" | {"event": "<name>"}, "disclose": ["country", "card_type", "brand", "commercial"]}` issues a request, valid for `--ttl` seconds.
An event's id is the SHA-256 of its name.
It replies `{"id", "url", "link", "qr_svg"}`; `id` is 32 random bytes in hex.

`GET /requests/{id}/status` replies `{"state": "pending" | "verifying" | "verified" | "rejected" | "expired"}`, with `nullifier` (hex, or `null` for an unlinkable scope) and `bin` (each attribute not asked for is `null`) when verified, and `error` when rejected.

Requests live in memory: `emv::Challenge<Issued>` can't be serialized.

## Test

Run `$ make test-server` from the repository root.
