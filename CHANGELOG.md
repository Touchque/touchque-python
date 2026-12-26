# Changelog

All notable changes to this project will be documented in this file. The
format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [6.2.1] — 2026-12-26

### Changed
- Docs: error codes are 9 characters, XXX-XXX-XXX.
- Docs: Touchque turns modules on. A `feature_not_in_plan` refusal now says to ask Touchque support (support.touchque.com), not that an owner or admin adds the module in the dashboard.

## [6.2.0] — 2026-12-08

### Added
- **Request ids and case codes on every error.** Every API request sends `X-Request-Id`: the id your new `Config(request_id=...)` callable returns, when it is 1-64 of `A-Z a-z 0-9 . _ -`, else `rq_` and 16 random characters. `TouchqueAPIException.request_id` is the answer's `X-Request-Id` header, else a 5xx body's `requestId`, else the id sent; `TouchqueNetworkException.request_id` is the id sent. `TouchqueAPIException.case_code` now also carries a 5xx answer's error case code (`TQ-…`, `OR-…`); it stays a free string. `TouchqueAgent` calls send and read the header too. README: "Case codes and request ids" under "Errors".

## [6.1.0] — 2026-12-01

### Added
- **Action type categories.** `action_types.define(type, category=...)` takes one of `ACTION_TYPE_CATEGORIES` (`sign_in`, `payment`, `transfer`, `account`, `security`, `data_access`, `admin`, `other`; case does not matter, stored lower-case), which groups the action type statistics in the dashboard: `None` clears it, leaving it out keeps it, any other value raises `TouchqueAPIException` (400 `invalid_request`, `data['field'] == 'category'`). `define()` and `list()` return `ActionType` (a TypedDict, exported from `touchque`) with `category` (a string or `None`); `touchque.testing.FakeTouchque` checks and keeps it like the API.
- **`riskLevel`: how risky Touchque's risk engine found a request, in one word** (`low`, `medium`, `high`, `critical`, `unknown`, `unavailable`), in the answers of `login.request()`, `login.status()`, `webauthn.primary_verify()`, `offline.challenge()`, `offline.verify_totp()` and `recovery.start()`, and in the login-result webhooks (documented on `Webhook.verify()`). `riskScore`, where an answer still has it, is documented as what it is: a capped sum of the risk flags' weights, not a probability; compare `riskLevel` instead. Absent from older servers.
- **One sign-in across calls.** `risk.check()` returns the check's `correlationId` (`parse_risk_check` keeps it only in the shape Touchque takes back), and `webauthn.primary_verify()` answers one with `requiresStepUp`. `login.request(..., parent_correlation_id=...)` links the push that follows to either, for the same user within 10 minutes, so the risk engine reads them as one sign-in; Touchque ignores any other value. `login.request(..., passkey_capable=True)`: your page can run a passkey ceremony for the request, so when the risk check asks for a phishing-resistant approval and the user has a passkey, the request waits for the passkey (`requiresPasskey`) instead of a push. Default False, sent only when True. `login.verify()` takes `device_risk_request_id`, `parent_correlation_id` and `passkey_capable` and passes them on.
- **The page's evidence on every channel.** `offline.challenge()`, `offline.verify_totp()`, `webauthn.primary_verify()` and `recovery.start()` take `device_risk_request_id`, `device_risk`, `client_signals`, `security_changes` and `context`, as `login.request()` does, so your workspace's access rules, Actions and Device risk see the same evidence there; they answer `caseCode` and `riskLevel`, and the offline QR and code and passkey sign-in `reasons`. `webauthn.primary_verify()` also takes `client_ip` and `user_agent` (Touchque reads them; the SDK did not send them), and `offline.verify_totp()` takes `user_agent`.
- **The adapters forward the page's Device risk identification, link the silent check and say they can run a passkey, by themselves.** `require_touchque` (Flask, Django) and `RelayHandler` (the Flask Blueprint, the Django URLs, the FastAPI router) read the body's `touchque_request_id` (the field the Device risk tag fills: Flask `request.form` or a JSON body, Django `request.POST` or a JSON body, the relay's JSON body) first, then the `X-Touchque-Device` header (`DEVICE_HEADER`, sent by `@touchque/web`); FastAPI's `RequireTouchque` reads the header only, so your route still gets the body. A new attempt sends it as `device_risk_request_id` on the push and on the silent check (`risk.check`); polls send nothing. The push after a silent check that asked names the check's `correlationId` as `parent_correlation_id`. New options on all of them: `device_risk` (`False` forwards nothing, or a callable given the framework's request: your own source; async on FastAPI; type `DeviceRiskSource`) and `device_risk_required` (the route's pages always carry the tag: a request without the identification is sent as `''`, measured only). The relay sends `passkeyCapable: True` on POST /login (it mounts the passkey step's routes); `require_touchque` and `RequireTouchque` take `passkey_capable` (default False). Passkey sign-in (`POST /passkey/authenticate/verify`) forwards the identification and the end user's address and browser; the offline routes forward nothing (Touchque links the push the QR follows). For `run_guard`: `device_risk` (the identification as it came) and `passkey_capable`; `guard_input_from_headers` also returns `device_risk` (the header as it came); `steps.start()` and `Touchque.start()` take `device_risk_request_id`, `parent_correlation_id` and `passkey_capable`. `DEVICE_RISK_FIELD` names the field; `device_risk_input()` and `device_risk_field()` (in `touchque.guard`) are the helpers the adapters use.
- `offline.challenge()` and `offline.verify_totp()` take `passkey_capable` (sent only when True): only then does a passkey the risk check asks for refuse the QR or the code with 403 `passkey_required` (`reason` `'risk'`); otherwise the QR keeps a number to match.
- **New refusals.** `TouchqueRiskUnavailableException` (503 `risk_unavailable`, exported from `touchque`): the risk check could not answer and your workspace's setting for that refuses the sign-in. A `TouchqueAPIException` with `retryable = True` and `retry_after` (the API's, else 30 seconds); `TouchqueAPIException.retryable` is `False` otherwise. `TouchqueErrorCodes` names it and the other refusals to branch on: `phone_not_attested`, `passkey_required` (`reason` `'action'`: one of your Touchque Actions, or `'risk'`), `blocked` (`reason` `'action'`, `'risk'`…) and `requested_by_not_allowed`. `offline.verify()` and `offline.verify_totp()` return the 403 ones as `{'approved': False, 'reason', 'detail'?}`: the code is `reason`, the API's `reason` is `detail` (new key), with the refusal's `caseCode`; `risk_unavailable` raises.
- `touchque.testing.FakeTouchque` answers `riskLevel` like the API (`risk_level`; `'low'` by default, `'medium'` with `number_match`) on the push, its status and the offline QR and code, and each silent sign-in check answers its own `correlationId`.

### Changed
- **`device_risk_request_id` is sent whenever it is a string, `''` included, cut to 64 characters**, by `login.request()` and `risk.check()` (and by the four calls above). An empty one was dropped before; Touchque now reads `''` as "the page should have carried an identification and did not" (`device_identification_missing`, measured only). Pass the `touchque_request_id` field or the `X-Touchque-Device` header as it came, and leave the option out (`None`) on pages without the Device risk tag.
- `offline.verify()` and `offline.verify_totp()`: a refusal in the API's `{code, reason}` shape (`passkey_required`, `phone_not_attested`, `blocked`) is now `reason` with the API's `reason` as `detail`; before, `reason` held the API's `reason` (`'action'`), so a guard did not see `passkey_required`.
- README: "Risk level, Device risk and one sign-in across calls", the new refusals under "Errors", and the fake's `riskLevel` under "Testing your routes".
- **The guards answer `risk_unavailable` with when to try again.** When the risk check gave no verdict and the workspace refuses then, `run_guard` and the Flask, Django and FastAPI adapters and the relay answer 503 `{"touchque": {"state": "blocked", "reason": "unavailable", "retryAfter": ..., "caseCode": ...}}` with a `Retry-After` header; before, the same 503 had neither, and it was logged as an error. `start()` raises the `TouchqueRiskUnavailableException`.

### Fixed
- `offline.verify_totp()`: a refused code's `detail` now comes from the API's `blockedBy` (`'action'` or `'risk'` with `passkey_required`; `'action'`, `'geo_policy'`, `'access_policy'`, `'automated_client'` with `blocked`), as `POST /offline/totp/verify` answers, so it is set against the real API (it read only `reason`, which the API keeps as the code there). Without `blockedBy`, an API `reason` other than the code is still the `detail`.

## [6.0.0] — 2026-11-24

### Removed
- **Device risk moved to its own SDK, `touchque-device-risk`** on PyPI (`import touchque_device_risk`; breaking: ships as 6.0.0). `client.device_risk` (`check`, `get_event`, `search_events`), `parse_device_risk_check`, `DEVICE_RISK_EVENTS`, `DEVICE_RISK_REPORTS` and `WebhookEvents.DEVICE_RISK_SIGNAL` / `DEVICE_RISK_ALERT` are gone from `touchque`; install `touchque-device-risk` (`TouchqueDeviceRisk(Config(api_key=..., api_secret=...))`, the same calls plus `activity()`, and `DeviceRiskWebhookEvents`). `login.request()` and `risk.check()` still take `device_risk` and `device_risk_request_id` and pass them through untouched.

### Breaking
- **Outage codes are bound to one scope (Touchque API, 2026-11-11).** `offline.totp_verifiers(external_usernames, scope, from_step=None, steps=None)` takes `scope` (required): a mapping `{'id', 'name'}`, the organization or your own outage server the codes are for. Touchque now returns digests of that scope's own outage codes, never of the normal time-based code, so a list fetched for one scope is worthless for any other scope and `verify_totp()` never accepts its codes. The user's phone shows the scope's code under the normal time-based code ("<name>: code for when Touchque can't be reached") once a call has named the scope for them; tell your users to type that code during an outage. The answer carries `scope` and `digestsPerStep` (1: one digest a step, PBKDF2-SHA256 2,000 iterations, 6 bytes); `match_totp_verifier()` reads `digestsPerStep` (two a step for answers without it). A call without a scope is refused with 400 `scope_required`; quotas are per scope (429 `scope_quota_exceeded`) and per workspace (429 `integration_quota_exceeded`).

### Added
- **Offline sign-in packs: a device's next offline sign-ins** (a laptop, a kiosk, a field tablet with no network). `offline.issue_device_pack(external_username, scope, account, count=None, valid_days=None)` (`POST /offline/device-packs`, `scope` a mapping `{'id', 'name'}`) returns the slots (`index`, `salt`, `digest`, `qr`: a `TQ4:` QR only the person's phone opens, `qrTerminal`), the `kdf` and `validUntil`; nothing in it can produce a code. `offline.revoke_device_scope(scope_id, external_username=None, reason=None)` stops a lost, stolen or reinstalled device, `offline.report_device_pack_use(scope_id, external_username, used)` sends the slots used offline (`[{'index', 'at'}]`, `at` a datetime or an ISO 8601 string) once it is back online. `Offline.verify_device_code(kdf, slot, code)` checks a typed 10-character code on the device with no network: PBKDF2-SHA256 over salt || ":" || index, compared in constant time; a malformed code is refused without computing. `Offline.normalize_device_code()`, `Offline.format_device_code()` (`XXXXX-XXXXX`). Requires the workspace policies `offlineSignEnabled` and `offlineDevicePacksEnabled`. Tested against the shared vectors (`fixtures/offline-device-vectors.json`).
- Offline challenge: `offline.challenge(..., qr_format='compact')` (a smaller `TQ3:` QR for terminals and small screens: the same challenge and the same 7-character code, without the location block, so put what the phone should show in `details`) and `include_qr_terminal=True`. The answer's `qrFormat` says the format of `qr`, and `qrTerminal` is the QR drawn with Unicode half blocks, ready to print in a terminal.

## [5.5.0] — 2026-11-17

### Added
- **Touchque Login: moving your customers in from your own user database.** Customers keep their passwords and move in one by one. Until then Touchque POSTs to your endpoint, signed like its webhooks (`tenant`, `timestamp` and `jti` included, so `client.webhook.verify(...)` checks it): `user_store.verify_password` {email, password} at a password sign-in of an address with no account here, or with one moved in without a password; `user_store.get_user` {email} at "forgot password", an email code or a sign-up of an address with no account here; `user_store.ping` for the test. Answer within 5 seconds with 200 `{"user": {"id", "email", ...}}` (`email` the address asked about, `id` kept as `externalId`) or `{"user": null}` (or 404), the same for an unknown address and a wrong password. Anything else is "unavailable": the sign-in is not refused as a wrong password, and 5 in a row pause asking for a minute. A password checked this way is kept by Touchque, and your endpoint is not asked about that customer again.
  - `identity.get_user_store()`: `GET /identity/user-store`, the answer as sent: `url`, `enabled`, `active` (enabled and passwords on), `movedIn`, `lastCall` (`at`, `event`, `ok`, `status`, `ms`, `error`, or `None`), `paused`, `updatedAt`, `signing`.
  - `identity.set_user_store(url=None, enabled=None)`: `PUT /identity/user-store` with only the fields given (`None` is not sent; a field left out keeps its value). `url` is needed the first time, when `enabled` left out is `True`. Answers like `get_user_store` (201 the first time). 409 `passwords_off` while passwords are off; 400 `invalid_request` (`field` `url`) for a missing or unusable `url` (https, no user name or password).
  - `identity.test_user_store(url=None)`: `POST /identity/user-store/test`, one signed `user_store.ping` to `url`, or to the endpoint set when `url` is `None` or empty: `{ok, error, ms}`. A test is never paused and does not count toward a pause.
  - `identity.remove_user_store()`: `DELETE /identity/user-store`. Returns `{}` (204), also when none is set; accounts already moved in stay. A 404 (`not_enabled`) from any of the four means Touchque Login is not set up for the workspace.
  - Passwords can be turned off for a tenant: `update_tenant(signInMethods={'password': False, 'emailCode': True})` (sign-in with a passkey or an email code; 400 `invalid_request` without the email code, 409 `user_store_on` while moving users in is on). A `signInMethods` without `password` keeps it as it is.
- **Touchque Login: passkey domain.** `identity.set_passkey_domain(domain)` (`PUT /identity/tenant` with `{"passkeyDomain": domain}`; answers the tenant, whose `passkeyDomain` `get_tenant()` also gives) sets the domain customer passkeys are made for (their relying party ID), so they keep working on every sign-in host under it: one of your verified custom domains, or a domain above one of them that your organization verified (Organization → Domains: `acme.com` for `login.acme.com`). `None` clears it: each passkey belongs to the host it was made on. A change that would leave existing customer passkeys behind raises `TouchqueAPIException` 409 `passkeys_exist` (`data['count']`); other refusals are 400 `invalid_request` with `data['field']` `passkeyDomain` (not a domain), 409 `not_your_domain` and 409 `organization_unavailable` (try again). Before Touchque Login is set up for the workspace, it is 400 `invalid_request` with `data['field']` `slug` (set it up first: `update_tenant(slug=..., displayName=...)`).
- **Custom domains.** `identity.custom_domains.overview()` returns the whole list answer, a `CustomDomainsOverview` (a `TypedDict` of the plain JSON, exported from `touchque`): `domains`, `verifiedDomains` (your organization's verified domains, `None` when they could not be read) and `slugPasskeys` (customer passkeys made on `{slug}.login.touchque.com`, which do not work on a custom domain); `custom_domains.list()` still returns only `domains`. `identity.custom_domains.verify(domain_id)` (`POST /identity/custom-domains/{id}/verify`) checks a domain now: its DNS TXT record (a domain under one your organization verified needs none) and its DNS. Custom-domain answers carry `dns`, what the domain's DNS said at the last check (`None` before one): `at`, `expected`, `points` (`here`, `elsewhere` or `nowhere`), `cname`, `addresses`, `cloudflareProxy`, `caa`, `caaBlocks` and `problems` (`dns_missing`, `points_elsewhere`, `cloudflare_proxy`, `caa_blocks`); and `autoCheckUntil`, until when Touchque checks it by itself (72 hours after it was added).
- README, Touchque Login: custom domains (create, verify, get, overview), the passkey domain, and moving customers in from your user database (the requests, the answer, a Flask endpoint, get / set / test / remove).

### Fixed
- `identity.custom_domains.get(domain_id)` asked for `GET /identity/custom-domains/{id}`, which the API does not have, so it never returned a domain. It now finds the domain in the list and, when there is none, raises a `TouchqueAPIException` like the API's own 404: `status` 404, message and `data['error']` `not_found`, `data['message']` a sentence.
- `webhook.verify` raised `UnicodeEncodeError` for a correctly signed body with an unpaired UTF-16 surrogate in a string (`"\ud800"`, which a customer can type into a password the user store forwards). Its canonical form now writes one as `JSON.stringify` does (the escape `\ud800`), so such a body verifies exactly as Touchque signed it, and the payload it returns has U+FFFD in its place, so every string can be encoded and read (`call['password']`). A body changed after signing, or a wrong signature, is still refused. Checked against the backend's own user-store requests (`fixtures/user-store-vectors.json`: unpaired surrogates, U+2028/U+2029, `<>&`, NUL and other control characters, quotes and backslashes, emoji).
- `webhook.verify` raised `UnicodeEncodeError` for a signature holding an unpaired surrogate, `RecursionError` for a body nested too deep, and `ValueError` for a number too long for Python 3.11+, instead of `TouchqueWebhookSignatureException`.

## [5.4.0] — 2026-11-16

### Added
- **2FA setup context: where a first-time linking QR was asked for.** Before it links, the phone shows where the QR was asked for (IP address, city and country, browser and OS, time), so a person tricked into scanning someone else's QR sees that place and device; the Touchque API records it from the request that made the QR, never in the QR. `auth.generate_secret(user, *, client_ip=None, user_agent=None)` and `auth.reset_secret(user, *, client_ip=None, user_agent=None)` take the browser's IP address and User-Agent (keyword-only) and send them as `clientIp` / `userAgent`, each only when given (not `None` or empty), as it is: no trimming, length cap or check, as for `login.request`. The API records them with the new QR for both calls (a reset's QR keeps its own request's, and one without them has no setup context, not the old QR's), keeps what it can use (a port dropped, a loopback address or one that is not an IP address ignored, the User-Agent without control characters and cut at 512 characters) and never refuses a request for them. The step-up guard (`run_guard`, `client.start`, and the Flask, Django and FastAPI decorators) sends its first-time QR request, and the new one after a 409 or for a QR about to expire (from the polling request), with the IP address and User-Agent it sends with the push; the relay's `POST /enroll/start` (and its reset after a 409) and the first-time QR of `POST /login` send the request's, as `POST /login` does. That is the framework's client address (`request.remote_addr`, `REMOTE_ADDR`, `request.client.host`, which werkzeug's `ProxyFix` or uvicorn's `--proxy-headers` set behind a proxy; the SDK never reads `X-Forwarded-For`), and nothing when the adapter has none. `auth.validate_secret` (`POST /auth/secret/validate`, the phone's public call after scanning, which your server does not need for the phone to show it) answers `setupContext` (always present): a `SetupContext` with `ip`, `location` (a `SetupLocation`: `city`, `country`, `countryCode`), `device` (a `SetupDevice`: `browser`, `os`, `model`), `requestedAt` (the ISO 8601 string as sent, not parsed) and `farFromPhone` (whether that place is far from the address that makes the call: called from your server, it compares with your server, not the phone), any value `None`; or `None` when the answer has none, `null` or not an object (a QR asked for with neither a usable IP address nor a User-Agent, an older QR, an API before this). It is read leniently by `parse_setup_context`: a missing value, `null` or one of the wrong type is `None` (`farFromPhone` only a boolean, `location` and `device` only objects), never an error, and unknown keys are dropped; the rest of the answer is as the API sent it, and an answer that is not an object is returned as it is. `SetupContext`, `SetupLocation` and `SetupDevice` are `TypedDict`s of that plain JSON (dict subclasses on Python 3.7), exported from `touchque` with `parse_setup_context`.
- **`touchque.testing.FakeTouchque`: 2FA setup context.** `setups` lists the first-time QRs made, a reset's included (`user`, `secret`, `clientIp` and `userAgent` as your app sent them or `None`, `requestedAt`, `expiresAt`), and `auth.validate_secret` answers like the API: 400 without a secret, 404 `not_found` for a secret never made or replaced by a newer one for its user, 409 `already_used` (with `usedAt`) once the user is linked, 410 `expired` (with `expiredAt`), else `valid` with the fake workspace's brand and `setupContext` by the API's rules: the IP address only when it is one (a port, brackets and `::ffff:` dropped) and not a loopback one, shown only when public (not private, carrier-grade NAT, unique-local or link-local), the User-Agent without control characters and at most 512 characters, `None` when neither is kept (a reset without them too, never the old QR's); the fake's GeoIP knows `203.0.113.7` (Berlin) and `198.51.100.23` (New York); `device` from a small User-Agent parse (Edge, Firefox, Chrome, Safari; iPadOS, iOS, Android, Windows, macOS, Linux; `model` for an iPhone or iPad); `farFromPhone` `None`. Its other answers are unchanged.

## [5.3.0] — 2026-11-15

### Added
- **Cross App Access (ID-JAG) sender-constrained with DPoP (RFC 9449).** `create_id_jag_dpop_key()` makes a P-256 key (`IdJagDpopKey`) and `id_jag_dpop_proof(key, url, *, method='POST', access_token=None, nonce=None)` a proof for one request (all exported from `touchque`): by default the POST to a token endpoint; `method` and `access_token` (`ath`: the token's SHA-256, base64url) for a request with the DPoP-bound access token, sent with `Authorization: DPoP <token>`; `nonce` for a server's `DPoP-Nonce`. `htm` is `method` trimmed of ASCII whitespace (space, tab, CR, LF, VT, FF; not NUL or U+00A0) and uppercased, `POST` when empty; a method with a character that is not an RFC 9110 token character raises `TouchqueConfigException`. An empty `access_token` or `nonce` is left out like `None`; a `nonce` is put in as given, without a syntax check. `htu` is the URL as `urllib.parse.urlsplit` splits it, with the scheme and host lowercased, user info and the default port (443 for https, 80 for http) dropped, `/` for an empty path, the path kept as given (no dot-segment removal, no re-encoding, `;params` kept) and no query or fragment, so a proof for a request made with requests needs the URL requests sends (see `requests.Request(method, url).prepare().url`). A `url` that is not a string, has no http or https scheme or no host, or that `urlsplit` refuses or whose port it cannot read (such as a port above 65535) raises `TouchqueConfigException`; nothing else in it is checked. The proof's `jwk` is the key's `kty`, `crv`, `x` and `y` only. Give the key as `dpop_key=` to `request_id_jag` (the proof goes to the identity provider, which binds the ID-JAG to it with `cnf.jkt`; `dpop_bound` says whether the returned ID-JAG carries that key's thumbprint) and to `redeem_id_jag` (a fresh proof for the authorization server's token endpoint). Their proofs are for the URL requests puts on the wire, so `htu` has the path requests sends: `requests.Request('POST', url).prepare().url` (dot segments removed, percent-escaped unreserved characters decoded, characters a path may not hold percent-encoded, the host IDNA-encoded), and the request target the installed requests sends for it (`HTTPAdapter.request_url`: before requests 2.34 a path that starts with `//` went out from one `/`, from 2.34 on as it is). When a token endpoint refuses with `use_dpop_nonce` (400 or 401 with that `error` in the JSON body, or 401 with `WWW-Authenticate: DPoP error="use_dpop_nonce"`) and its `DPoP-Nonce` header holds one valid nonce (RFC 9449 nonce syntax: printable ASCII except space, `"` and `\`; spaces and tabs around the value are not part of it; a header sent on several lines counts when each line carries the same valid nonce), both calls send the same request once more (the same form, the same client authentication) with a fresh proof (new `jti` and `iat`) that carries that nonce, and never a third time (RFC 9449 section 8); if that fails too, the usual `IdJagError` is raised. A `DPoP-Nonce` that is missing, empty, not valid nonce syntax or repeated with different values gets no retry: the usual `IdJagError` is raised, without that value. `WWW-Authenticate` is read line by line as RFC 9110 challenges, in time linear in its length: commas inside a quoted string do not split it, quoted-pairs are undone, an unclosed quoted string has no value, scheme and parameter names count in any case, and only the DPoP challenge's own `error` parameter, exactly `use_dpop_nonce`, asks for the nonce (`Bearer realm=", DPoP error=use_dpop_nonce"` does not; `DPoP error="use\_dpop\_nonce"` does). `IdJagError.dpop_nonce` holds the latest valid `DPoP-Nonce` the server sent during the call (the retried request's answer's when it has one, else the first answer's) on every `IdJagError` of the call, `invalid_response` and `temporarily_unavailable` included, for a retry by hand; `None` when there was none. Without a key no proof is sent and nothing is retried, as before. `IdJagVerifier.verify(assertion, client_id=..., dpop_jkt=...)` refuses a bound ID-JAG without a matching proof thumbprint, before its jti is used up, and returns `cnf_jkt`; an unbound ID-JAG verifies as before. An authorization server of another company that accepts Touchque ID-JAGs must verify the DPoP proof itself (and any nonce it requires) before it calls `IdJagVerifier.verify`, which uses up the ID-JAG's jti, and must check `cnf.jkt` (refuse a bound ID-JAG unless the proof key's thumbprint matches); `IdJagVerifier.verify` does the `cnf.jkt` part when given the proof's thumbprint as `dpop_jkt`.

### Changed
- **`request_id_jag` and `redeem_id_jag`: a token endpoint that cannot be reached or read raises `IdJagError('temporarily_unavailable')`.** A failure of the POST to the token endpoint, on the first request or on the nonce retry (connection refused or reset, a host not found, the 10-second timeout, an answer requests refuses or cannot read, such as a header line over 64 KB, more than 100 header lines, a broken status line, a body cut off or one that does not decode), raised the `requests` exception (`requests.exceptions.ConnectionError`, `ReadTimeout`, `ChunkedEncodingError` ...). It now raises `IdJagError` with code `temporarily_unavailable`, no `status`, the call's latest valid nonce in `dpop_nonce`, and the `requests` exception as `__cause__`; any other exception, such as `KeyboardInterrupt`, goes through as it is. The issuer discovery of `request_id_jag` (`GET .../.well-known/openid-configuration`) is unchanged. A token endpoint URL that requests cannot use (such as one with a port above 65535) now raises `TouchqueConfigException` before anything is sent, instead of `requests.exceptions.InvalidURL`.
- **`request_id_jag` and `redeem_id_jag`: only a 2xx answer with a JSON object is a result.** `redeem_id_jag` counted any status below 400 as success: a 3xx (redirects are not followed) came back as its body's JSON object, and a 2xx or 3xx whose body is not JSON as `{}`; `request_id_jag` took an ID-JAG from a 3xx too, and refused a 2xx whose body is not JSON with `invalid_response` and no `status`. Now any status outside 2xx, a 3xx included, raises `IdJagError` with that `status` and the body's `error` as `code` (`server_error` without one), and a 2xx whose body is not a JSON object (empty, not JSON, `null`, an array, a string, a number, `true`, `false`) raises `IdJagError('invalid_response')` with that 2xx `status`, in both calls. The `code` is the body's `error` only when it is a string of 1 to 128 RFC 6749 error characters (`%x20-21 / %x23-5B / %x5D-7E`), else `server_error`: an `error` of `5` was the code `'5'`. `WWW-Authenticate` never gives the code; it only decides the nonce retry.
- README, "Cross App Access (ID-JAG) and A2A agent cards": the authorization server builds `IdJagVerifier` once instead of on every request. A verifier per request accepted the same ID-JAG again and fetched the keys every time, since its used-once jti store and key cache live in the instance.
- README, "Cross App Access (ID-JAG) and A2A agent cards": DPoP binding (`dpop_key=` on both calls, `jag['dpop_bound']`), the one retry with a server's valid nonce and `IdJagError.dpop_nonce`, a request with the DPoP-bound access token (`Authorization: DPoP <token>` with `id_jag_dpop_proof(dpop_key, url, method='GET', access_token=...)`) and its `htm` and `htu` rules (`htu` keeps the path as given: pass the URL requests sends), the `IdJagError` of each kind of answer (a status outside 2xx, a 2xx without a JSON object, `temporarily_unavailable`) with the call's latest nonce, `verify(..., dpop_jkt=)` and `cnf_jkt`, and what another company's authorization server must check: the DPoP proof and any nonce it requires before `verify()`, which uses up the ID-JAG's jti, then `cnf.jkt`. DPoP, `IdJagVerifier` and `verify_agent_card` need the `[agent]` extra.

### Fixed
- `request_id_jag` and `redeem_id_jag` with a token endpoint that answered JSON that is not an object (an array, a string, a number, `true`, `false` or `null`): on a refusal (status 400 or above) both raised `AttributeError`; on success `request_id_jag` raised `AttributeError` and `redeem_id_jag` returned that value. A refusal with such a body now raises `IdJagError` (`server_error`, with the status), and a 2xx with one raises `IdJagError('invalid_response')` with its status, in both calls (see Changed). A body nested too deeply for Python's `json` module, which raised `RecursionError`, now counts as one that is not JSON.

## [5.2.0] — 2026-11-13

### Added
- **`guard_response` for the guard inside your own handler: the `(status, headers, body)` of a `run_guard` result that is not an approval.** The headers are `Cache-Control: no-store`, `Retry-After` on 423/429 and `X-Touchque-State` / `X-Touchque-Reason` on a refusal; the body has `error_body` applied by the 5.1 rules (status 400 and above only, an object gets `touchque` set to the step, anything else is sent as it is, a failing callback logs and sends the default body). It raises `ValueError` for an approval.
  - `touchque.contrib.flask.guard_response(result, error_body=None)` and `touchque.contrib.django.guard_response(result, error_body=None)` encode what `error_body` returns as their decorators do (the app's JSON provider, `DjangoJSONEncoder`: dates, `Decimal`, `UUID`), and the awaitable `touchque.contrib.fastapi.guard_response(result, error_body=None)` awaits an async `error_body` and uses `jsonable_encoder` with aliases, as `RequireTouchque` does. Each adapter answers through its own helper, so a route with the guard inside answers like the decorator.
  - `touchque.guard_response(result, error_body=None, encode=None)` is the framework-free one: it encodes with the standard `json` module (dataclasses and pydantic models as their fields) unless you pass `encode`. `guard_response`, `guard_response_body` and the `ErrorBody` type are exported from `touchque` (next to `guard_response_headers`).
- **`set_default_client(client)`** (exported from `touchque`) makes your own `Touchque` the default client that the adapters, `run_guard(None, ...)` and `is_status_poll(None, ...)` use, and `None` forgets it so the next call builds it again from the environment, which is otherwise read once per process. `FakeTouchque.install()` / `uninstall()` go through it. `get_default_client()` and `set_default_client()` share one lock, so a client set while the default one is being built is kept. A relay built without a client (`RelayHandler`, the Flask, Django and FastAPI relay routes) now looks the default client up on every request instead of keeping the first one, so `set_default_client` and `FakeTouchque.install()` reach it. The SDK's lines go to `logging.getLogger('touchque')` whichever client is used. README: `get_default_client()` at startup is the fail-fast check.

### Changed
- **Waiting polls carry `expiresAt`.** A `waiting` or `passkey_required` step that has `expiresAt` puts the request's expiry in its token (claim `rx`, ms since the epoch), and every later poll answer for that request in those two states carries it, also after the offline QR or a switch to a passkey. A poll takes the live expiry from the status answer when it is there and parses (`check()` now keeps the status answer's `expiresAt`; a Vishing Shield escalation to a passkey extends it to 180 seconds), else the token's `rx`, and the re-issued token keeps the value it used. Before, only the first answer had it, so a page that reads it from the latest answer never stopped by time. A token without `rx` (5.1) whose status answer has no `expiresAt` polls as before.
- **`enroll=False` says why.** A user with no phone on a guard that may not show a first-time QR (`run_guard(..., enroll=False)`, the relay's `POST /login` without `get_login_user`, passkey registration) gets 202 `{"touchque": {"state": "enroll", "reason": "enrollment_off"}}` instead of a bare enroll step, so a page can stop polling (`@touchque/web` 2.2.0 does).
- `touchque.testing.FakeTouchque` records each request's `expiresAt` (`requests[...]['expiresAt']`, 30 seconds after it was made) and answers it on the status check, as the API does; the step and every poll carry it. It still never expires a request by time (`expire()` does).
- README: "Guard inside your handler" passes `None` as the client (the default one, built on the first request and kept, so nothing fails at import without keys) and answers with the adapter module's `guard_response`; on FastAPI it runs `run_guard` with `anyio.to_thread.run_sync` in an `async def` route (it blocks) and awaits `touchque.contrib.fastapi.guard_response`. Also: a new first-time QR comes about 15 seconds before the old one expires, with new recovery codes, and the old QR and codes stop working; waiting polls carry the live `expiresAt`; `enroll=False` answers `enrollment_off`; a 202 state other than `waiting` / `enroll` needs `@touchque/web` or your own UI; FastAPI's `install_touchque_exception_handler(app)` is required with `@touchque/web` (without it the step comes as `{"detail": ...}`) and passes every other `HTTPException` to FastAPI's default handler (its docstring no longer says "Optional"); the Testing section says when a fake request expires.
- `run_guard(None, ...)` and `is_status_poll(None, ...)` already used the default client (built from `TQ_API_KEY` / `TQ_API_SECRET` per request, kept once built, retried while it cannot be built); unchanged, now tested end to end.

## [5.1.0] — 2026-11-12

### Fixed
- **No API keys is a JSON answer, never an exception.** The Flask, FastAPI and Django adapters given no `client` built the default one before anything else, so a missing `TQ_API_KEY` / `TQ_API_SECRET` raised `TouchqueConfigException` on every request (the framework's own 500 page). The default client is now built per request inside the guard and kept once built. While it cannot be built, a guarded route answers 500 `{"touchque": {"state": "blocked", "reason": "misconfigured"}, "error": {"code": "misconfigured", ...}}` with `Cache-Control: no-store` (401 `unauthenticated` when nobody is signed in), the view never runs, and `[Touchque] TQ_API_KEY and TQ_API_SECRET are not set: routes guarded by Touchque answer 500 misconfigured.` is logged once per process. `run_guard(None, ...)` does the same.
- **The first-time QR stays on screen while it works.** Every poll with an `enroll` token started again (login request, 404, generate-secret 409, reset), so each poll replaced the QR and the recovery codes being scanned. The enroll step now carries `enroll.expiresAt` (the API's `expiresAt` when it is ISO 8601, else now + `ttlMs`) and its token the claim `ee`. A poll with such a token reads the link state (`GET /users/{user}`): linked, it starts as before (`waiting` …); not linked and more than 15 seconds before the expiry, it answers 202 `{"touchque": {"state": "enroll", "expiresAt": ...}, "token": ...}` with no `enroll` and no other call, so the page keeps the QR and codes it shows; an expired QR (or a 404) gets a new one in `enroll.qrCodeDataUrl`. Another error of that check answers 503 `unavailable`. `is_status_poll` counts such polls while the QR is up (more than 15 seconds before its expiry), so the relay's per-user limit no longer refuses enrollment polls after a few seconds; the poll that renews an expiring QR, and a replayed old token, still count against it. Starts are always charged: `run_guard(..., before_start=)` is called at most once, right before a first-time-QR token starts something (a push once the phone is linked, or a new QR), and a result it returns is answered instead; the relay's `POST /login` charges its per-user `login` limit there, as for a fresh attempt, and answers its usual 429 when it is over (30 replays of an enroll token after linking gave 30 pushes on the poll budget). `is_status_poll` and `BeforeStart` are exported from `touchque`, and `is_status_poll(None, ...)` uses the default client as `run_guard` does (False while it cannot be built). Pages on `@touchque/web` need 2.1.0.

### Added
- **`error_body=` on `require_touchque` (Flask, Django) and `RequireTouchque` (FastAPI, where it may be async): refusals in your app's own error shape.** Called for every answer with status 400 or above (never a 202 step) with `{'status', 'code', 'message', 'touchque'}` (a copy of the step). What it returns counts by the framework's JSON encoding: what encodes to an object (a dict, a dataclass, a pydantic model; on FastAPI through `jsonable_encoder`, so a model keeps its aliases) is sent with `touchque` set to the step, anything else as it is; status and headers stay; if it raises or returns what cannot be encoded, the default body is sent and `[Touchque] error_body failed: ...` logged. On FastAPI, `install_touchque_exception_handler(app)` sends it as the whole body. `touchque.guard.guard_response_body(result, error_body, encode)` does the same for your own adapter.
- **Refusals carry `X-Touchque-State` (and `X-Touchque-Reason` when the step has a reason)**, from the three adapters and from the relay (`POST /login`, passkey registration), so `@touchque/web` 2.1.0 knows the state when an `error_body` sends no `touchque`. `guard_response_headers(result)` gives a `run_guard` result's headers (`Cache-Control`, `Retry-After`, these two) for your own handler.
- **`touchque.testing.FakeTouchque` (also `FakeClient`): a fake client for your app's tests**, with no network, no API keys and no Node.js. It is a `Touchque` whose calls are answered in memory, so the real guard runs. Every user has a phone linked unless you `unlink()` them (`link()`, `linked=False`); `approve()`, `reject()` and `expire()` the latest request or one by id; `auto_approve`; `number_match`; `requests` and `calls` record what your app asked; `install()` / `uninstall()` (or `with FakeTouchque() as tq:`) make it the default client for routes given no `client`.
- README: "Guard inside your handler" (`run_guard` after your own checks, the answers and headers to send, the 202 / enroll poll contract), "Refusals in your own error shape", "Without API keys" and "Testing your routes".

## [5.0.0] — 2026-11-11

### Breaking
- **Every name is spelled Touchque instead of TouchQue.** The client class `TouchQue` → `Touchque` (`from touchque import Touchque`). The error classes: `TouchQueException` → `TouchqueException`, `TouchQueAPIException` → `TouchqueAPIException`, `TouchQueFeatureException` → `TouchqueFeatureException`, `TouchQueFeatureNotInPlanException` → `TouchqueFeatureNotInPlanException`, `TouchQueFeatureReadOnlyException` → `TouchqueFeatureReadOnlyException`, `TouchQueFeatureOffException` → `TouchqueFeatureOffException`, `TouchQueNetworkException` → `TouchqueNetworkException`, `TouchQueTimeoutException` → `TouchqueTimeoutException`, `TouchQueRejectedException` → `TouchqueRejectedException`, `TouchQueWebhookSignatureException` → `TouchqueWebhookSignatureException`, `TouchQueWebhookReplayException` → `TouchqueWebhookReplayException`, `TouchQueConfigException` → `TouchqueConfigException`, `TouchQuePasskeyRequiredError` → `TouchquePasskeyRequiredError`, `TouchQueApprovalError` → `TouchqueApprovalError`, `TouchQueApprovalMismatchError` → `TouchqueApprovalMismatchError`. The agent clients: `TouchQueAgent` → `TouchqueAgent`, `TouchQueOrgAgent` → `TouchqueOrgAgent`. The FastAPI dependency `touchque.contrib.fastapi.RequireTouchQue` → `RequireTouchque`. The headers in the docs and examples: `X-TouchQue-Token`, `X-TouchQue-Offline`, `X-TouchQue-Code`, `X-TouchQue-Code-Type`, `X-TouchQue-Browser` → `X-Touchque-Token`, `X-Touchque-Offline`, `X-Touchque-Code`, `X-Touchque-Code-Type`, `X-Touchque-Browser`; HTTP header names are case-insensitive, so servers are unaffected, and the SDK reads them case-insensitively. Error messages and log lines say Touchque (`[Touchque] ...`). The module `touchque`, the PyPI package `touchque-authenticator` and the lowercase names (`require_touchque`, `install_touchque_exception_handler`, `with_touchque_approval`...) stay; the signed Safe Guard governance type keeps its spelling, so governance hashes do not change. Code using the old names must be updated (replace `TouchQue` with `Touchque`); nothing else changes.

### Changed
- The README links work where the package is read (npm, PyPI, GitHub): the Actions and Touchque Login guides point to support.touchque.com, SECURITY.md and CONTRIBUTING.md to this package's public repository.
- The README has an "Action types" section: define a type once (dashboard → Developers → Action types, or from code); the guard answers 500 `misconfigured` for an undefined name and 403 `action_disabled` for one turned off.
- The `dev` extra installs `httpx`, which FastAPI's TestClient needs in the tests.

## [4.2.0] — 2026-11-10

### Security
- **The offline approval-token check refuses another workspace's token.** `GET /agents/jwks.json` is one key set for every Touchque workspace, and the check used to compare `aud` only when you passed an audience, so a token Touchque signed for someone else's workspace (their own phone, any person's name, any details) could pass your executor. Now:
  - `agents.verify_approval_token(token, audience=None, **expect)` uses this workspace's own audience by default: `agents.approval_audience()` asks `GET /agents/approval-audience` once (`touchque:workspace:<id>`) and keeps it.
  - `verify_approval_token_with(token, jwks, audience, ...)` requires the audience. A missing or empty one throws TouchqueApprovalMismatchError (`audience is required`).
  - A token without `aud` is refused (`the approval token names no workspace`), as is one for another workspace (`the approval token is for another workspace`).
  - Breaking for callers of the low-level function who passed no audience: pass agents.approval_audience()'s value.
  - `redeemApproval` was already safe: Touchque compares `aud` with your workspace there.
- **Hosted login: an empty `iss` is refused too (RFC 9207).** `handle_callback` already refused a callback whose `iss` names another issuer; one with an empty `iss=` now raises `issuer_mismatch` as well, before the code is exchanged. A callback without `iss` (a server that does not send it yet) is still accepted.
- **Safe Guard:** `verify_safe_approval` without `purpose` now accepts only an approval to execute (`approve`). An approval that schedules a governance change covers neither the Safe nonce nor the gas fields, so it passes only with `purpose='schedule'`; before, either one was accepted. Name the purpose you will act on (`status()['safeTx']['purpose']`).
- **Touchque Login:** `HostedLogin` and `MyAccount` refuse a plaintext `http://` domain except on this machine (`localhost`, `127.0.0.1`, `::1`, `*.localhost`), as `Config` does for `base_url`: authorization codes, PKCE verifiers, client secrets and tokens would travel in the clear.

### Added
- **`device_risk.search_events(...)`: search your workspace's Device risk identifications**, newest first, one page at a time (`GET /device-risk/events`): `from_`/`to` (7 days by default, at most 90, within your retention), `signal`, `step_up`, `kind`, `origin`, `ip` (an address or a CIDR range; never returned), `account`, `visitor_id`, `request_id`, `limit` (1 to 100) and the opaque `cursor` from the previous page's `nextCursor`.
- `device_risk.check()` returns `'engine'` (str or None): the engine's state for this check; `'unavailable'` when the risk engine could not be reached and the verdict is a safe default (`stepUp` True), so an outage can be told apart from risk.
- **`webauthn.primary_availability()`: is passkey sign-in on for your workspace?** `GET /webauthn/authenticate/primary/availability` answers `{'enabled': bool, 'userVerification': 'required' | 'preferred' | None}`. Ask before your sign-in page shows its passkey button and passkey autofill; when it is off, `primary_options` answers 403 `passwordless_login_disabled`.
- **Shared Signals: receive the security events an identity provider sends after sign-in.** Touchque SSO sends Security Event Tokens (OpenID Shared Signals Framework 1.0) for an organization's members to the receivers its admin adds (Organization > Continuous access): CAEP `session-revoked`, `credential-change`, `device-compliance-change`, RISC `account-disabled`, `credential-compromise`; `txn` carries the case code of Touchque's decision. `SecurityEventVerifier(issuer=, audience=, jwks_uri=, jwks=, clock_skew=).verify(token)` returns a `SecurityEvent` (`jti`, `issuer`, `audience`, `issued_at`, `txn`, `subject`, `type`, `name`, `claims`) or raises `SecurityEventError` with the RFC 8935 code to answer (`invalid_request`, `invalid_key`, `invalid_issuer`, `invalid_audience`); `poll_security_events(url=, token=, ack=, set_errs=, max_events=)` for poll delivery (RFC 8936); `SECURITY_EVENT_TYPES` (the `[agent]` extra). The keys come from the issuer's `/.well-known/ssf-configuration`; a SET does not expire, so keep the jtis you handled. Tested against the shared vectors (`fixtures/security-event-vectors.json`).
- **Safe Guard: Safe transactions approved on the approver's phone, for TouchqueSafeGuard.** `tq.safe_guard.request(external_username, type, safe_tx)` sends the raw transaction (the phone decodes it itself and signs with a key only its biometrics unlock), `status(request_id)` and `wait_for_approval(request_id)` hand back the 105-byte approval. `verify_safe_approval(target, approval, approver_key, purpose=, approver_index=, rows= | display_digest=, now=)` checks it the way the guard does, without trusting Touchque: the Safe transaction hash (EIP-712) and the governance hash computed here, the 149-byte message, low `s`, the one-day expiry window, the P-256 signature (the `[proof]` extra). `with_safe_approvals(owner_signatures, approvals)` for `execTransaction`, `safe_schedule_call(safe, governance_hash, approvals)` for a governance change; `safe_tx_hash`, `safe_governance_hash`, `safe_approval_message`, `safe_display_digest`. Tested against the shared vectors (`fixtures/safe-guard-vectors.json`).
- **Webhook event constants for the Mobile SDK, Never Locked Out and the help desk** (`WebhookEvents`): `MOBILE_PUSH`; `RECOVERY_STARTED`, `RECOVERY_DEVICE_BOUND`, `RECOVERY_COOLING`, `RECOVERY_COMPLETED`, `RECOVERY_VETOED`, `RECOVERY_EXPIRED`, `RECOVERY_FAILED`; `ASSIST_OPENED`, `ASSIST_ENDED`, `ASSIST_CHECK_PASSED`, `ASSIST_CHECK_FAILED`, `ASSIST_UNFROZEN`, `ASSIST_CLAIM_CONFIRMED`, `ASSIST_CLAIM_UNVERIFIED`. The names Touchque already sends.
- `login.wait_for_approval(request_id, timeout_ms=30000, poll_interval_ms=400)`: waits for a request you sent with `login.request`, like `verify` does after sending one (`TouchqueRejectedException`, `TouchqueTimeoutException`, `TouchquePasskeyRequiredError` with `reason='step_up'`).
- `assist.list(open=True)` (the name `recovery.list` and the other SDKs use) and `qr_pairings.create(..., os=...)`, aliases of `open_only` and `os_name`, which keep working.
- README: "Shared Signals (security events from Touchque SSO)", verifying a pushed SET and polling. Tests for discovery through `/.well-known/ssf-configuration` and for `poll_security_events`, against a local transmitter.

### Fixed
- `identity.users.list(blocked=, email_verified=)` sent `True` / `False`, which the API ignores, so every user came back. Booleans in a query string now go as `true` / `false`.
- `login.verify(..., on_challenge=)`: a callback that raised made `verify` fail with `TypeError` instead of logging the error and waiting for the phone.
- README: the webhook example passed Flask's `request.data` (bytes) to `webhook.verify`, which takes text, so it refused every genuine webhook. It now passes `request.get_data(as_text=True)`.
- A non-ASCII `X-Touchque-Token` header made the step-up guard and the relay raise (HTTP 500). It is now an invalid token like any other.
- `webhook.verify` raised `TypeError` for a non-ASCII signature instead of `TouchqueWebhookSignatureException`.
- `McpAuth.verify` / `verify_token`, `IdJagVerifier.verify`, `verify_agent_card` and `verify_approval_token_with` raised `ValueError` for a signature segment that is not base64url. They now refuse it with their own error (`McpAuthError` 401 `invalid_token`, `IdJagError('invalid_grant')`, `AgentCardError('invalid_signature')`, `TouchqueApprovalMismatchError`).
- `install_touchque_exception_handler(app)` no longer replaces FastAPI's handling of every other `HTTPException`: those go to FastAPI's own handler, which sends no body on a 204 or 304.
- `with_touchque_approval` on an async tool, `touchque_can_use_tool` and `guard_mcp_session` used `asyncio.to_thread` and failed on Python 3.7 and 3.8.
- The unknown-action error now points to `client.action_types.define(...)`; `client.actions` is Touchque Actions since 4.0.

## [4.1.0] — not published (these changes ship in 4.2.0)

### Added
- **Device risk events like a device-intelligence event, without raw traits:** `deviceRisk.check` and `getEvent` answers carry `network`, `velocity` and `bot`: the address as the risk engine saw it (country, region, city, never coordinates; the operator; `type` isp, hosting or tor; `timezoneMismatch` when the browser's clock does not fit the address), the visitor's counts (accounts, sign-ups, countries, stored-id resets, identifications in the last hour and day) and one answer to "a bot?" (`detected`, `suspected` or `not_detected`, with reasons). The field the script tag fills may now carry its pointer summary after the requestId: pass it as it came.
- **A code typed back on the phone:** `login.request(..., reply={'kind': 'code', 'key': ..., 'channel': ..., 'target': ...})`; `new_code_reply_key()` and `open_code_reply(private_key, request_id, ct)` (with the `[proof]` extra) open `status()['reply']['ct']`.
- **Feature errors:** a feature your organization cannot use here (403 `feature_not_in_plan`, `feature_read_only`, `feature_off`) raises `TouchqueFeatureNotInPlanException`, `TouchqueFeatureReadOnlyException` or `TouchqueFeatureOffException`, all `TouchqueFeatureException` (with `feature` and `feature_reason`) and still `TouchqueAPIException`.
- **Webhook events `DEVICE_RISK_SIGNAL` and `DEVICE_RISK_ALERT`** (`WebhookEvents`): a Device risk signal that asks for more (identifiers, signals and the engine's verdict, never a trait), and an alert rule of the workspace that went off. Signed like every event.
- **Device risk in one line: `tq.device_risk.check(request.form.get('touchque_request_id'), event=, external_username=)`** with the script tag (`device.js`, `@touchque/web` 1.6.0), which fills that field. Pass it as it came: None, empty, made up or expired is still a verdict (`report`: `missing`, `unknown`, `expired`, `invalid`; the signal `device_identification_missing`, a number-matched step-up at most), never an exception. `DEVICE_RISK_REPORTS`.
- **Device risk: `tq.device_risk.check(request_id, event=, external_username=, client_ip=)` and `tq.device_risk.get_event(request_id)`** (a paid add-on; 409 `device_risk_off` until the workspace turns it on), and `device_risk_request_id=` (or `device_risk=`) on `login.request` and `risk.check`. The page's `requestId` comes from `@touchque/web` `deviceRisk.identify`. Every signal only ever asks for more (`stepUp`, never a refusal); signals start in shadow. `parse_device_risk_check`, `DEVICE_RISK_EVENTS`.
- **Pairing a browser by QR code: `client.qr_pairings`.** `create(key_thumbprint, client_ip=, user_agent=, browser=, os_name=, ttl_seconds=)` registers a pairing for the browser key your page holds (`@touchque/web` `browserKey.thumbprint()`) and returns `uri` (`touchque://pair-browser?...`) to show as a QR code; the nonce in it stays with you (Touchque keeps its hash). `get(pairing_id)` says who scanned it and how near the phone was (`proximity`), `refuse(pairing_id, reason, message)` tells the phone why your own checks said no. `login.request(..., qr_pairing=)` asks the phone that scanned, once, with number matching. `qr_pairing_uri`, `QR_PAIRING_REFUSAL_REASONS`.
- **Touchque Login Management API:** `identity.users.end_session(user_id, session_id)` signs the person out of one session, `identity.exports.file(job_id)` returns the finished export (CSV or JSON lines) as text.
- **Actions: the `agent.approval` trigger**, before an AI agent's request reaches the phone (`deploy(..., trigger='agent.approval')`); only tightening counts: `api.deny`, `api.requirePasskey`, `api.stepUp`. See ACTIONS.md.
- **Webhook reason `user_blocked_agent`** (`WebhookReasons.USER_BLOCKED_AGENT`): the person rejected an AI agent's request with Block this agent on their phone; the agent may not ask them again, and 2FA is not frozen. `list_blocks` can return the block reason `'phone'`.
- **AI agents: events for a SIEM.** `agents.list_events(after=None, since=None, limit=None)`: the workspace's agent events (`AGENT_*`, `AGENTS_*`) oldest first, each with its agent, person, approval and case code; keep `next` and pass it as `after`.
- **AI agents: the workspace's policy and a passkey line.** `agents.get_workspace_policy()` / `set_workspace_policy(policy)`: every agent's floor (an agent's own policy can only be stricter, field by field). `requirePasskeyAbove: {'TRY': '10000.00'}` in any policy: over it the person approves with a passkey on your page (`requiresPasskey` on the approval), never on the phone or with a mandate; a background request gets 409 `interactive_required`. Webhook `AGENT_WORKSPACE_POLICY_CHANGED`. A second approver who answers sooner than a person can gets no token (status `blocked`, reason `inhuman_approval`).
- **Touchque Login: the approving app's name and custom-domain-only sign-in.** `identity.set_approver_app_name(name)`: the phone app the hosted pages tell customers to approve on ("Approve on the Acme app"; `None` = your brand when the Mobile SDK is set up, else Touchque). `identity.set_custom_domain_only(True)`: serve sign-in only on the primary custom domain ({slug}.login.touchque.com redirects page loads there and refuses other calls; needs a verified primary domain with a working certificate). `identity.check_domain_certificate(domain_id)`: the domain's certificate at the sign-in edge now (`certificate`: pending, active or error).
- **Cross App Access (ID-JAG) and A2A agent cards.** `request_id_jag` trades a member's ID token for an ID-JAG at the organization's identity provider, `redeem_id_jag` trades it for an access token at the other service (jwt-bearer); `IdJagVerifier` checks one at your own authorization server (typ, issuer, single audience, client, expiry, used once; `first_use` for a shared store). `verify_agent_card` checks an A2A card's signatures (JWS over the RFC 8785 canonical card; `jku` only on the card's host or `trusted_jku_hosts`), `sign_agent_card`, `canonical_json`.
- **Security-change lock, look-alike destinations, Second Thought questions — for any action type.** `login.request(..., security_changes={'password', 'mfa', 'device', 'email', 'phone'})` (when each last changed in your system; a datetime, ISO 8601 or epoch ms): access rules and Actions read `minutesSince.mfaChange`, `.deviceChange`, … (e.g. refuse `PAYOUT_CHANGE` within 24 h of a 2FA change). `destination={'kind': 'iban'|'account'|'wallet'|'address'|'payee', 'value': ..., 'known': [...]}` is shown in full on the phone in groups of four, with a warning when it looks like one the user used before but is not the same; the answer's `destination` is `{'known', 'lookalike'}`, rules read `destination.lookalike`. `locale='tr'|'en'` for those rows; `verify` takes the same three. `action_types.define(type, second_thought={'questions': [...], 'locale': ...})` (at most two of `SECOND_THOUGHT_QUESTIONS`, `None` turns them off): the phone asks them before Approve and a risky answer makes the approval `provisional`.
- **Mobile SDK: your own app approves for your users.** `tq.mobile.create_enrollment(external_username, replace=False, ttl_seconds=None)` gives a one-time `tqe_` token your iOS/Android app spends with the Touchque Mobile SDK; `list_devices`, `get_device`, `remove_device`, `settings`, `update_settings`. `mobile_push_from_webhook(event)` turns the signed `MOBILE_PUSH` webhook into the APNs payload / FCM data you send with your own keys; `is_mobile_push_expired`.
- **Mobile SDK: Touchque can send the push.** `update_settings(apns={...}, fcm={'serviceAccount': ...})` gives Touchque your own APNs key / Firebase service account; it then pushes that platform itself instead of the `MOBILE_PUSH` webhook (`None` removes a key). `settings()['push']` shows who pushes, never the keys. `update_settings(android_certs=...)`: the SHA-256 of each Android app's signing certificate, checked against Key Attestation at enrollment. `mobile.test_push(device_id)` sends a harmless push the way a request would reach the phone and says which way it went and whether APNs / FCM took it; a `MOBILE_PUSH` webhook may now have `kind: 'test'`.
- **`client_signals` on `login.request` and `risk.check`:** the end user's page check from `@touchque/web`; a browser driven by software is never silent and asks with number matching, or is refused where the workspace blocks it (403 `automated_client`).
- **Help desk.** `tq.assist.open(external_username, {'name': ..., 'title': ..., 'ref': ...}, reason=...)` before your help desk acts on someone's account (their phone gets a calm notice; their "someone says they're from IT" button shows the agent), `verify(id, action)` before a sensitive action (a 2-digit `challengeCode` the agent reads to the person, who types it and approves on their phone; `no_phone` routes to Never Locked Out), `spend(id, request_id, action)` right before the action, `unfreeze`, `get`, `list`, `end`; `is_assist_check_passed(session, request_id)`. Webhooks `ASSIST_*`, among them `ASSIST_CLAIM_UNVERIFIED` (someone pretended to be IT).
- **Touchque Login: an app acting for a customer.** `login.exchange_token(user_access_token, audience=..., scope=...)` (RFC 8693), `login.ask_user(login_hint, scope, ...)` and `login.wait_for_user(ask)` (CIBA, poll mode); `TokenSet.authorization_details`, `issued_token_type`, `UserApprovalRequest`.
- **Touchque Login: token vault.** `login.get_connection_token(user_access_token, connection, scope=None)` returns the provider's own access token (Google, Microsoft, GitHub...) for the signed-in customer from a connection that stores tokens (`options.tokenVault`); Touchque refreshes it and the refresh token never leaves (`TokenSet.connection`, `CONNECTION_TOKEN_TYPE`). `identity.users.connected_accounts(user_id)` and `disconnect_account(user_id, account_id)`; My Account `stop_app_access(access_id)` and `identities[].appAccess`.
- **`expires_in` on `login.request`:** how long the push waits for the person, 30 (default) to 300 seconds, for requests the person has to read first (an AI agent asking on their behalf).
- **`McpAuth` for MCP servers whose authorization server is Touchque SSO** (Organization → MCP servers). `McpAuth(issuer=..., resource=..., tools={...})`:
  `protected_resource_metadata()` at `metadata_paths()` (RFC 9728), `verify(method, url, headers)` (Touchque's JWKS, issuer,
  audience = this server, expiry, DPoP proof for a bound token), `verify_token(token)` for FastMCP's `TokenVerifier`,
  `require_tool(claims, tool)` (403 `insufficient_scope` with the scope). `McpAuthError` carries the status and the `WWW-Authenticate` header.
- **Attack protection in `client.identity`:** `get_attack_protection()`, `set_attack_protection(**settings)`,
  `attack_events()`. Actions accept the Touchque Login triggers (`identity.post_login`, …).
- **Email and SMS providers in `client.identity`:** `get_delivery()`, `set_delivery(channel, provider=..., from_=..., ...)`,
  `remove_delivery(channel)`, `test_delivery(channel, to)`. **My Account:** `start_sms_enrollment(phone)`,
  `verify_sms_enrollment(code)`, `remove_sms_codes()`.
- **Touchque Login My Account API.** `login.my_account_token(refresh_token, scope)` trades a first-party app's
  refresh token for a `https://<domain>/me/` token (keep the rotated refresh token); `login.my_account(access_token)`
  returns `MyAccount` (get, update_profile, authentication_methods, remove_passkey, unlink_touchque_app,
  set_email_codes, unlink_identity, set_password, remove_password, change_email, sessions, end_session,
  end_other_sessions, apps, revoke_app, consents, set_marketing, export_data, delete_account). A too-old sign-in
  raises `MyAccountError` with `step_up` True. `login.account_url(section)` links the hosted account page.
- **Touchque Login Management API: `client.identity`.** `users` (list/search, get, create with a password,
  a bcrypt/argon2 `passwordHash` or a `customPasswordHash`, update with merged metadata, block, unblock, delete
  (KVKK/GDPR erasure), export, sessions, sign_out_everywhere, reset_mfa, unlink_identity, send_verification_email,
  password_reset, add_roles, remove_role, logs), `imports` and `exports` (start, get, wait), `roles`,
  `organizations` (members, connections, invite), `clients` (rotate_secret), `apis`, `connections`,
  `custom_domains`, and the tenant (get_tenant, update_tenant, rotate_signing_key, outbox).
- **Touchque Login (hosted sign-in) for your app.** `HostedLogin` is an OpenID Connect client for your tenant
  (`acme.login.touchque.com` or your own domain): `authorization_url()` (PKCE S256, state, nonce, `screen_hint`,
  `login_hint`, `ui_locales`, `connection`, `organization`, `max_age`, `acr_values`), `handle_callback()` (state and
  `iss` checks, code exchange, ID token verified against the JWKS: signature, issuer, audience, expiry, nonce,
  `at_hash`), `refresh()`, `client_credentials()`, `revoke()`, `userinfo()`, `logout_url()`, and
  `verify_access_token(token, audience=..., required_scopes=...)` for your API. RS256 is verified in pure Python, so
  it needs nothing beyond `requests`.
- **AI agents as identities of their own.** `client.agents` registers an agent with its PUBLIC key, an accountable
  owner, the action types it may ask approvals for and a review date (`create`, `list`, `get`, `update`, `add_key`,
  `remove_key`, `suspend`, `resume`, `revoke`, `set_kill_switch`). `TouchqueAgent` is the agent side: its own key
  (private_key_jwt, RFC 7523), a 10-minute token bound to that key with DPoP (RFC 9449), never your API key.
  `generate_agent_key('ES256' | 'EdDSA')`, `jwk_thumbprint()`. Needs the `agent` extra (`cryptography`).
- **Agent policies and people who stopped an agent:** `client.agents.set_policy(id, policy)`, `list_blocks(id)`, `lift_block(id, user)`.
- **Agents ask people to approve on their phone.** `agent.request_approval(user, type, authorization_details, reason=...,
  presence=..., expires_in=..., locale=...)`, `agent.wait_for_approval(id)` (approval token or `TouchqueApprovalError`),
  `client.agents.redeem_approval(token, user=..., type=..., authorization_details=...)` (checked before anything is used,
  then used exactly once; `TouchqueApprovalMismatchError`), `client.agents.verify_approval_token()` and
  `verify_approval_token_with()` offline, `matches_authorization_details()`.
- **Four eyes and mandates.** `fourEyes` in the agent policy (a second approver on their phone; `awaiting_second`
  keeps `wait_for_approval` waiting). `agent.request_mandate(user, type, max_count, max_total, per_request=...,
  recipients=..., valid_for=...)`, `get_mandate()`, `revoke_mandate()`; `request_approval(..., mandate_id=...)` is
  approved within the mandate without a push. `client.agents.list_mandates(id, user=...)`, `revoke_mandate(id, mandate_id)`.
- **What Touchque notices about an agent.** Refusals carry `case_code`; new codes `suspicious_content` (400, `markers`),
  `interactive_required` (409), `name_too_similar` (409 on create/update, `similarTo`); an approval answered faster than a
  person ends `blocked` with reason `inhuman_approval`. `WebhookEvents` names every agent event.
- **Organization AI agents on Touchque SSO: `TouchqueOrgAgent`.** DPoP-bound tokens for one of the organization's apps
  with its own key or its platform's token (`assertion=github_actions_token('touchque')`, `file_token(path)`):
  `get_token(resource=, scope=)`, `authorization(method, url)`, `request(method, url)`, `dpop_proof()`.
- **An organization's agent acts for a member.** `exchange_token(subject_token, resource=, scope=)` (RFC 8693),
  `ask_member(login_hint, binding_message=, authorization_details=)` and `wait_for_member(request)` (CIBA, poll mode).
- **An organization's agent uses a member's own account elsewhere (token vault).** `agent.get_connection_token(subject_token, connection, scope=None)`: the member's own access token at Google, Microsoft 365, GitHub, Slack, Salesforce or any OAuth 2.0 service they connected on Touchque (portal `/connections`), for a connection that names the agent. A Bearer token for that service; Touchque refreshes it and the refresh token never leaves; `invalid_grant` when the member has not connected it, disconnected or left.
- **An organization's agent asks for a shared account.** `agent.ask_to_open_shared_account(account, login_hint, message=None)` → `{'ask_id', 'open_url', 'status', 'expires_in'}`: the member opens `open_url` where their Touchque extension is paired, their phone approves with the agent named, and the extension signs in there; the agent never sees the password. `agent.shared_account_ask_status(ask_id)` and `agent.wait_for_shared_account(ask)` say only how it ended (`opened`, `refused` with a reason, `declined`, `expired`).
- **Token vault for your agents (`client.agents.vault`).** `put_connection(name, provider, client_id, client_secret=, tenant=, issuer=, agent_ids=)` (google, microsoft, github, facebook, linkedin, x, oidc: your OAuth app there), `deposit(connection, user, access_token, refresh_token=, expires_in=, scope=)` after your own OAuth flow with the person, `list_connections`, `list_accounts(user)` (never a token), `remove_account`, `remove_connection`. The agent: `agent.get_connection_token(user, connection, scope=None)` (scope `vault:read`): a fresh Bearer token for that service, refreshed by Touchque; the refresh token never leaves.
- **Agent framework helpers.** `ApprovalPolicy` + `@with_touchque_approval(policy)` runs a tool (sync or async) only after the person approved on the phone (`current_approval()` holds the approval token; the signature is kept for LangChain `@tool`, LlamaIndex `FunctionTool`, OpenAI Agents SDK `@function_tool`), `require_agent_approval`, `approve_interruptions_with_touchque` (OpenAI Agents SDK `needs_approval`), `touchque_can_use_tool` (Claude Agent SDK), `guard_mcp_session` (an MCP `ClientSession`; the token goes in `_meta`).
- **API key scopes are enforced:** a narrower key (for example `login:*`) is refused elsewhere with 403 `insufficient_scope`.
- **`device` on `auth.get_user()`:** the linked phone's posture (platform, model, OS version, security patch, screen
  lock, jailbreak/root, hardware key, attestation, `state`, `issues`), or `None` before a phone is linked. Documented dict shape.
- **`challenge_digits`** on `login.request` / `login.verify` (`2` or `3`): the length of the matching number
  when one is shown, `3` for 100–999. The longer of this and your workspace policy wins: a request can
  lengthen the number, never shorten it.
- **Codes during a Touchque outage:** `offline.totp_verifiers()` and `offline.match_totp_verifier()`. While Touchque answers, fetch salted,
  slow digests of your users' next time-based codes (up to 4 hours ahead, 24,000 user-steps a call; never a key); while it
  cannot be reached, check a typed code against them locally. Needs the workspace policies `offlineTotpEnabled`
  and `outageVerifiersEnabled`; frozen and removed users fall out on the next fetch.

### Changed
- **Silent by default.** The `touchque` logger has a `NullHandler`: the SDK's own problems (a misconfigured guard, a failed `on_challenge`, a relay error) print nothing unless your app configures logging (`logging.basicConfig()` or a handler on `'touchque'`). Lines carry the error's class and message, never the error object.
- `TouchqueApprovalMismatchError` no longer names the other person in its message.

## [4.0.0] — 2026-10-20 — Touchque Actions

> 3.6.0 (Never Locked Out) and 3.7.0 ("Why?" case codes) below were not published on their own; they ship in 4.0.0.

### Breaking
- **Action types moved to `tq.action_types`** (`define`, `list`; class `ActionTypes` in
  `touchque.resources.action_types`). `tq.actions` is now Touchque Actions. Replace `tq.actions.define(...)`
  with `tq.action_types.define(...)`.

### Added
- **Touchque Actions** (`tq.actions`): your own code at points of the approval pipeline, run by Touchque in a
  sandbox. See [ACTIONS.md](../ACTIONS.md).
  - `deploy(slug, trigger=, code= | template=, name=, secrets=, allowed_hosts=, capabilities=, on_failure=,
    order=, enabled=, activate=)` (idempotent; a version asking for a loosening capability answers
    `deployed: False` with `approval['required']` and waits for an admin's phone approval), `list`, `get`,
    `version`, `update`, `delete`, `rollback(slug, version=None)`.
  - Developer loop: `test(..., event_id= | event=)` (one run, nothing sent), `dry_run(..., replaces=, limit=,
    since=)` (replay against recent real decisions), `events`, `logs`, `metrics`.
  - `triggers()`, `templates()`, `render_template(id, trigger, params)`; `secrets.set | list | delete`.
- `context=` on `login.request`, `risk.check`, `start`, `run_guard` and the Flask, Django and FastAPI guards:
  for your Actions only (`event.context`), never shown on the phone.
- **`on_challenge=` on `login.verify()`**: with number matching the phone asks for a number that `verify()` used to
  return only after the approval. `on_challenge` runs once, right after the request is created and before the
  wait, with a dict of `requestId`, `expiresAt` and, when present, `challengeCode`, `reasons`, `caseCode`. Show
  `challengeCode` to the user now; the phone asks for it. Not called when only a passkey can approve. An exception
  it raises is logged (`touchque` logger) and ignored: `verify()` keeps waiting. `verify()` also takes `context=`.
- `HttpClient.put` / `patch`.
- **Passkey autofill** (WebAuthn conditional mediation): `webauthn.primary_options()` without
  `external_username` asks for options that accept any passkey of your site, and `primary_verify` names the
  user the passkey belongs to. The relay's `POST /passkey/authenticate/options` does the same when the body
  has no `email`, so `@touchque/web`'s `passkeys.autofill()` works with no extra route.

## [3.7.0] — 2026-10-19 — "Why?" case codes

### Added
- **Case codes.** Every approval decision (`login.request`, `risk.check`) now names a short case code
  (`K7P-2QX`). Show it to your user ("Tell your support team: K7P-2QX"); your team opens the decision by it in
  the dashboard (Logs → Look up a case).
  - The `login.request` answer has `caseCode` and, for a step-up, `reasons` (plain English, never a score).
  - `risk.check` returns `caseCode`.
  - `TouchqueAPIException.case_code` on refusals (blocked, frozen, rate limited, provisional, keys lost).
  - Steps (`start`, the guard, the relay and the Flask / Django / FastAPI integrations) carry `caseCode` and
    `reasons`; the guard keeps showing the code while it waits.

## [3.6.0] — 2026-10-19 — Never Locked Out

### Added
- **Never Locked Out.** A user whose phone is lost, dead or replaced moves to a new phone without a help desk:
  colleagues they named vouch on their own phones, then a cooling-off anyone can veto.
  - `tq.recovery.set_vouchers(external_username, vouchers)` and `tq.recovery.vouchers(external_username)` (who can
    vouch today and why not). Ask for the user's phone before you change the list.
  - `tq.recovery.start(external_username, client_ip=None, user_agent=None, display_name=None,
    fallback_vouchers=None, required=None, cool_off_minutes=None, details=None)` returns the recovery with
    `bindUri` (show it as a QR for the new phone); `tq.recovery.status(id)`, `tq.recovery.list(external_username=None,
    open=False)`, `tq.recovery.veto(id, by=None, reason=None)`, `is_recovery_open`.
  Only after your first factor (password, IdP). The risk engine's BLOCK refuses; hard signals add a voucher and
  double the cooling-off. Errors carry `code`: `not_enough_vouchers` (with `required`, `eligible`, `vouchers`),
  `recovery_in_progress`, `blocked`, `frozen`, `rate_limited`, `device_not_linked`. After a vouch move, critical
  actions answer 403 `blocked` / `recovery_probation` for 24 h. New webhook events `RECOVERY_STARTED`,
  `RECOVERY_DEVICE_BOUND`, `RECOVERY_COOLING`, `RECOVERY_COMPLETED`, `RECOVERY_VETOED`, `RECOVERY_EXPIRED`,
  `RECOVERY_FAILED`; `DEVICE_LINKED` can carry `via: 'recovery'`.
- `details` / `noticeDetails` on start: what the vouchers' phones and the old phone show, in your words (default
  English lines otherwise).
- Approval requests on the phone carry `expiresAt` (a vouch stays open for 10 minutes).

### Changed
- Phone-to-phone transfers must be signed by a phone with a hardware key (the apps do since this release) and move
  only the accounts the phone chose.

## [3.5.0] — 2026-10-18 — Silent sign-ins

### Added
- **Silent sign-ins.** Stop asking the phone again and again when nothing about a sign-in is new. Touchque's
  risk engine decides; the push is skipped only when it says so.
  - `tq.risk.check(external_username, type='LOGIN', client_ip=None, user_agent=None, browser_proof=None,
    max_age_seconds=None)` returns `{'prompt', 'reasons', 'assurance', 'silentMode'}`. Sends nothing to the
    phone. Read fail-closed: `prompt` is `False` only when the API answered the boolean `false`; malformed
    `reasons` become `[]`, a missing `assurance` is `'normal'` (`parse_risk_check`).
  - `tq.risk.browsers(external_username)` and `tq.risk.forget_browsers(external_username, thumbprint=None)`: the
    browsers Touchque knows for a user, and forgetting one or all of them.
  - `login.request(..., browser_proof=...)`, `login.verify(..., browser_proof=...)` and
    `tq.start(..., browser_proof=...)`: the browser's device-bound key proof (`X-Touchque-Browser`, made by
    `@touchque/web` 1.4.0), passed through untouched; once the request is approved, Touchque knows that browser.
  - `silent_sign_in` option (default off) on the Flask and Django `require_touchque`, FastAPI's
    `RequireTouchque`, `RelayHandler` (POST /login; every relay adapter passes it through) and `run_guard`: a new
    attempt carrying the `X-Touchque-Browser` header is checked first; `prompt: false` approves it at once with
    no push (`assurance['method'] == 'silent'`, `confirmedVia == 'SILENT'`, `requestId == 'silent'`, `reasons`;
    `on_authenticated` gets `via: 'silent'`). Otherwise, and on any error in the check, the usual push starts
    with the proof attached. `{'max_age_seconds': n}` sets your own limit on the age of the last phone approval.
  - `BROWSER_HEADER` (`x-touchque-browser`), `silent_input_from_headers`.

## [3.4.0] — 2026-10-18

### Added
- **Vishing Shield.** When the user taps Approve during a call (or with the screen shared or the phone
  remote-controlled), Touchque can move the request to a passkey, refuse it, or approve it as provisional.
  The approval dict from `complete()` and `login.verify()` carry `provisional`, `revoked`, `revokeReason` and
  `reconfirmedAt`: a provisional approval lets the user in, but Touchque refuses their critical actions
  (`blocked` / `provisional`) until the phone re-confirms it after the call.
- `WebhookReasons` and `WebhookEvents` for the webhook reasons (`vishing_suspected`, `phishing_origin`,
  `user_reported_coached`, and the existing ones) and events (`APPROVAL_RECONFIRMED`, `APPROVAL_REVOKED`, and
  the existing ones).
- **Mirror Alarm.** The first waiting step carries `step['canary']`; `@touchque/web` 1.3.0 loads it on the page
  that shows the sign-in, so a real-time phishing proxy gets the approval refused (`phishing_origin`). Allow
  the canary host in your CSP (`img-src`, `connect-src`).

### Changed (behaviour)
- **`login.verify()` raises `TouchquePasskeyRequiredError` (`reason == 'step_up'`) when a poll shows the request now needs a passkey** (PENDING with
  `requiresPasskey`), instead of polling into a timeout. Finish it in the browser with `@touchque/web`. The
  error has a new `reason` attribute (`'policy'` for the passkey-only policy, as before).
- The guard switches a waiting offline QR to `passkey_required` when its push moved to a passkey, and an
  offline code Touchque refuses for that reason answers `passkey_required` instead of `blocked`.
- An approval the user took back on the phone answers the guard with `expired` / `revoked`.

## [3.3.0] — 2026-10-12

### Security
- **Adding a passkey needs the phone.** `RelayHandler`'s `/passkey/register/options` used to hand out
  registration options to anyone holding your app's session, and a passkey approves requests on its
  own, so a stolen session cookie could become a permanent second factor. For a user with a linked
  phone the route now answers the same two-phase step as `/login` (202 with the number to show; the
  user approves a `PASSKEY_ENROLL` request on the phone) and returns the options only after that
  approval, once. Users without a linked phone are unchanged. The Touchque API enforces this too:
  `webauthn.register_options` takes the approved request id as `approval_request_id`.
- **Passkey delete needs the user.** The API now refuses `DELETE /webauthn/credentials/{id}` without
  `externalUsername`: `webauthn.delete_credential(id, external_username=...)`.

### Fixed
- **Waiting on an approval no longer hits the rate limit.** Each browser poll of `/login` counted against
  the per-user limit (5 a minute), so a user who took more than about 7.5 s to approve got a 429 while
  the push was still on the phone. A poll that carries a valid, still-waiting token only reads the
  status and now has its own per-IP budget; new attempts are counted as before.

### Added
- The waiting step carries `telemetryToken` when the workspace collects behavioural signals, so
  `@touchque/web` can send them (pass `telemetry: { apiBaseUrl }` to `touchqueFetch`). Before, the token
  never reached the browser and the bot and browser signals never ran for SDK integrations.

## [3.2.1] — 2026-10-11

### Security
- **The pre-auth relay no longer hands out a first-time linking QR.** `RelayHandler`'s `POST /login` used to answer
  an unlinked user with a linking QR code and recovery codes for whatever username was typed.
  Anyone could scan that QR first and link their own phone to someone else's account. Now it
  answers `{ state: 'enroll' }` without a QR unless `get_login_user` is set, i.e. unless the route
  only runs after your own password step. Linking from a signed-in page (`/enroll/start`, the
  step-up guard) is unchanged. Your own guards can opt out with `run_guard(..., enroll=False)`.

## [3.2.0] — 2026-10-11

### Added
- **`verify_approval_proof(proof, request_id=..., type=..., details=..., challenge_code=...,
  expected_public_key=...)`** — check the phone's own signature over the request, action,
  number-match code and details it showed, without trusting Touchque (same as the Node SDK's
  `verifyApprovalProof`). Fails closed without a pinned key unless `allow_unpinned_key=True`.
  Needs the optional extra: `pip install "touchque-authenticator[proof]"` (the core stays
  requests-only). Tested against `fixtures/approval-proof-vectors.json`, shared by all SDKs.
- **`tq.login.report_fraud(request_id, reason=..., note=...)`** — report a request you later learned
  was fraud (chargeback, account takeover, social engineering). Touchque's risk engine uses it as its
  strongest training signal; the request's status does not change. Idempotent.
- **Relay routes** for Flask (`touchque_relay_blueprint`), FastAPI (`touchque_relay_router`) and Django
  (`touchque_relay_urls` / `touchque_relay_view`), on top of a framework-agnostic `RelayHandler`: the same
  14 routes and behaviour as the Node SDK's `touchqueRouter` (`POST /login` with the two-phase guard contract,
  enrollment, offline codes, passkey ceremonies and credential management). `get_login_user` binds `/login`
  and the offline routes to the user who passed your first factor; the offline routes answer
  `403 OFFLINE_REQUIRES_FIRST_FACTOR` without it; `/enroll/start` never replaces an already linked phone
  (`409 already_linked`); sessions open only for the user Touchque returns. Pre-auth routes are rate limited
  per IP and per username by default (`FixedWindowLimiter`, `429 RATE_LIMITED` + `Retry-After`).

## [3.1.0] — 2026-09-30

### Security
- **A phone-side reject kills the offline QR.** `tq.offline.challenge(..., request_id=...)` and
  `verify_totp(..., request_id=...)` tie the QR / time-based code to the push it follows. Once the phone REJECTS the push,
  no new QR is issued for that sign-in (`409 request_rejected`) and no code — QR or time-based — finishes it
  (`reason: request_rejected`). The guard links the QR
  automatically; while the QR is on screen the guard keeps checking the push, so the page learns about a reject
  straight away (`state: rejected`) — and about an approval, which finishes the action without typing a code.

### Added
- **Number matching on the offline QR.** When the linked push (or `require_number_match=True`) uses number
  matching, `challenge()` returns `challengeCode` — print it under the QR. The phone shows it among two decoys
  after scanning and the user taps the match; the phone is never told which is right, so a wrong tap yields a code
  that fails verification. The guard's offline step carries it as `offline.challengeCode`.

## [3.0.0] — 2026-09-29

### Security
- `webhook.verify()` rejects a webhook whose signed `timestamp` is missing or
  unparseable (previously the freshness check was silently skipped).
- New `replay_cache` argument (`MemoryReplayCache`, or your own `ReplayCache`
  over Redis/DB): a second delivery of the same `jti` raises
  `TouchqueWebhookReplayException` (a subclass of
  `TouchqueWebhookSignatureException`) — answer 200 to it, it is a duplicate.

## [2.0.0] — 2026-09-28

### Added
- `Touchque()` with no arguments reads `TQ_API_KEY` / `TQ_API_SECRET` /
  `TQ_API_URL` from the environment.
- `tq.start` / `tq.check` / `tq.complete` — the headless step-up flow: start
  an approval, get back a JSON-safe "step" (the matching number, the
  enrollment QR, or a `blocked`/`frozen`/`rate_limited` refusal) to render in
  your own UI, and complete an approved request exactly once.
- `touchque.contrib.flask.require_touchque`, `touchque.contrib.django.require_touchque`,
  `touchque.contrib.fastapi.RequireTouchque` — one line per protected route,
  built on `touchque.guard.run_guard`. The matching number is now available
  **before** approval (previously only `login.request()`'s raw response
  carried it, with no framework support for relaying it to the browser, so
  number matching could not be completed through a one-line guard).
- `tq.offline` (`challenge`, `verify`, `verify_totp`) and `tq.actions`
  (`define`, `list`) — previously only in the Node SDK.
- `TouchqueAPIException.status` / `.code` / `.reason` / `.attempts_left` /
  `.retry_after`; a network failure now raises `TouchqueNetworkException`
  instead of being indistinguishable from a real API error.
- `TouchquePasskeyRequiredError`, raised by `login.verify()` when a
  phishing-resistant policy requires a passkey.
- `webauthn.delete_credential(id, external_username=...)` — scope a deletion
  to one user (previously any credential id your key could reach was
  deletable).

### Changed
- **Breaking:** default `base_url` is `https://api.touchque.com` (the
  previous default, `api-authenticator.touchque.com`, has no DNS record and
  was unreachable).
- **Breaking:** `login.verify()` now raises `TouchqueTimeoutException` (not
  `TouchqueRejectedException`) when a request expires unapproved, and returns
  `requestId` / `challengeCode` / `assurance` / `confirmedVia` alongside
  `approved` / `status`.
- Request signing now covers the query string (`GET`/`DELETE` with
  parameters) and uses a 16-byte nonce (previously 8).
- Added `details` keyword on `login.request()` / `login.verify()`:
  transaction context shown on the mobile approval screen
  (`{'Amount': '1,250.00 USD'}` or a list of `{'label': ..., 'value': ...}`).
  The API rejects out-of-limit values with a 400 (at most 8 entries, labels
  <= 40, values <= 120 characters) rather than truncating them.

## [1.3.0] — 2026-09-06

### Added
- **`webauthn` resource** (`tq.webauthn.*`), parity with the Node SDK:
  `register_options`, `register_verify`, `authenticate_options`,
  `authenticate_verify`, `primary_options`, `primary_verify`,
  `list_credentials`, `delete_credential`.
- **`Auth.get_user(external_username)`** — user link status without a push.
- `HttpClient.delete()` for `delete_credential`.
- `Login.status` now URL-encodes the request id.

### Note
- The `telemetryToken` login-response field flows through untouched (responses
  are dicts) — documented in the README's behavioral section.
- Version aligned to `1.3.0` across the server SDK line (node / go / php / python).

## [1.1.0] — 2026-08-22

### Changed
- **Breaking (distribution name only):** PyPI package renamed from
  `touchque` to `touchque-authenticator` to reflect that this SDK is scoped
  to the Touchque Authenticator (2FA/MFA) product specifically. The
  importable module name is unchanged (`import touchque`) — no code changes
  needed, only `pip install touchque-authenticator` instead of
  `pip install touchque`.

### Added
- First real automated test suite (`pytest`, 20 tests covering `Config`
  validation, `HttpClient` signing/error-handling via mocked `requests`
  calls, `Auth`, `Login` including its polling `verify()`, and `Webhook`).
  `setup.py` gained an `extras_require={"dev": [...]}` group for this.
- `LICENSE` (MIT) file, matching the license already declared in
  `setup.py`'s classifiers.

## [1.0.0] — prior to this changelog

Initial public functionality: `Auth` (generate_secret/reset_secret/
validate_secret), `Login` (request/status/verify/approve_with_recovery_code),
`Webhook` (verify).
