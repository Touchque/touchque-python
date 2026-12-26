# touchque-authenticator

The official Python server SDK for [Touchque](https://touchque.com) — biometric push
2FA, passkeys, and offline approval codes, added to any backend with one
decorator per route. Adapters for Flask, Django and FastAPI included.

[![PyPI version](https://img.shields.io/pypi/v/touchque-authenticator.svg)](https://pypi.org/project/touchque-authenticator/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)

📘 Full docs: **[support.touchque.com](https://support.touchque.com)**

## Install

```bash
pip install touchque-authenticator
# with a framework adapter:
pip install "touchque-authenticator[flask]"    # or [django] / [fastapi]
```

The importable package is `touchque` (`import touchque`).

## Setup

Get an API key and secret from your [Touchque Dashboard](https://dashboard.touchque.com):

```bash
export TQ_API_KEY=tq_auth_your_key
export TQ_API_SECRET=your_api_secret
```

`Touchque()` with no arguments reads these automatically.

## Quick start (Flask)

```python
from flask import request, jsonify
from touchque.contrib.flask import require_touchque

@app.post('/transfer')
@require_touchque('SEND_MONEY', details=lambda: {'Amount': f'{request.json["amount"]} EUR'})
def transfer():
    return jsonify(ok=True)
```

Django and FastAPI look the same:

```python
# Django
from touchque.contrib.django import require_touchque

@require_touchque('SEND_MONEY')
def transfer(request):
    ...
```

```python
# FastAPI
from touchque.contrib.fastapi import RequireTouchque, install_touchque_exception_handler

install_touchque_exception_handler(app)  # required with @touchque/web: the step at the top level

@app.post('/transfer')
def transfer(approval = Depends(RequireTouchque('SEND_MONEY'))):
    ...
```

On FastAPI, `install_touchque_exception_handler(app)` is required when your pages use `@touchque/web`:
without it FastAPI sends the step as `{"detail": {"touchque": ..., "token": ...}}` and the page never sees
it. It answers only Touchque's steps and refusals, with the same body as the Flask and Django adapters;
every other `HTTPException` goes to FastAPI's default handler, unchanged. It is a handler for
`fastapi.HTTPException`, so it takes the place of your own handler for that class (one you register after
it takes its place instead), and the `HTTPException`s you raise no longer reach a handler you set for
Starlette's `HTTPException`.

Until the user approves on their phone, the decorator answers
**`202 {"touchque": step, "token": "..."}`** instead of running your view.
Your frontend renders `step` in its own UI (a matching number, or a QR code
the first time the user links the app) and sends the same request again with
header `X-Touchque-Token: <token>` — see
[`@touchque/web`](https://www.npmjs.com/package/@touchque/web), which does
this loop for you in the browser. Once approved, the retried request reaches
your view exactly once.

While the first-time QR is up, polls answer `{"touchque": {"state": "enroll", "expiresAt": ...}}` without
`enroll`: keep showing the QR you have. About 15 seconds before it expires, a poll brings a new QR in
`enroll.qrCodeDataUrl` together with new recovery codes: the old QR and the old codes stop working, so
show the new ones. Pages on `@touchque/web` need 2.1.0.

While the push waits, every poll carries the request's `expiresAt` in the `waiting` (or
`passkey_required`) step, so a page that reads it from the latest answer stops in time. It is the
request's live expiry: when the Vishing Shield moves a push to a passkey, the request stays open 180
seconds longer for the ceremony, and the polls say so.

A guard that may not show a first-time QR (`run_guard(..., enroll=False)`, the relay's `POST /login`
without `get_login_user`, passkey registration) answers a user with no phone 202
`{"touchque": {"state": "enroll", "reason": "enrollment_off"}}`: no QR is coming, so stop polling and
ask the user to link the Touchque app first (`@touchque/web` 2.2.0 does).

A 202 state other than `waiting` and `enroll` (`passkey_required`, `offline`, an `enroll` step with a
`reason`) needs `@touchque/web`, or your own UI following the contract.

### Where the first-time QR was asked for

Before it links, the phone shows where the first-time QR was asked for (IP address, city and country,
browser and OS, time), so a person tricked into scanning someone else's QR sees that place and device.
The Touchque API records it from the request that made the QR, never in the QR. The adapters and the
relay send the browser's IP address and User-Agent for you, and `run_guard` and `client.start` send the
`ip` and `user_agent` you give them with the first-time QR, as with the push. Calling `generate_secret`
or `reset_secret` yourself, pass them as you do for login:

```python
qr = tq.auth.generate_secret(user, client_ip=request.remote_addr, user_agent=request.headers.get('User-Agent'))
# A new QR in its place (the old one stops working) records the request that asks for it, the same way:
qr = tq.auth.reset_secret(user, client_ip=request.remote_addr, user_agent=request.headers.get('User-Agent'))
```

Each QR keeps only what its own request sent: one asked for with neither a usable IP address (a
loopback one is not) nor a User-Agent has no setup context, even when it replaces a QR that had one,
and neither has an older QR. The phone reads the setup context when it checks the scanned QR with
`POST /auth/secret/validate`, its public call, and `farFromPhone` compares the place of the QR request
with the address of whoever makes that call. `auth.validate_secret` makes the same call from your
server and answers `setupContext` (a `SetupContext`, or `None`), but the phone does not need it to show
the setup context, and from your server `farFromPhone` compares with your server, not the phone.

### Refusals in your own error shape

A refusal answers 401 (nobody signed in), 403 (`rejected`, `blocked`), 408 (`expired`), 423 (`frozen`) or
429 (`rate_limited`, both with `Retry-After`), and 500 `misconfigured` / 503 `unavailable` when Touchque is
not set up or cannot be reached. The body is `{"touchque": {"state": ..., "reason": ...}}`, with
`"error": {"code", "message"}` on 401, 500 and 503. `error_body` sends your app's own shape instead:

```python
@app.post('/transfer')
@require_touchque('SEND_MONEY', error_body=lambda r: {'message': r['message'], 'code': r['code']})
def transfer():
    ...
# 403 {"message": "The approval was rejected.", "code": "rejected", "touchque": {"state": "rejected", ...}}
```

It is called for every answer with status 400 or above, never for a 202 step, with a dict:
`status`; `code` (the guard's `error.code`, else the step's `reason`, else its `state`); `message`
(`error.message`, else "The approval was rejected.", "The approval expired. Try again.", "Too many
rejected approvals. Try again later.", "Too many attempts. Try again later." or "The approval was
refused."); and `touchque`, a copy of the step. What it returns counts by its JSON encoding, the
framework's own (Flask's JSON provider, `DjangoJSONEncoder`, FastAPI's `jsonable_encoder`): what encodes
to an object (a dict, a dataclass, a pydantic model) is sent with `touchque` set to the step, so
`@touchque/web` still sees the state (no `token` is added); anything else (a string, a list, `None`) is
sent as it is. The status and headers stay. If it raises, or returns what cannot be encoded, the default
body is sent and `[Touchque] error_body failed: ...` is logged. Django's `require_touchque` and FastAPI's
`RequireTouchque` take the same option (on FastAPI it may be async); on FastAPI,
`install_touchque_exception_handler(app)` sends it as the whole body (without it, FastAPI puts it under
`"detail"`).

Every refusal (status 400 and above) also carries `X-Touchque-State: <state>`, and
`X-Touchque-Reason: <reason>` when the step has one: `@touchque/web` 2.1.0 reads the step from them when
the body has no `touchque`. A page on another origin needs them in `Access-Control-Expose-Headers`.

### Without API keys

The adapters build the default client from `TQ_API_KEY` / `TQ_API_SECRET` on the first request, not at
import, and never raise for it. While the keys are not set, a guarded route answers **500**
`{"touchque": {"state": "blocked", "reason": "misconfigured"}, "error": {"code": "misconfigured",
"message": "Two-factor approval is not configured correctly."}}` with `Cache-Control: no-store` (401
`unauthenticated` when nobody is signed in), your view never runs, and
`[Touchque] TQ_API_KEY and TQ_API_SECRET are not set: routes guarded by Touchque answer 500 misconfigured.`
is logged once (see [Logging](#logging)). It is a 500, not a 503: a deploy mistake should show in your
monitoring, not invite retries. `@touchque/web` shows "Approvals are not set up correctly on this site."

To fail fast instead, call `touchque.get_default_client()` at startup: it raises
`TouchqueConfigException` while the keys are missing, and otherwise builds the default client the
adapters, `run_guard(None, ...)` and `is_status_poll(None, ...)` share. Once built it keeps what it read,
so the environment is read once per process unless you reset it: `touchque.set_default_client(None)`
forgets the client and the next request builds it again (a test that points `TQ_API_URL` elsewhere, a
rotated key), and `touchque.set_default_client(tq)` makes your own `Touchque` the default (another
`Config`). The SDK's lines, those of the null-client path included, go to `logging.getLogger('touchque')`
whichever client is used: configure that logger to see them.

## Guard inside your handler

When your own checks come first (the balance, who owns the account), call `run_guard` in the handler
instead of the decorator. It is the same guard and never raises for Touchque. Pass `None` as the client:
the default one is built from `TQ_API_KEY` / `TQ_API_SECRET` on the first request and kept once built,
so nothing fails at import without the keys (the route answers 500 `misconfigured`, as above). Do the
action once `run_guard` returns `approved`; otherwise the adapter module's `guard_response(result)` gives
the `(status, headers, body)` its decorator sends: send `body` as JSON with that status and those headers
(`Cache-Control: no-store`, `Retry-After` on 423 and 429, `X-Touchque-State` and `X-Touchque-Reason` on a
refusal):

```python
from flask import g, jsonify, request
from touchque import guard_input_from_headers, run_guard
from touchque.contrib.flask import guard_response

@app.post('/transfer')
def transfer():
    amount = int(request.json['amount'])
    if amount > balance_of(g.user):             # your checks first: no push for a transfer you refuse anyway
        return jsonify(error='insufficient_funds'), 400

    result = run_guard(
        None, g.user.email, 'SEND_MONEY',       # None: the default client (TQ_API_KEY / TQ_API_SECRET)
        details={'Amount': f'{amount} EUR'},    # the same on every poll: build it from your own state
        ip=request.remote_addr, user_agent=request.headers.get('User-Agent'),
        **guard_input_from_headers(request.headers.get),  # X-Touchque-Token, -Offline, -Code, -Code-Type
    )
    if 'approved' not in result:
        status, headers, body = guard_response(result)  # guard_response(result, error_body) for your own shape
        return jsonify(body), status, headers

    send_money(g.user, amount)                  # once: the approval is used up
    return jsonify(ok=True, approval=result['approved'])
```

`guard_response(result, error_body)` applies an `error_body` as the decorator does (see
[Refusals in your own error shape](#refusals-in-your-own-error-shape)) and encodes its result with the
framework's JSON encoding, as the decorator does: the decorator itself answers through it. On Django,
`touchque.contrib.django.guard_response` does the same with `DjangoJSONEncoder`: send
`JsonResponse(body, status=status, safe=False)` with the headers set on it.

On FastAPI, `run_guard` blocks on its HTTP calls, so keep it off the event loop: run it with
`anyio.to_thread.run_sync` in an `async def` route, and answer with the awaitable
`touchque.contrib.fastapi.guard_response`, which awaits an async `error_body` and encodes with
`jsonable_encoder` as `RequireTouchque` does (return a `JSONResponse`, not an `HTTPException`, so there
is no `"detail"`):

```python
import anyio
from fastapi import Request
from fastapi.responses import JSONResponse
from touchque import guard_input_from_headers, run_guard
from touchque.contrib.fastapi import guard_response

@app.post('/transfer')
async def transfer(request: Request):
    user = request.state.user.email
    result = await anyio.to_thread.run_sync(lambda: run_guard(   # blocking: in a worker thread
        None, user, 'SEND_MONEY', details={'Amount': '5 EUR'},
        ip=request.client.host if request.client else None, user_agent=request.headers.get('user-agent'),
        **guard_input_from_headers(request.headers.get),
    ))
    if 'approved' not in result:
        status, headers, body = await guard_response(result)
        return JSONResponse(body, status_code=status, headers=headers)
    ...
```

A plain `def` route runs in FastAPI's threadpool already, so it may call `run_guard` directly; the
awaitable helper needs an `async def` route. `touchque.guard_response(result, error_body, encode=None)`,
the framework-free helper, encodes what `error_body` returns with the standard `json` module unless you
pass `encode` (a `datetime`, `Decimal` or `UUID` in it then sends the default body);
`guard_response_body` and `guard_response_headers` are its two halves.

The answers are the decorator's. 202 `{"touchque": step, "token": ...}` until the phone answers: the
page shows the step and sends the request again with `X-Touchque-Token` (`@touchque/web` does), and
`approved` comes exactly once, for this user, action and details. Every `waiting` / `passkey_required`
poll carries the request's live `expiresAt`. While the first-time QR is up the 202 step is
`{"state": "enroll", "expiresAt": ...}` without `enroll`: keep the QR on screen. About 15 seconds before
it expires a poll brings a new QR in `enroll.qrCodeDataUrl` with new recovery codes, and the old QR and
codes stop working. With `enroll=False` a user with no phone gets
`{"state": "enroll", "reason": "enrollment_off"}`: stop polling. A 202 state other than `waiting` and
`enroll` (`passkey_required`, `offline`, an `enroll` step with a `reason`) needs `@touchque/web`, or your
own UI following the contract. A refusal is 401, 403, 408, 423 or 429; 500 `misconfigured` and 503
`unavailable` when Touchque is not set up or cannot be reached.

With a rate limit of your own in front of it, count a request that only polls apart from a new attempt:
`from touchque import is_status_poll` and call it with the same arguments as `run_guard` (`None` for
the default client too); it is true when the request only reads the status or keeps the first-time QR.
Then pass `before_start=` to `run_guard`: it calls it at most once, right before a first-time-QR token
would start something after all (a push now that the phone is linked, or a new QR). Charge your per-user
limit there and return your 429 as a result (`{'status': 429, 'body': ...}`) to answer it instead, or
`None` to go on. The relay does this for `POST /login`.

## Action types

`"SEND_MONEY"` above is an action type: one kind of approval, with the title the phone shows and
whether it is critical. Define each one once, in the dashboard (**Developers → Action types**)
or from code:

```python
tq.action_types.define("SEND_MONEY", name="Send money", critical=True, category="payment")
```

`category` groups the action type statistics in the dashboard: one of `ACTION_TYPE_CATEGORIES`
(`sign_in`, `payment`, `transfer`, `account`, `security`, `data_access`, `admin`, `other`; case does not
matter). `None` clears it and leaving it out keeps what the dashboard has; any other value raises
`TouchqueAPIException` (400 `invalid_request`, `data['field'] == 'category'`). `define()` and `list()` return
`ActionType` dicts, with `category` a string or `None`. A request still names only its action type.

The guard refuses what is not ready. A name that is not defined is a setup error
(`TouchqueConfigException`, "Unknown action …"): the guard answers 500 with `reason: 'misconfigured'`. A type
turned off in the dashboard answers 403 with `reason: 'action_disabled'`, which stops that kind of
approval at once, without a deploy.

## Relay routes (sign-in, enrollment, passkeys, offline)

Instead of hand-writing the routes a frontend such as `@touchque/web` calls,
mount the relay: `POST /login` (two-phase, same `202` + token contract as
above), `/enroll/start`, `/enroll/status`, `/offline/challenge|verify|totp`,
`/passkey/authenticate/*`, `/passkey/login/*`, `/passkey/register/*`,
`GET /passkey/credentials` and `DELETE /passkey/credentials/<id>`.
`POST /passkey/authenticate/options` with no `email` answers options for any
passkey of your site, for `@touchque/web`'s passkey autofill
(`webauthn.primary_options()` with no username does the same).

```python
# Flask
from touchque.contrib.flask import touchque_relay_blueprint

def opened(request, response, info):          # open YOUR session here
    session['user'] = info['externalUsername']  # info: externalUsername, requestId, via

app.register_blueprint(touchque_relay_blueprint(
    tq,
    get_user_id=lambda req: session.get('user'),
    # The user who already passed your password step. Binds POST /login and the
    # offline routes to them; the offline routes stay off (403) without it.
    get_login_user=lambda req: session.get('password_ok'),
    on_authenticated=opened,
), url_prefix='/touchque')
```

```python
# FastAPI (callbacks may be async)
from touchque.contrib.fastapi import touchque_relay_router
app.include_router(touchque_relay_router(tq, get_user_id=..., get_login_user=...), prefix='/touchque')

# Django (urls.py) - CSRF stays on: send X-CSRFToken from the page, or pass csrf_exempt=True
from touchque.contrib.django import touchque_relay_urls
urlpatterns = [path('touchque/', include(touchque_relay_urls(get_user_id=..., get_login_user=...)))]
```

Every callback gets the framework's request; `on_authenticated(request,
response, info)` also gets the response that will be sent, so it can call
`response.set_cookie(...)`. Other options: `rate_limit` (on by default: 20 per
IP and 5 per username per route per minute; a dict with `window_ms` /
`per_ip` / `per_user`, or `False`), `action_type` (default `'LOGIN'`),
`get_details`, `allow_offline_without_first_factor` and `silent_sign_in` (see
[Silent sign-ins](#silent-sign-ins-stop-asking-when-nothing-is-new)). Without a framework,
call `touchque.RelayHandler(...).handle(method, path, body=..., ...)` and
send the `RelayResponse` it returns.

## The three primitives, if you're not using a framework adapter

```python
from touchque import Touchque

tq = Touchque()  # from TQ_API_KEY / TQ_API_SECRET

step = tq.start('SEND_MONEY', user='jane@acme.com', details={'Amount': '250 EUR', 'To': 'DE89...'})
# step['state']: 'waiting' (show step['number']) | 'enroll' (show step['enroll']['qrCodeDataUrl'])
#                | 'approved' | 'rejected' | 'expired' | 'passkey_required' | 'frozen' | 'blocked'

latest = tq.check(step['requestId'])

# Once approved, consume it exactly once, right before doing the protected thing:
approval = tq.complete(step['requestId'], user='jane@acme.com', action='SEND_MONEY',
                        details={'Amount': '250 EUR', 'To': 'DE89...'})
```

`complete()` verifies the approval was actually issued for this user, action
and transaction, and can only be consumed once.

## Passkeys (phishing-resistant)

Push approval and offline codes stop password reuse and push fatigue, but a
real-time phishing proxy can still relay them. A passkey can't be phished —
the browser signs your site's real origin, and Touchque refuses any other
(NIST SP 800-63B-4 §3.2.5). Register one via `tq.webauthn` on the server and
`@touchque/web`'s `passkeys.register()` in the browser; optionally require it
for critical actions in the Dashboard's Security Policy.

## Offline sign

```python
ch = tq.offline.challenge(external_username='jane@acme.com', type='WITHDRAW',
                           details={'Amount': '1,250.00 USD', 'Recipient': 'Jane Doe'})
# show ch['qrDataUrl'] — the phone scans it offline and shows a 7-character code
result = tq.offline.verify(challenge_id=ch['challengeId'], code=code)
```

**A QR that follows a push.** Pass the push's request id when the offline QR is the fallback for a push
the user already started (the guard does this for you):

```python
ch = tq.offline.challenge(user, type='LOGIN', request_id=step['requestId'])
# ch.get('challengeCode') is the number to print under the QR when number matching applies.
```

If the user **rejects the push on the phone, the offline QR dies with it**: no new QR is issued for that
sign-in (409 `request_rejected`), a code for a QR already on screen is refused (`reason: 'request_rejected'`)
and so is the time-based code (`verify_totp(..., request_id=...)`). With number matching, print `challengeCode`
under the QR: the phone shows it among two decoys and the user taps the match; a wrong tap yields a code that
fails verification.

**A QR for a terminal or a small screen.** `qr_format='compact'` returns a smaller QR (`qr` starts with `TQ3:`)
for the same challenge and the same 7-character code, and `include_qr_terminal=True` adds `qrTerminal`: the QR
drawn with Unicode half blocks, ready to print. The answer's `qrFormat` says which format `qr` is. The compact
QR carries no location block, so put what the phone should show in `details`:

```python
ch = tq.offline.challenge('jane@acme.com', type='LOGIN',
                          details={'Server': 'db-1.acme.internal', 'Account': 'deploy'},
                          include_qr_image=False, qr_format='compact', include_qr_terminal=True)
print(ch['qrTerminal'])  # then verify() the code the user types, as above
```

## Offline sign-in packs (a device with no network)

For your own device that must sign a person in for days without reaching Touchque (a laptop, a kiosk, a
field tablet): your server asks for "the next N offline sign-ins" of that person on that device, and the
device keeps them. Per slot it gets only a salt, a slow digest (PBKDF2-SHA256) and a QR sealed for the
person's phone: nothing on the device can produce a code. Requires the workspace policies
`offlineSignEnabled` and `offlineDevicePacksEnabled`.

```python
from touchque.resources.offline import Offline

# Your server, right after a sign-in the person approved on the phone at that device itself:
pack = tq.offline.issue_device_pack(
    'jane@acme.com',
    {'id': 'pc-0f1e2d3c4b5a6978', 'name': 'LAPTOP-JANE'},  # one id per device install
    'ACME\\jane',                                         # shown on the phone
    count=10, valid_days=14,                               # the defaults
)
# Send the pack to the device. Offline, it shows the lowest unused slot's QR (slot['qr'], or
# slot['qrTerminal'] in a terminal); the person scans it with the Touchque app, approves and types
# the 10-character code (XXXXX-XXXXX):
if Offline.verify_device_code(pack['kdf'], slot, typed):
    ...  # signed in: drop this slot and every lower one, keep {'index', 'at'} to report

# Back online:
tq.offline.report_device_pack_use(pack['scope']['id'], 'jane@acme.com', used)
# A lost, stolen or reinstalled device:
tq.offline.revoke_device_scope(pack['scope']['id'], reason='lost')
```

- Issue a pack only after a sign-in the person approved on the phone **at that device itself**, never for a
  remote session.
- Show the QR of the **lowest unused slot** and accept a code only for that slot; then drop it and every
  lower one.
- Lock after **5 wrong codes in 15 minutes**, refuse when the device's **clock went back** (keep the latest
  time you have seen), and drop a pack's slots at its own `validUntil` (their QRs carry it: a newer pack does not
  extend older slots).
- Report the slots used when the device is back online, and **revoke a lost device**; a reinstalled device
  gets a new scope id. `Offline.normalize_device_code()` and `Offline.format_device_code()` ignore case,
  spaces and dashes.

## Webhooks

```python
from touchque import WebhookEvents, WebhookReasons
from touchque.exceptions import TouchqueWebhookSignatureException

try:
    # raw_body is text: in Flask request.get_data(as_text=True), in Django request.body.decode('utf-8').
    event = tq.webhook.verify(raw_body=request.get_data(as_text=True), signature=request.headers['X-Signature'])
except TouchqueWebhookSignatureException:
    return '', 403  # not from Touchque
if event.get('event') == WebhookEvents.APPROVAL_REVOKED:
    end_sessions_built_on(event['requestId'])
```

Login results carry `status` (`SUCCESS` | `REJECTED`) and, when rejected, a `reason` (`WebhookReasons`):
`user_rejected`, `user_reported_fraud`, `user_reported_coached` (the user said someone on the phone told
them to approve), `risk_reversed`, `risk_step_up`, `approval_signature_invalid`, `device_integrity_failed`,
`vishing_suspected` and `phishing_origin` (see Vishing Shield). Treat a reason you do not know as a rejection.
Event webhooks carry `event` (`WebhookEvents`): `DEVICE_LINKED`, `DEVICE_UNLINKED`, `PASSKEY_REGISTERED`,
`PASSKEY_DELETED`, `APPROVAL_RECONFIRMED`, `APPROVAL_REVOKED`. Ignore events you do not know.

## Vishing Shield (someone on the phone guiding the user)

The phone tells Touchque, signed with its hardware key, whether a call was active (or just ended), the screen
was shared or the phone remote-controlled when the user tapped Approve. Depending on the server's mode:

- **Passkey instead.** A user with a passkey finishes in the browser: the request stays open and turns into
  `passkey_required` mid-flight. The step-up flow and the relay handle it; the blocking `login.verify` raises
  `TouchquePasskeyRequiredError` (`reason == 'step_up'`). No offline or recovery code can finish such a request.
- **Refused.** A critical action without a passkey is rejected (`reason: vishing_suspected`).
- **Provisional.** Anything else is approved with `provisional` set on the approval dict from `complete`. Let the user
  in, but treat the session as limited: Touchque refuses the user's critical actions (`blocked` / `provisional`)
  until the phone re-confirms after the call (`APPROVAL_RECONFIRMED`). `APPROVAL_REVOKED` (`reason` `COACHED` or
  `UNDO`) means end the session; an approval revoked before you consumed it can no longer be consumed
  (409 `revoked`).

**Mirror Alarm.** The first waiting step carries `canary.url`. `@touchque/web` loads it on the page showing the
sign-in and sends a beacon to it, so a real-time phishing proxy in front of your site shows up as itself: the
approval is refused (`reason: phishing_origin`) and the phone warns the user. Allow the canary host in your
Content-Security-Policy (`img-src` and `connect-src`).

## Touchque Actions (your code in the approval pipeline)

Alerts, step-ups and refusals by country, local time, role or amount, passkeys
for admins — from a template or a few lines of JavaScript, replayed against your
real recent sign-ins before they go live. Full guide: [support.touchque.com/actions](https://support.touchque.com/actions).

```python
tq.actions.deploy('night-alert', trigger='approval.decided',
                  template={'id': 'alert', 'params': {'channel': 'slack', 'when': {'countries': ['TR'], 'hours': {'from': 0, 'to': 6}}}})

draft = 'exports.onExecute = async (event, api) => { if (event.context?.amount > 10000) api.stepUp("Over 10,000"); };'
report = tq.actions.dry_run(trigger='login.request', code=draft)   # report['transitions'] → {'push→number_match': 3}
tq.actions.deploy('big-transfers', trigger='login.request', code=draft)
```

Give Actions what only your server knows with `context=` (never shown on the
phone): `@require_touchque('SEND_MONEY', context=lambda: {'amount': request.json['amount']})`.
Loosening calls need a capability an admin approves on their phone. Action types
moved to `tq.action_types` in 4.0.

## AI agents (an identity per agent, never your API key)

Register each agent with its **public** key; the private key stays where the agent runs. The agent signs in
with its own key and gets a 10-minute token bound to that key (DPoP). `pip install "touchque-authenticator[agent]"`.

```python
from touchque import Touchque, TouchqueAgent, generate_agent_key

keys = generate_agent_key()                      # or where the agent runs
agent = client.agents.create('Invoice bot', ['PAY_INVOICE'], public_key=keys['public_jwk'],
                             owner_email='ada@acme.com', platform='langchain')
# store agent['id'] and keys['private_jwk'] in the agent's secrets (TQ_AGENT_ID, TQ_AGENT_KEY)

me = TouchqueAgent().me()                        # in the agent
```

`client.agents.suspend(agent_id)` stops one agent at once, `client.agents.set_kill_switch(True)` every agent.

```python
ask = agent.request_approval('jane@example.com', 'PAY_INVOICE', [{
    'type': 'payment_initiation', 'instructedAmount': {'currency': 'TRY', 'amount': '500.00'},
    'creditorName': 'Jane Doe', 'creditorAccount': {'iban': 'TR330006100519786457841326'}}], reason='October rent')
reply(f"Type {ask['challengeCode']} in the Touchque app to approve.")
token = agent.wait_for_approval(ask['approvalId'])['approvalToken']

# in your executor, right before paying: used once, only for what you are about to do
approval = client.agents.redeem_approval(token, user='jane@example.com', type='PAY_INVOICE',
    authorization_details={'type': 'payment_initiation', 'instructedAmount': {'currency': 'TRY', 'amount': '500.00'}})
```

In an agent framework, a policy says who approves which tool calls and what their
phone shows; the tool runs only after the person approved, `current_approval()`
holds the approval token inside it, and the function keeps its signature (LangChain
`@tool`, LlamaIndex `FunctionTool.from_defaults`, OpenAI Agents SDK `@function_tool`):

```python
from touchque import ApprovalPolicy, with_touchque_approval, current_approval, approve_interruptions_with_touchque, touchque_can_use_tool, guard_mcp_session

policy = ApprovalPolicy(agent, user='jane@example.com', type='PAY_INVOICE',
    details=lambda a, tool: [{'type': 'payment_initiation', 'instructedAmount': {'currency': 'TRY', 'amount': a['amount']}, 'creditorAccount': {'iban': a['iban']}}],
    on_challenge=lambda s, tool: reply(f"Type {s['challengeCode']} in the Touchque app to approve."))

@tool
@with_touchque_approval(policy)
def pay_invoice(iban: str, amount: str) -> str:
    return bank.pay(iban, amount, current_approval()['approvalToken'])

state = approve_interruptions_with_touchque(result, {'pay_invoice': policy})       # OpenAI Agents SDK
options = ClaudeAgentOptions(can_use_tool=touchque_can_use_tool({'pay_invoice': policy}))  # Claude Agent SDK
session = guard_mcp_session(session, {'pay_invoice': policy})                      # an MCP ClientSession
```

Agents also stop when their review date passes and when their owner leaves the organization.

### Cross App Access (ID-JAG) and A2A agent cards

An organization's identity provider (Touchque SSO) can let one of its apps reach another service for a member with no consent screen (Cross App Access, ID-JAG, an open IETF draft): the app trades the member's ID token for an ID-JAG, then the ID-JAG for an access token at the other service. If you run an authorization server, the verifier checks an ID-JAG (issuer, single audience, your client, expiry, `typ`) and uses it once. Before your agent trusts another agent's A2A card, check its signatures (A2A 1.0 §8.4: JWS over the RFC 8785 canonical card); keys named by `jku` are only fetched from the card's own host or hosts you trust.

```python
from touchque import request_id_jag, redeem_id_jag, IdJagVerifier, verify_agent_card

jag = request_id_jag(issuer='https://sso.touchque.com', client_id=client_id, client_secret=secret,
                     id_token=id_token, audience='https://auth.files.example')
tokens = redeem_id_jag(token_endpoint='https://auth.files.example/token', client_id='acme',
                       client_secret=files_secret, assertion=jag['assertion'])

# Your own authorization server (jwt-bearer grant). Build the verifier once: its used-once jti store
# and key cache live in the instance (several processes share used jtis through first_use=).
verifier = IdJagVerifier(issuer='https://sso.touchque.com', audience='https://auth.files.example')
claims = verifier.verify(form['assertion'], client_id=authenticated_client_id)

verify_agent_card(card, card_url='https://agent.example/.well-known/agent-card.json')
```

DPoP binding (RFC 9449), optional: pass one key as `dpop_key=` to both calls (each sends a fresh proof, for the URL requests sends) and the identity provider binds the ID-JAG to it (`cnf.jkt`), so a copy is useless without the key; `jag['dpop_bound']` says whether it did. When a token endpoint refuses with `use_dpop_nonce` (the JSON `error` of a 400 or 401, or a 401's `WWW-Authenticate: DPoP error="use_dpop_nonce"`) and its `DPoP-Nonce` header holds one valid nonce (printable ASCII except space, `"` and `\`; sent on several lines, the same nonce on each), the call sends the same request once more with a proof that carries that nonce; a missing, empty or invalid `DPoP-Nonce`, or one with different values, gets no retry. The access token is DPoP-bound too: send it as `Authorization: DPoP <token>` with `DPoP: id_jag_dpop_proof(dpop_key, url, method=..., access_token=token)`. The proof's `htm` is the method trimmed of ASCII whitespace and uppercased; its `htu` is the URL with the scheme and host lowercased, user info and the default port dropped, `/` for an empty path, the path kept exactly as given and no query or fragment, so pass the URL your HTTP client sends (requests removes dot segments and percent-encodes some characters: see `requests.Request('GET', url).prepare().url`). An empty `access_token` or `nonce` is left out. Unbound ID-JAGs work as before. DPoP, `IdJagVerifier` and `verify_agent_card` need `pip install "touchque-authenticator[agent]"`.

Only a 2xx answer with a JSON object is a result. Any other status, a redirect included (redirects are not followed), raises `IdJagError` with that `status` and the body's OAuth `error` as `code` (`server_error` without a valid one); a 2xx without a JSON object raises `invalid_response` with its `status`; a token endpoint that cannot be reached or whose answer requests cannot read (refused, reset, host not found, the 10-second timeout, a header line over 64 KB) raises `temporarily_unavailable` with no `status` and the requests exception as `__cause__`. Every `IdJagError` of the call keeps the latest valid nonce the server sent in `dpop_nonce`.

An authorization server of another company that accepts Touchque ID-JAGs must verify the DPoP proof itself (`typ` `dpop+jwt`, the signature with the `jwk` in it, `htm`, `htu`, `iat`, each `jti` once, and the nonce if it requires one) before it calls `verify()`, because `verify()` uses up the ID-JAG's `jti`: the other way round, a proof refused with `use_dpop_nonce` would leave the client's retry with the same ID-JAG refused as already used. It must also check `cnf.jkt`, refusing a bound ID-JAG unless the proof key's thumbprint matches; `verify()` does that part when you pass the proof's thumbprint as `dpop_jkt` (`jwk_thumbprint(jwk)` for P-256 and Ed25519 keys), and refuses a bound ID-JAG without it before using it up.

```python
import requests
from touchque import create_id_jag_dpop_key, id_jag_dpop_proof

dpop_key = create_id_jag_dpop_key()           # P-256; keep it in this process
jag = request_id_jag(..., dpop_key=dpop_key)  # jag['dpop_bound']: the ID-JAG carries dpop_key.thumbprint
tokens = redeem_id_jag(..., assertion=jag['assertion'], dpop_key=dpop_key)

url = 'https://api.files.example/v1/files'
proof = id_jag_dpop_proof(dpop_key, url, method='GET', access_token=tokens['access_token'])
r = requests.get(url, headers={'Authorization': f"DPoP {tokens['access_token']}", 'DPoP': proof})
# 401 with DPoP error="use_dpop_nonce": the same request with a new proof, nonce=r.headers['DPoP-Nonce']

# Your authorization server: first your own check of the request's DPoP proof (and nonce), then
claims = verifier.verify(form['assertion'], client_id=authenticated_client_id, dpop_jkt=proof_jkt)
# claims['cnf_jkt']: the thumbprint the ID-JAG is bound to (None when unbound)
```

## Shared Signals (security events from Touchque SSO)

Touchque SSO tells your app when something happens to a member's account after sign-in, as Security Event Tokens
(OpenID Shared Signals Framework 1.0): CAEP `session-revoked`, `credential-change`, `device-compliance-change`; RISC
`account-disabled`, `credential-compromise`. The organization's admin adds your app as a receiver (Organization >
Continuous access), by push to your endpoint or by poll. The verifier finds the keys through the issuer's
`/.well-known/ssf-configuration` and checks the signature, `typ`, issuer, audience and that there is one event; `txn`
is the case code of Touchque's decision. A SET does not expire: keep the `jti`s you handled and skip a repeat.
`pip install "touchque-authenticator[agent]"`.

```python
from touchque import SecurityEventVerifier, SecurityEventError, poll_security_events

verifier = SecurityEventVerifier(issuer='https://sso.touchque.com', audience='https://app.example.com')

# Push (RFC 8935): the SET is the request body (application/secevent+jwt).
@app.post('/ssf')
def ssf():
    try:
        event = verifier.verify(request.get_data(as_text=True))
    except SecurityEventError as e:  # e.code: invalid_request, invalid_key, invalid_issuer, invalid_audience
        return {'err': e.code, 'description': str(e)}, 503 if e.code == 'temporarily_unavailable' else 400
    if event.name == 'session-revoked':
        end_sessions_of(event.subject.get('email'))
    return '', 202

# Poll (RFC 8936): acknowledge what you handled on the next call.
out = poll_security_events(url=poll_url, token=stream_token, ack=handled_jtis, max_events=50)
for jti, token in out['sets'].items():
    event = verifier.verify(token)  # then act on it as above
```

## Silent sign-ins (stop asking when nothing is new)

A user who approved on their phone in this browser a little while ago, from the same phone, network and country,
with no risk signal since, does not need another push. Touchque's risk engine decides; your server only skips the
push when it says so.

1. In the browser, `@touchque/web` 2.0.0 with `createTouchqueWeb({ browserKey: true })` keeps a non-extractable
   key for your site and sends a fresh, signed proof of it in the `X-Touchque-Browser` header.
2. On the server, turn on `silent_sign_in`:

```python
# Flask (Django's require_touchque and FastAPI's RequireTouchque take the same option)
@app.post('/login/2fa')
@require_touchque('LOGIN', user=lambda: session.get('password_ok'), silent_sign_in=True)
def login_2fa():
    # g.touchque['assurance']['method'] is 'silent' when no push was needed.
    return jsonify(ok=True)

# Relay POST /login
app.register_blueprint(touchque_relay_blueprint(
    tq,
    get_user_id=lambda req: session.get('user'),
    get_login_user=lambda req: session.get('password_ok'),
    silent_sign_in=True,  # or {'max_age_seconds': 8 * 3600} for your own limit
), url_prefix='/touchque')
```

With it on, a new attempt that carries the header first calls `tq.risk.check`. Only an answer of exactly
`prompt: false` approves it at once, with nothing sent to the phone: the approval has
`assurance == {'phishingResistant': False, 'method': 'silent'}`, `confirmedVia == 'SILENT'`,
`requestId == 'silent'` and `reasons` (`known_browser`, `recent_approval`, `same_phone`, `familiar_network`,
`no_risk_signal`); the relay calls `on_authenticated` with `via: 'silent'`. Anything else, and any error in the
check, starts the usual push with the proof attached, so its approval makes the browser known. Polling with the
token never checks again. `run_guard(..., browser_proof=..., silent_sign_in=True)` does the same for your own
framework (`silent_input_from_headers` reads the header).

Touchque only lets a sign-in through silently when all of this holds: the browser proved its key and was approved
on the phone (a confirmed push, not one approved during a call, or a passkey) within your `max_age_seconds` and at
most 7 days ago, by the phone that is linked now; the country and the network were seen in the user's earlier
approved sign-ins; the risk engine allows it with no risk signal; and the action is an everyday one. A critical
action always asks. In `shadow` mode (`silentMode`) it always asks and the reasons say what would have happened.

Without the adapters:

```python
browser_proof = request.headers.get('X-Touchque-Browser')
risk = tq.risk.check(user, type='LOGIN', client_ip=request.remote_addr, browser_proof=browser_proof)
if risk['prompt'] is False:
    return open_session(user)  # risk['reasons'] say why
step = tq.start('LOGIN', user, ip=request.remote_addr, browser_proof=browser_proof)  # the approval makes the browser known

browsers = tq.risk.browsers(user)['browsers']  # for an "approved browsers" list
tq.risk.forget_browsers(user)                  # all; or thumbprint=... for one
```

Forget a user's browsers after a password reset or a "sign out everywhere". `risk.check` reads the answer
fail-closed (`parse_risk_check`): `prompt` is `False` only when Touchque answered the boolean `false`; malformed
`reasons` become `[]` and a missing `assurance` is `'normal'`. With `login.request`, pass the check's
`correlationId` as `parent_correlation_id` on the push that follows (see below).

## Risk level, Device risk and one sign-in across calls

**`riskLevel` instead of a score.** Approvals and decisions say how risky Touchque's risk engine found them in one
word: `low` (allowed without number matching), `medium` (number matching for a signal that is not a blind spot),
`high` (a hard signal), `critical` (the engine refused it), `unknown` (the only friction is a blind spot, such as no
usable address) or `unavailable` (no verdict). It is in the answers of `login.request`, `login.status`,
`webauthn.primary_verify`, `offline.challenge`, `offline.verify_totp` and `recovery.start`, and in the login-result
webhooks. `riskScore`, where an answer still has it, is a capped sum of the risk flags' weights, not a probability:
compare `riskLevel`. Older servers leave it out.

**The page's Device risk identification.** With the Device risk tag on the page, the form carries
`touchque_request_id`, or the request the `X-Touchque-Device` header. Pass it as it came as
`device_risk_request_id` to `login.request`, `risk.check`, `offline.challenge`, `offline.verify_totp`,
`webauthn.primary_verify` and `recovery.start`: it is sent whenever it is a string, cut to 64 characters. `''` says
the page should have carried one and did not (`device_identification_missing`, measured only); leave it out (`None`)
on pages without the tag. The offline QR and code, passkey sign-in and recovery also take `client_signals`,
`device_risk`, `security_changes` and `context`, as `login.request` does, so your workspace's access rules and
Actions see the same evidence on every channel.

**One sign-in across calls.** `risk.check` answers `correlationId`, and so does `webauthn.primary_verify` when it
asks for a step-up. Pass it as `parent_correlation_id` on the `login.request` that follows for the same user, within
10 minutes: Touchque's risk engine then reads them as one sign-in (any other value is ignored). Set
`passkey_capable=True` when your page can run a passkey ceremony for the request: when the risk check asks for a
phishing-resistant approval and the user has a passkey, the request then waits for the passkey (`requiresPasskey`)
instead of a push.

```python
device_risk_request_id = request.form.get('touchque_request_id') or request.headers.get('X-Touchque-Device')
passed = tq.webauthn.primary_verify(attempt_id, response, client_ip=request.remote_addr,
                                    user_agent=request.headers.get('User-Agent'),
                                    device_risk_request_id=device_risk_request_id)
if passed.get('requiresStepUp'):
    push = tq.login.request(passed['externalUsername'], type='LOGIN', client_ip=request.remote_addr,
                            device_risk_request_id=device_risk_request_id,
                            parent_correlation_id=passed.get('correlationId'), passkey_capable=True)
    print(push.get('riskLevel'), push.get('caseCode'))  # 'medium', 'K7P-2QX'
```

**The adapters do it for you.** `require_touchque` (Flask, Django) and the relay (`RelayHandler`, so the Flask
Blueprint, the Django URLs and the FastAPI router) forward the page's identification by themselves: the body's
`touchque_request_id` first (Flask `request.form` or a JSON body, Django `request.POST` or a JSON body, the relay's
JSON body), then the `X-Touchque-Device` header (`@touchque/web` sends it). FastAPI's `RequireTouchque` reads the
header only, so your route still gets the body. A new attempt sends it on the push and on the silent check (polls
send nothing), and the push after a silent check is linked to it. The relay says it can run the passkey step
(`passkeyCapable`); set `passkey_capable=True` on `require_touchque` or `RequireTouchque` when your page runs it
(`@touchque/web` with the relay mounted). Passkey sign-in forwards the identification too; the offline routes need
none (Touchque links the push the QR follows). `offline.challenge()` and `offline.verify_totp()` take
`passkey_capable=True` as well: only then does a passkey the risk check asks for refuse the QR or the code.

```python
@app.post('/transfer')
@require_touchque('SEND_MONEY',
                  device_risk_required=True,   # these pages always carry the tag: a missing identification is sent as ''
                  passkey_capable=True)        # the page runs @touchque/web's passkey step (relay mounted)
def transfer(): ...

touchque_relay_blueprint(tq, get_user_id=..., device_risk=lambda req: session.get('device_request_id'))
RequireTouchque('SEND_MONEY', device_risk=False)  # forward nothing
```

**When the risk check cannot answer.** Your workspace decides (App user policy, "When the risk check cannot
answer"): ask with number matching (the default), refuse critical actions, or refuse. A refusal raises
`TouchqueRiskUnavailableException` (503 `risk_unavailable`): `retryable` is `True`, try again after `retry_after`
seconds, and show `case_code` if it keeps happening. The silent check never refuses: it asks.

## Never Locked Out (lost, dead or new phone)

A user whose phone is gone moves to a new phone without a help desk. Colleagues they named beforehand vouch on their own
phones, each typing a number the user reads them on a call; then a cooling-off (default 60 minutes) lets the old phone, any
voucher or an admin stop it. The risk engine can refuse it or ask for more vouchers, and for 24 hours afterwards critical
actions are refused. It is an option: offer it next to passkeys and the old phone's transfer, never as the only way. Every
step is a hash-chained receipt (`receipts`); a voucher's step carries the signature of their phone's hardware key.

```python
# Settings page, after an approval on the user's phone:
tq.recovery.set_vouchers(user, ['bo@acme.com', 'cy@acme.com'])

# "I lost my phone", after the password:
r = tq.recovery.start(user, client_ip=ip, display_name='Ada', fallback_vouchers=admins)
show_qr(r['bindUri'])                      # the Touchque app on the new phone scans it
now = tq.recovery.status(r['recoveryId'])  # each voucher's 'code' to read to them
# now['status']: AWAITING_DEVICE -> VOUCHING -> COOLING -> COMPLETED (or VETOED / EXPIRED / FAILED)

tq.recovery.veto(r['recoveryId'], by='admin@acme.com')  # an admin who does not believe it
```

## "Why?": case codes instead of guesswork

Every approval decision names a short case code (`K7P-2QX`: 6 characters, no I, O, 0 or 1). A user who was asked to
match a number, needed a passkey or was refused reads it out to your support team, and the team opens the whole
decision by it in the Touchque dashboard (Logs → Look up a case): what went in, each check's verdict (the access rule
that matched, the risk signals that were acted on and the ones only measured), and the single change that would have
let it through. No screenshots, no log digging. The code opens nothing on its own: only your workspace sees its
decisions.

```python
step = client.start('WITHDRAW', user, ip=request.remote_addr)
# step['caseCode'] -> 'K7P-2QX'; step['reasons'] -> [{'code': 'critical_action', 'text': 'The action is marked critical'}]
try:
    client.login.request(user, type='LOGIN')
except TouchqueAPIException as err:
    if err.case_code:
        show(f'Tell your support team: {err.case_code}')
```

`caseCode` is in the `login.request` and `risk.check` answers, the answers of the offline QR and code, passkey
sign-in and `recovery.start`, and every step (the guard keeps it while it waits);
`TouchqueAPIException.case_code` carries it on refusals.

## Blocking `verify()` and number matching

`tq.login.verify()` sends the request and waits for the phone in one call. With number matching (your option, a
workspace policy, a critical action or the risk engine can turn it on) the phone asks the user to pick a number,
and the call returns only after they have. Pass `on_challenge`: it runs once, right after the request is created
and before the wait. **Show `challengeCode` to the user now; the phone asks for it.**

```python
def show(challenge):
    if challenge.get('challengeCode'):
        notify_user(f"Pick {challenge['challengeCode']} on your phone", case=challenge.get('caseCode'))

tq.login.verify(user, 'SEND_MONEY', on_challenge=show)
```

It gets a dict with `requestId`, `expiresAt` and, when present, `challengeCode`, `reasons` and `caseCode`. It is
not called when only a passkey can approve (`verify()` raises `TouchquePasskeyRequiredError` first). An exception it
raises is logged (`touchque` logger, warning) and ignored: `verify()` keeps waiting. In a web request, where the
page hears nothing until you answer, use the relay or `tq.start()`: their first answer already carries the number.

## Verifying the device proof (no need to trust Touchque)

Every approval from a phone with a hardware key carries `approvalProof`: the phone's own
signature over the request id, action, number-match code and the exact details it showed.
`pip install "touchque-authenticator[proof]"`, then:

```python
from touchque import verify_approval_proof

ok = verify_approval_proof(
    event['approvalProof'], request_id=request_id, type='WITHDRAW', details=details,
    challenge_code=challenge_code,
    expected_public_key=user.touchque_device_key,  # stored from their first verified approval
)
```

Without `expected_public_key` it returns `False` unless `allow_unpinned_key=True` (trust on first
use — store `proof['publicKey']`, then pin it).

## Reporting fraud

Learned later that an approved request was fraud? Report it — it is the strongest signal
Touchque's risk engine learns from, and it stays in your audit log:

```python
tq.login.report_fraud(request_id, reason='chargeback', note='Disputed by card holder')
# reason: 'chargeback' | 'account_takeover' | 'social_engineering' | 'other'
```

## Pairing a browser by QR code

Your page shows a QR code, the person scans it with the Touchque app, and the phone that scanned is the one asked to approve, with number matching. Your page sends the thumbprint of its browser key (`@touchque/web` `browserKey.thumbprint()`); the nonce in the QR never leaves your server (Touchque keeps its hash).

```python
p = client.qr_pairings.create(key_thumbprint, client_ip=ip, user_agent=ua)
# show p['uri'] (touchque://pair-browser?...) as a QR code; poll:
now = client.qr_pairings.get(p['pairingId'])          # waiting -> scanned -> confirmed
if now['state'] == 'confirmed':
    client.login.request(now['externalUsername'], qr_pairing=p['pairingId'])
# or: client.qr_pairings.refuse(p['pairingId'], 'device_not_approved', 'Ask IT to approve this computer.')
```

`get` says `scanned` / `confirmed` once a phone holding one of your users' accounts read it (with `proximity`: same network, same country), `reported` when the person said someone told them to scan it (their 2FA freezes). `refuse` tells the phone why your own checks said no.

## A code typed back on the phone

When a sign-in needs a code another service sent the person (a text message, WhatsApp, e-mail), ask them to type it on the phone instead. The phone encrypts it to a one-time key you made for this request: Touchque only ever holds the ciphertext. Such a request lives 5 minutes.

```python
key = new_code_reply_key()   # pip install "touchque-authenticator[proof]"; keep key['private_key']
sent = tq.login.request(user, reply={'kind': 'code', 'key': key['public_key'], 'channel': 'sms', 'target': '+**********26'})
status = tq.login.status(sent['requestId'])   # once CONFIRMED
code = open_code_reply(key['private_key'], sent['requestId'], status['reply']['ct']) if 'reply' in status else None
```

## Safe Guard (Safe transactions approved on the phone)

TouchqueSafeGuard is a transaction guard for a Safe: a transaction runs only with approvals signed by the P-256 keys on its approvers' phones. You send the raw transaction; the phone decodes it itself, shows its own rows and signs what it computed with a key only its biometrics unlock. Delegatecalls, changes to the Safe and proxy upgrades are governance: scheduled, time-locked and vetoable. A phone without that key yet gets `409 crypto_key_missing`.

```python
from touchque import verify_safe_approval, with_safe_approvals, safe_schedule_call   # pip install "touchque-authenticator[proof]"

target = {'chainId': 1, 'safe': SAFE, 'guard': GUARD, 'tx': {'to': to, 'value': 0, 'data': data, 'operation': 0, 'nonce': 42}}
sent = tq.safe_guard.request('treasurer@acme.com', 'safe_payment', {   # an action type from your dashboard
    **target,
    'config': {'threshold': 2, 'govThreshold': 3, 'govDelay': 172800, 'exitDelay': 259200},
    'batchTargets': [MULTI_SEND_CALL_ONLY],
    'approverIndex': 0,   # this approver's index in the guard
})
done = tq.safe_guard.wait_for_approval(sent['requestId'])   # 5 minutes at most
approval = done['safeTx']['approval']

# Check it yourself: your own transaction, the approver's key from the guard on chain, and what you will do with it.
purpose = done['safeTx']['purpose']   # 'approve' (execute it) or 'schedule' (a governance change)
check = verify_safe_approval(target, approval, approver_key, purpose=purpose, approver_index=0)
if not check['valid']:
    raise RuntimeError(f"approval refused: {check['reason']}")
if purpose == 'approve':
    signatures = with_safe_approvals(owner_signatures, [approval])   # execTransaction(..., signatures)
else:
    data = safe_schedule_call(SAFE, check['governanceHash'], [approval])   # a call to the guard; runs after govDelay
```

`verify_safe_approval` makes the guard's check off chain, so a co-signer or your own server never has to trust Touchque: it computes the Safe transaction hash (EIP-712) and the governance hash from the raw fields, rebuilds the 149-byte message the phone signed and checks the P-256 signature. Without `purpose` it accepts only an approval to execute this exact transaction (`approve`); an approval that schedules a governance change covers neither the Safe nonce nor the gas fields, so it passes only when you name `purpose='schedule'`. It refuses a high `s`, an approval that expired or is valid for more than a day, another approver index, and, when you pass `rows` or `display_digest` from your own decoding, rows the phone did not show. `reason` is `approval_malformed`, `public_key_invalid`, `approver_index_mismatch`, `approval_expired`, `rows_differ`, `high_s` or `signature_invalid`. `safe_tx_hash`, `safe_governance_hash`, `safe_approval_message` and `safe_display_digest` are exported too.

## Testing your routes

`touchque.testing.FakeTouchque` is a `Touchque` client that answers in memory: no network, no API keys,
no Node.js. The real guard runs, so your routes answer what they answer in production, and your test
plays the phone:

```python
# test_transfer.py
import pytest
from touchque.testing import FakeTouchque

from myapp import app  # @require_touchque('SEND_MONEY', ...) with no client


@pytest.fixture
def tq():
    with FakeTouchque() as fake:  # the default client until the test ends
        yield fake


def test_transfer_needs_an_approval(tq):
    client = app.test_client()
    first = client.post('/transfer', json={'amount': 5})
    assert first.status_code == 202
    token = first.get_json()['token']

    tq.approve()  # the person approves on the phone
    done = client.post('/transfer', json={'amount': 5}, headers={'X-Touchque-Token': token})
    assert done.status_code == 200
    assert tq.requests[-1]['details'] == [{'label': 'Amount', 'value': '5 EUR'}]
```

A route given `client=` uses that client: pass the fake there instead (`tq.install()` / `tq.uninstall()`
are the context manager's two halves).

- `tq.approve()`, `tq.reject()`, `tq.expire()`: the latest request, or one by its id
  (`tq.approve(request_id)`; `via='WEBAUTHN'` approves with a passkey).
- `FakeTouchque(auto_approve=True)` (or `tq.auto_approve = True`): every request is approved as it is
  made. The first request still answers 202; the next one runs the route.
- Every user has a phone linked. `tq.unlink(user)` shows them the first-time QR instead
  (`FakeTouchque(linked=False)`: nobody has one); `tq.link(user)` is the phone scanning it.
  `tq.secret_ttl_ms` is how long a QR works (5 minutes). A guard that may not show the QR
  (`run_guard(..., enroll=False)`, the relay's `POST /login` without `get_login_user`) answers such a
  user `{'state': 'enroll', 'reason': 'enrollment_off'}`.
- `tq.setups`: the first-time QRs made, a reset's included (`user`, `secret`, `clientIp` and
  `userAgent` as your app sent them, `requestedAt`, `expiresAt`). `tq.auth.validate_secret(secret)`
  answers like the API, with `setupContext`: the fake's GeoIP knows `203.0.113.7` (Berlin) and
  `198.51.100.23` (New York), a loopback address, such as the test client's `127.0.0.1`, is not kept,
  and `farFromPhone` is `None`.
- Each request's `expiresAt` is 30 seconds after it was made (`tq.requests[-1]['expiresAt']`), and the
  step and every poll carry it. The fake never expires a request by time: call `tq.expire()`.
- `FakeTouchque(number_match=True)`: pushes ask for the number `47`.
- `tq.requests` (`id`, `user`, `type`, `details`, `referenceId`, `status`) and `tq.calls` (`method`,
  `path`, `body`): what your app asked Touchque, in order.
- Offline approval: the code is `ABCD123`, the time-based code `123456`. Calls outside the step-up
  (recovery, agents …) raise `TouchqueAPIException` 404. `FakeClient` is another name for it.
- Like the API, the answers carry `riskLevel` (`tq.risk_level`; by default `'low'`, `'medium'` with
  `number_match`), and each silent sign-in check its own `correlationId`.

## Errors

All SDK errors extend `TouchqueException`: `TouchqueAPIException`,
`TouchqueNetworkException`, `TouchqueRejectedException`,
`TouchqueTimeoutException`, `TouchqueWebhookSignatureException`,
`TouchqueConfigException`.

Refusals to branch on are in `TouchqueErrorCodes` (`err.code`; `err.reason` says by what):
`risk_unavailable` (503: the risk check could not answer and your workspace refuses then; a
`TouchqueRiskUnavailableException`, still a `TouchqueAPIException`, with `retryable` `True` and
`retry_after`), `phone_not_attested` (403: your workspace accepts only an attested phone here),
`passkey_required` (403, `reason` `'action'`: one of your Touchque Actions, or `'risk'`: the risk check),
`blocked` (403, `reason` `'action'`, `'risk'`, `'geo_policy'`, `'access_policy'`…) and
`requested_by_not_allowed` (400: a platform-only field). `offline.verify()` and `offline.verify_totp()`
return these as `{'approved': False, 'reason', 'detail'?}` (`detail`: what lay behind it), except
`risk_unavailable`, which they raise.

A feature your organization cannot use here raises a `TouchqueFeatureException` (still a `TouchqueAPIException`, status 403) with `feature` (`device_risk`, `ai_agents`…) and `feature_reason`: `TouchqueFeatureNotInPlanException`, `TouchqueFeatureReadOnlyException` or `TouchqueFeatureOffException` — not in its plan (Touchque turns modules on: ask Touchque support at support.touchque.com), being turned off (reads work for 14 days, changes are refused) or switched off on this Touchque deployment.

### Case codes and request ids

Every `TouchqueAPIException` carries two ids, 5xx errors included:

- `err.case_code`: the code to show your end user, e.g. "Something went wrong. Tell support: 7K2-P9Q-XMB". A 5xx answer
  carries an error code (9 characters, XXX-XXX-XXX); a refusal carries its "Why?" code (`K7P-2QX`). It may be `None`.
- `err.request_id`: the call's `X-Request-Id`. Log it with your own error.

Your team can open the code in the Touchque dashboard (Reports → Errors); an error opened there shows its request id, to match your logs. Every API request sends `X-Request-Id`: pass
`Config(request_id=lambda: your_incoming_request_id())` to reuse your own id (1-64 of `A-Z a-z 0-9 . _ -`), otherwise
the SDK sends `rq_` and 16 random characters. A `TouchqueNetworkException` carries the `request_id` it sent.

```python
try:
    tq.login.request(external_username=username)
except TouchqueAPIException as err:
    log.error("Touchque call failed", extra={"request_id": err.request_id, "case_code": err.case_code})
    message = f"Tell support: {err.case_code}" if err.case_code else "Please try again."
```

## Security

- Every API request is signed HMAC-SHA256 (method, path+query, timestamp, nonce, body hash).
- The `X-Touchque-Token` a frontend echoes back is itself signed and bound to
  one user + action + transaction digest.
- An approval is consumed exactly once, server-side.
- Your API secret never leaves your server.

See [SECURITY.md](https://github.com/Touchque/touchque-python/blob/main/SECURITY.md) to report a vulnerability.

## Requirements

- Python 3.7+
- A [Touchque Dashboard](https://dashboard.touchque.com) account

## Logging

The SDK's own problems (a misconfigured guard, missing `TQ_API_KEY` / `TQ_API_SECRET` (once per process), a failed `on_challenge` or `error_body`, a relay error) go to `logging.getLogger('touchque')`, which has a `NullHandler`: nothing is printed until your app configures logging (`logging.basicConfig()`, or a handler on `'touchque'`). Lines carry an error's class and message, never the request.

## License

MIT © [Touchque](https://touchque.com)

## Touchque Login (hosted sign-in)

Sign-up and sign-in pages for your own customers, on your brand, with OpenID Connect. See [support.touchque.com/touchque-login](https://support.touchque.com/touchque-login) for this SDK's client and a quickstart.

### Custom domains

```python
client.identity.custom_domains.create(domain='login.acme.com')  # its 'records': the DNS records to add
client.identity.custom_domains.verify(domain_id)   # checks its DNS TXT record and DNS now; answers the domain
client.identity.custom_domains.get(domain_id)      # found in list(); TouchqueAPIException 404 not_found if none
client.identity.custom_domains.overview()          # a CustomDomainsOverview: domains, verifiedDomains, slugPasskeys
```

A domain under one your organization verified (Organization → Domains) needs no TXT record. `list()` returns the domains alone.

### Passkey domain

A passkey is made for one domain, its relying party ID, and works only there and on the hosts under it, for good. By default that is the host the customer made it on (`acme.login.touchque.com` or your custom domain), so moving sign-in to another host leaves passkeys behind. With a passkey domain they are made for that domain on every sign-in host under it (your own `acme.com` site can use them too). Only a domain you proved: one of your verified custom domains, or a domain above one of them that your organization verified (Organization → Domains), since a TXT record on `login.acme.com` proves nothing about `acme.com`.

```python
client.identity.set_passkey_domain('acme.com')   # answers the tenant: get_tenant()['passkeyDomain']
client.identity.set_passkey_domain(None)         # each passkey belongs to the host it was made on
client.identity.custom_domains.overview()        # domains, verifiedDomains, slugPasskeys
```

Set it before customers make passkeys: a change that would leave theirs behind raises `TouchqueAPIException` with `status` 409, `data['error']` `passkeys_exist` and `data['count']`. Other refusals: 400 `invalid_request` with `data['field']` `passkeyDomain` (not a domain), 409 `not_your_domain`, 409 `organization_unavailable` (try again). Before Touchque Login is set up for the workspace (`update_tenant(slug=..., displayName=...)`), it is 400 `invalid_request` with `data['field']` `slug`.

### Moving customers in from your user database

Customers keep the password they have and move in one by one, at their first sign-in. Until then Touchque asks your endpoint, with a POST signed like its webhooks:

- `user_store.verify_password` {email, password}: a password sign-in. When you answer with the user, the account is made with that password and your database is never asked about it again.
- `user_store.get_user` {email}: "forgot password", an email code or a sign-up of an address with no account yet. The account is made without a password; the reset or the code proves the inbox.
- `user_store.ping`: `test_user_store()`.

Answer within 5 seconds with 200 `{"user": {...}}` (`id`, your own, kept as `externalId`; `email`, the address asked about; optional `emailVerified`, `name`, `givenName`, `familyName`, `nickname`, `picture`, `locale`, `phone`, `userMetadata`, `appMetadata`, snake_case too) or `{"user": null}` (or 404), the same for an unknown address and a wrong password. Anything else (another status, a redirect, a body that is not JSON, another `email`, no `id`, no answer in 5 seconds) is "unavailable": the sign-in is not refused as a wrong password, and 5 in a row pause asking for a minute.

```python
from touchque import TouchqueWebhookSignatureException

@app.post('/touchque/user-store')
def user_store():
    try:
        call = client.webhook.verify(raw_body=request.get_data(as_text=True), signature=request.headers.get('X-Signature'))
    except TouchqueWebhookSignatureException:
        return '', 401
    if call['event'] == 'user_store.verify_password':
        user = db.user_with_password(call['email'], call['password'])  # None: unknown or wrong
    elif call['event'] == 'user_store.get_user':
        user = db.user(call['email'])
    else:  # user_store.ping
        user = None
    if user is None:
        return {'user': None}
    return {'user': {'id': user.id, 'email': call['email'], 'emailVerified': user.email_verified, 'name': user.name}}
```

`verify` checks the signature over the request as Touchque sent it. In what it returns, an unpaired UTF-16 surrogate (a broken character a customer typed, which `JSON.stringify` sends as the escape `\ud800`) is U+FFFD, as a UTF-8 encoder writes it, so `call['password']` can always be encoded.

```python
client.identity.set_user_store(url='https://api.acme.com/touchque/user-store', enabled=True)
client.identity.test_user_store()               # {'ok', 'error', 'ms'}; url=... tries another endpoint
client.identity.get_user_store()                # url, enabled, active, movedIn, lastCall, paused
client.identity.set_user_store(enabled=False)   # what is left out is kept
client.identity.remove_user_store()             # {}, also when none is set; accounts moved in stay
```

It needs passwords on (409 `passwords_off`); turning passwords off while it is on is 409 `user_store_on`.
