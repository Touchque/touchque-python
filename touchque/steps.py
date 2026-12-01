"""
The headless step-up flow shared by every integration (Django, FastAPI,
Flask, or your own framework): start -> show the step in YOUR UI -> check ->
complete exactly once.

A "step" is plain JSON-serializable data: what state the approval is in and
whatever the user has to see (the matching number, the enrollment QR code,
the offline QR code). It never contains API secrets.
"""
import base64
import calendar
import hashlib
import hmac
import json
import re
import time
from typing import Any, Dict, List, Optional, Union

from .exceptions import TouchqueAPIException, TouchqueConfigException, TouchqueException
from typing import TYPE_CHECKING
if TYPE_CHECKING:
    from .client import Touchque

LoginDetails = Union[Dict[str, Any], List[Dict[str, Any]]]

# States: waiting | approved | rejected | expired | enroll | passkey_required
#         | offline | blocked | frozen | rate_limited


def normalize_details(details: Optional[LoginDetails]) -> List[Dict[str, str]]:
    """Same normalization the API does: a dict or a list of {label, value} -> [{label, value}] strings."""
    if not details:
        return []
    if isinstance(details, list):
        pairs = [(d['label'], d['value']) for d in details]
    else:
        pairs = list(details.items())
    return [{'label': str(label).strip(), 'value': str(value).strip()} for label, value in pairs]


def details_digest(details: Optional[LoginDetails]) -> str:
    pairs = normalize_details(details)
    if not pairs:
        return ''
    canonical = '\x1e'.join(f"{p['label']}\x1f{p['value']}" for p in pairs)
    return hashlib.sha256(canonical.encode('utf-8')).hexdigest()


def _err_code(err: TouchqueAPIException) -> Optional[str]:
    return err.code or (err.data or {}).get('error')


def _why(res: Dict[str, Any]) -> Dict[str, Any]:
    """"Why?": the case code (``K7P-2QX``) and plain reasons of a login request's
    answer, for its step. Both are safe for the browser: show the code with the
    step ("Tell your support team: K7P-2QX")."""
    out: Dict[str, Any] = {}
    if isinstance(res.get('caseCode'), str) and res['caseCode']:
        out['caseCode'] = res['caseCode']
    reasons = [{'code': r['code'], 'text': r.get('text') if isinstance(r.get('text'), str) else ''}
               for r in (res.get('reasons') or []) if isinstance(r, dict) and isinstance(r.get('code'), str)]
    if reasons:
        out['reasons'] = reasons
    return out


def start(client: 'Touchque', action: str, user: str, details: Optional[LoginDetails] = None,
          reference_id: Optional[str] = None, ip: Optional[str] = None, user_agent: Optional[str] = None,
          enroll: bool = True, browser_proof: Optional[str] = None,
          context: Optional[Dict[str, Any]] = None, device_risk_request_id: Optional[str] = None,
          parent_correlation_id: Optional[str] = None, passkey_capable: bool = False) -> Dict[str, Any]:
    """Starts an approval for `action` — never waits. Raises
    ``TouchqueRiskUnavailableException`` (retryable, ``retry_after``,
    ``case_code``) when the risk check gave no verdict and the workspace
    refuses then; the guards answer it as 503 ``unavailable`` with
    ``retryAfter``.

    ``enroll=False``: a user with no phone linked gets
    ``{'state': 'enroll', 'reason': 'enrollment_off'}`` instead of a first-time QR.

    ``browser_proof`` (silent sign-ins): the browser's device-bound key proof
    (``X-Touchque-Browser``), passed through untouched. Once the user
    approves, Touchque knows this browser.

    ``device_risk_request_id``: the page's Device risk identification, as it
    came (``touchque_request_id`` or ``X-Touchque-Device``): sent whenever it is
    a string (``''`` says the page should have carried one and did not), cut to
    64 characters. ``parent_correlation_id``: the silent check (or passkey
    step-up) this push follows: its ``correlationId``. ``passkey_capable``:
    your page can run the passkey step (``state: 'passkey_required'``) for this
    request."""
    if not user:
        raise TouchqueConfigException('start() needs the user id')
    norm = normalize_details(details)
    try:
        res = client.login.request(
            user, type=action, reference_id=reference_id, client_ip=ip, user_agent=user_agent,
            details=norm or None, browser_proof=browser_proof, context=context,
            device_risk_request_id=device_risk_request_id, parent_correlation_id=parent_correlation_id,
            passkey_capable=passkey_capable is True,
        )
        canary = res.get('canary')
        canary = {'url': canary['url']} if isinstance(canary, dict) and isinstance(canary.get('url'), str) else None
        if res.get('requiresPasskey'):
            step = {'state': 'passkey_required', 'requestId': res.get('requestId'),
                    'expiresAt': res.get('expiresAt'), 'details': norm or None, **_why(res)}
            if canary:
                step['canary'] = canary
            return step
        step = {
            'state': 'waiting', 'requestId': res.get('requestId'), 'number': res.get('challengeCode'),
            'expiresAt': res.get('expiresAt'), 'details': norm or None, **_why(res),
        }
        if res.get('telemetryToken'):
            # Only when the workspace collects behavioural signals: lets the browser post
            # them for this one request (@touchque/web does it when given `telemetry`).
            step['telemetryToken'] = res['telemetryToken']
        if canary:
            # Mirror Alarm: the page showing this step loads the canary (@touchque/web does it), so
            # a phishing proxy in front of your site gets the approval refused. Only on this first step.
            step['canary'] = canary
        return step
    except TouchqueAPIException as err:
        code = _err_code(err)
        why = {'caseCode': err.case_code} if err.case_code else {}
        if err.status == 404 and (code == 'device_not_linked' or 'linked device' in str(err).lower()):
            if not enroll:
                # No phone, and this guard may not show a QR: say so, so the page stops polling.
                return {'state': 'enroll', 'reason': 'enrollment_off'}
            return _enroll_step(client, user, ip=ip, user_agent=user_agent)
        if err.status == 423:
            return {'state': 'frozen', 'retryAfter': err.retry_after, **why}
        if err.status == 429:
            return {'state': 'rate_limited', 'retryAfter': err.retry_after, **why}
        if err.status == 400 and (code == 'unknown_action' or 'invalid action type' in str(err).lower()):
            raise TouchqueConfigException(
                f'Unknown action "{action}". Create it once with client.action_types.define("{action}") '
                'or in the Dashboard (Action Types).'
            ) from err
        if err.status == 403:
            reason = (err.reason if code == 'blocked' else None) \
                or ('passkey_not_registered' if code in ('passkey_not_registered',) or (err.data or {}).get('error') == 'phishing_resistant_required' else None) \
                or ('action_disabled' if code == 'action_disabled' else None) \
                or code or 'blocked'
            return {'state': 'blocked', 'reason': reason, **why}
        raise


_ISO_8601 = re.compile(
    r'(\d{4})-(\d{2})-(\d{2})[Tt ](\d{2}):(\d{2}):(\d{2})(?:\.(\d+))?(Z|z|[+-]\d{2}:?\d{2})?')


def _iso_ms(value: Any) -> Optional[int]:
    """An ISO 8601 date-time (``2026-11-12T10:05:00.000Z``) as ms since the
    epoch, or ``None`` when it is not one. No zone means UTC."""
    m = _ISO_8601.fullmatch(value) if isinstance(value, str) else None
    if not m:
        return None
    year, month, day, hour, minute, second = (int(g) for g in m.groups()[:6])
    if not (1 <= month <= 12 and 1 <= day <= 31 and hour < 24 and minute < 60 and second < 61):
        return None
    try:
        secs = calendar.timegm((year, month, day, hour, minute, second))
    except (ValueError, OverflowError):
        return None
    zone = m.group(8)
    if zone and zone not in ('Z', 'z'):
        digits = zone[1:].replace(':', '')
        offset = int(digits[:2]) * 3600 + int(digits[2:]) * 60
        secs += offset if zone[0] == '-' else -offset
    return secs * 1000 + int((m.group(7) or '0')[:3].ljust(3, '0'))


def _iso_from_ms(ms: int) -> str:
    """ms since the epoch as ISO 8601 in UTC, like JavaScript's toISOString()."""
    return time.strftime('%Y-%m-%dT%H:%M:%S', time.gmtime(ms // 1000)) + '.%03dZ' % (ms % 1000)


def _enroll_expiry(res: Dict[str, Any]) -> Optional[str]:
    """When the first-time QR stops working: the API's ``expiresAt`` when it is
    ISO 8601, else now + ``ttlMs`` when positive, else ``None``."""
    if _iso_ms(res.get('expiresAt')) is not None:
        return res['expiresAt']
    ttl = res.get('ttlMs')
    if isinstance(ttl, (int, float)) and not isinstance(ttl, bool) and ttl > 0:
        return _iso_from_ms(int(time.time() * 1000) + int(ttl))
    return None


def _enroll_qr(res: Dict[str, Any]) -> Dict[str, Any]:
    enroll = {'qrCodeDataUrl': res.get('qrCodeDataUrl'), 'recoveryCodes': res.get('recoveryCodes')}
    expires_at = _enroll_expiry(res)
    if expires_at:
        # The guard binds it to its token (claim "ee"), so polls keep this QR instead of making a new one.
        enroll['expiresAt'] = expires_at
    return {'state': 'enroll', 'enroll': enroll}


def _enroll_step(client: 'Touchque', user: str, ip: Optional[str] = None,
                 user_agent: Optional[str] = None) -> Dict[str, Any]:
    """First-time linking. Never unlinks a phone: a secret is only re-issued
    when the account is confirmed NOT linked. ``ip`` / ``user_agent``: the
    browser's, as the push gets them, sent with the new secret and with its
    reset alike (each records its own QR's), so the phone shows where the QR
    was asked for before it links (2FA setup context)."""
    try:
        return _enroll_qr(client.auth.generate_secret(user, client_ip=ip, user_agent=user_agent))
    except TouchqueAPIException as err:
        if err.status != 409:
            raise
        try:
            current = client.auth.get_user(user)
        except TouchqueAPIException:
            current = None
        if current and (current.get('used') or current.get('deviceId')):
            return {'state': 'enroll', 'reason': 'already_linked'}
        return _enroll_qr(client.auth.reset_secret(user, client_ip=ip, user_agent=user_agent))


_STATE_MAP = {'PENDING': 'waiting', 'CONFIRMED': 'approved', 'REJECTED': 'rejected', 'EXPIRED': 'expired'}


def check(client: 'Touchque', request_id: str) -> Dict[str, Any]:
    """Current state of a started approval, with the request's live
    ``expiresAt`` when the API gives it (a Vishing Shield escalation to a
    passkey extends it)."""
    s = client.login.status(request_id)
    state = 'passkey_required' if s.get('status') == 'PENDING' and s.get('requiresPasskey') \
        else _STATE_MAP.get(s.get('status'), 'waiting')
    step: Dict[str, Any] = {'state': state, 'requestId': request_id}
    if isinstance(s.get('expiresAt'), str) and s['expiresAt']:
        step['expiresAt'] = s['expiresAt']
    if state == 'approved' and s.get('assurance'):
        step['assurance'] = s['assurance']
    return step


def complete(client: 'Touchque', request_id: str, user: str, action: str,
             details: Optional[LoginDetails] = None, reference_id: Optional[str] = None) -> Dict[str, Any]:
    """Uses an approved request exactly once and checks it is for THIS user,
    action and transaction. Raises TouchqueException if it was already used,
    not approved, or approved for something else."""
    res = client.login.consume(request_id)
    same_user = str(res.get('externalUsername', '')).lower() == str(user).lower()
    same_details = details_digest(details) == details_digest(res.get('details') or [])
    same_ref = (res.get('referenceId') or None) == (reference_id or None)
    if not same_user or res.get('type') != action or not same_details or not same_ref:
        raise TouchqueException('Touchque: this approval is for a different user, action or transaction.')
    approval = {
        'requestId': request_id,
        'user': res.get('externalUsername'),
        'action': res.get('type'),
        'assurance': res.get('assurance'),
        'confirmedVia': res.get('confirmedVia'),
        'approvalProof': res.get('approvalProof'),
    }
    if 'provisional' in res:
        # Vishing Shield: approved during a call. Let the user in, but treat the session as limited:
        # critical actions are refused until APPROVAL_RECONFIRMED, and APPROVAL_REVOKED means end it.
        approval.update({
            'provisional': bool(res.get('provisional')), 'revoked': bool(res.get('revoked')),
            'revokeReason': res.get('revokeReason'), 'reconfirmedAt': res.get('reconfirmedAt'),
        })
    return approval


# ── Guard token ──────────────────────────────────────────────────────────
# The browser echoes this back while it waits. It is signed with a key derived
# from the API secret and binds the approval to one user, action and
# transaction, so it cannot be replayed for another user, amount or route.

def _token_key(api_secret: str) -> bytes:
    return hmac.new(api_secret.encode('utf-8'), b'touchque-guard-token-v1', hashlib.sha256).digest()


def _b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b'=').decode('ascii')


def _from_b64u(s: str) -> bytes:
    pad = '=' * (-len(s) % 4)
    return base64.urlsafe_b64decode(s + pad)


def sign_guard_token(api_secret: str, claims: Dict[str, Any]) -> str:
    body = _b64u(json.dumps(claims, separators=(',', ':')).encode('utf-8'))
    mac = _b64u(hmac.new(_token_key(api_secret), body.encode('ascii'), hashlib.sha256).digest())
    return f"v1.{body}.{mac}"


def verify_guard_token(api_secret: str, token: Optional[str]) -> Optional[Dict[str, Any]]:
    if not isinstance(token, str) or len(token) > 4096:
        return None
    parts = token.split('.')
    if len(parts) != 3 or parts[0] != 'v1':
        return None
    _, body, mac = parts
    # A header may carry any latin-1 text; only an ASCII token can be one we signed.
    if not body.isascii() or not mac.isascii():
        return None
    expected = _b64u(hmac.new(_token_key(api_secret), body.encode('ascii'), hashlib.sha256).digest())
    if not hmac.compare_digest(expected, mac):
        return None
    try:
        claims = json.loads(_from_b64u(body))
    except (ValueError, UnicodeDecodeError):
        return None
    if not isinstance(claims.get('exp'), (int, float)) or claims['exp'] < time.time() * 1000:
        return None
    return claims
