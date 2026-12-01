"""Contract tests against the shared fake Touchque API — a real HTTP round
trip, so request signing is verified too (not just mocked). Same scenarios
as the Node SDK's step-up tests."""
import logging
import time

import pytest

from touchque import Config, Touchque, guard_response
from touchque.exceptions import TouchqueConfigException
from touchque.guard import is_status_poll, run_guard
from touchque.steps import _iso_from_ms, _iso_ms, sign_guard_token, verify_guard_token
from .fake_api import fake_api  # noqa: F401 (fixture)
from .guard_helpers import MISCONFIGURED, NOT_SET_LINE, no_keys  # noqa: F401 (fixture)


def client_for(api) -> Touchque:
    return Touchque(Config(api_key='tq_test_key', api_secret='test_secret', base_url=api.base_url))


def test_start_check_complete_full_flow(fake_api):
    api = fake_api
    api.link('jane@acme.com')
    tq = client_for(api)

    step = tq.start('SEND_MONEY', 'jane@acme.com', details={'Amount': '250 EUR'}, reference_id='tx-9')
    assert step['state'] == 'waiting'
    assert step['number'] == '47'  # SEND_MONEY is critical in the fake API
    assert step['details'] == [{'label': 'Amount', 'value': '250 EUR'}]

    assert tq.check(step['requestId'])['state'] == 'waiting'
    api.approve()
    assert tq.check(step['requestId'])['state'] == 'approved'

    approval = tq.complete(step['requestId'], 'jane@acme.com', 'SEND_MONEY', details={'Amount': '250 EUR'}, reference_id='tx-9')
    assert approval['assurance'] == {'phishingResistant': False, 'method': 'push'}

    with pytest.raises(Exception):
        tq.complete(step['requestId'], 'jane@acme.com', 'SEND_MONEY', details={'Amount': '250 EUR'}, reference_id='tx-9')


def test_complete_refuses_a_different_amount(fake_api):
    api = fake_api
    api.link('jane@acme.com')
    tq = client_for(api)
    step = tq.start('SEND_MONEY', 'jane@acme.com', details={'Amount': '250 EUR'})
    api.approve()
    with pytest.raises(Exception):
        tq.complete(step['requestId'], 'jane@acme.com', 'SEND_MONEY', details={'Amount': '9999 EUR'})


def test_unknown_action_is_a_clear_config_error(fake_api):
    api = fake_api
    api.link('jane@acme.com')
    tq = client_for(api)
    with pytest.raises(TouchqueConfigException, match='NOT_DEFINED') as exc:
        tq.start('NOT_DEFINED', 'jane@acme.com')
    assert 'client.action_types.define("NOT_DEFINED")' in str(exc.value)


def test_a_non_ascii_guard_token_is_just_not_valid(fake_api):
    """WSGI/ASGI decode headers as latin-1: such a token is refused, never a 500."""
    api = fake_api
    api.link('jane@acme.com')
    tq = client_for(api)
    for token in ('v1.abc.\xe9', 'v1.\xe9.abc'):
        assert is_status_poll(tq, 'jane@acme.com', 'LOGIN', token=token) is False
        assert run_guard(tq, 'jane@acme.com', 'LOGIN', token=token)['status'] == 202


def test_action_types_define_creates_and_updates(fake_api):
    api = fake_api
    tq = client_for(api)
    tq.action_types.define('EXPORT', name='Export data', critical=True)
    calls = api.calls()
    body = next(c['body'] for c in calls if c['path'] == '/action-types')
    assert body == {'type': 'EXPORT', 'name': 'Export data', 'critical': True}


def test_guard_full_flow_via_run_guard(fake_api):
    """The same two-phase contract the framework adapters expose."""
    api = fake_api
    api.link('jane@acme.com')
    api.opts(numberMatch=True)
    tq = client_for(api)

    first = run_guard(tq, 'jane@acme.com', 'LOGIN')
    assert first['status'] == 202
    step = first['body']['touchque']
    assert step['state'] == 'waiting'
    assert step['number'] == '47'
    token = first['body']['token']

    still = run_guard(tq, 'jane@acme.com', 'LOGIN', token=token)
    assert still['status'] == 202

    api.approve()
    done = run_guard(tq, 'jane@acme.com', 'LOGIN', token=token)
    assert done['status'] == 200
    assert done['approved']['assurance']['method'] == 'push'

    replay = run_guard(tq, 'jane@acme.com', 'LOGIN', token=token)
    assert 'approved' not in replay
    assert replay['status'] in (403, 408, 409)


def test_guard_enroll_then_offline_code(fake_api):
    api = fake_api
    tq = client_for(api)

    first = run_guard(tq, 'new@acme.com', 'LOGIN')
    assert first['status'] == 202
    assert first['body']['touchque']['state'] == 'enroll'
    assert first['body']['touchque']['enroll']['qrCodeDataUrl'].startswith('data:image/png;base64,')

    api.link('new@acme.com')
    token = first['body']['token']
    waiting = run_guard(tq, 'new@acme.com', 'LOGIN', token=token)
    assert waiting['body']['touchque']['state'] == 'waiting'

    off = run_guard(tq, 'new@acme.com', 'LOGIN', token=waiting['body']['token'], offline=True)
    assert off['body']['touchque']['state'] == 'offline'
    assert off['body']['touchque']['offline']['qrDataUrl'] == 'data:image/png;base64,OFFLINE'

    wrong = run_guard(tq, 'new@acme.com', 'LOGIN', token=off['body']['token'], code='ZZZZ999')
    assert wrong['body']['touchque']['offline']['attemptsLeft'] == 4

    ok = run_guard(tq, 'new@acme.com', 'LOGIN', token=wrong['body']['token'], code='ABCD123')
    assert ok['status'] == 200
    assert ok['approved']['assurance'] == {'phishingResistant': False, 'method': 'offline_code'}


def test_guard_phone_reject_kills_the_offline_qr(fake_api):
    api = fake_api
    api.link('jane@acme.com')
    tq = client_for(api)

    start = run_guard(tq, 'jane@acme.com', 'LOGIN')
    off = run_guard(tq, 'jane@acme.com', 'LOGIN', token=start['body']['token'], offline=True)
    assert off['body']['touchque']['state'] == 'offline'
    # The QR is linked to the push the user started.
    qr_call = [c for c in api.calls() if c['path'] == '/offline/challenge'][-1]
    assert qr_call['body']['requestId'] == start['body']['touchque']['requestId']

    # While the QR is up the page keeps polling; nothing changes until the phone answers.
    poll = run_guard(tq, 'jane@acme.com', 'LOGIN', token=off['body']['token'])
    assert poll['status'] == 202
    assert poll['body']['touchque']['state'] == 'offline'
    assert poll['body']['touchque']['offline']['challengeId'] == off['body']['touchque']['offline']['challengeId']

    api.reject()  # the user taps Reject on the phone

    rejected = run_guard(tq, 'jane@acme.com', 'LOGIN', token=poll['body']['token'])
    assert rejected['status'] == 403 and rejected['body']['touchque']['state'] == 'rejected'
    # Even the right code from the QR already on screen does not finish it...
    late = run_guard(tq, 'jane@acme.com', 'LOGIN', token=off['body']['token'], code='ABCD123')
    assert late['body']['touchque'] == {'state': 'rejected', 'requestId': start['body']['touchque']['requestId'], 'reason': 'request_rejected'}
    # ...nor the time-based code...
    totp = run_guard(tq, 'jane@acme.com', 'LOGIN', token=off['body']['token'], code='123456', code_type='totp')
    assert totp['body']['touchque']['state'] == 'rejected'
    # ...and pressing offline mode again gets no QR for that sign-in.
    again = run_guard(tq, 'jane@acme.com', 'LOGIN', token=start['body']['token'], offline=True)
    assert again['body']['touchque']['state'] == 'rejected'


def test_guard_offline_qr_carries_the_number_for_matching(fake_api):
    api = fake_api
    api.link('jane@acme.com')
    api.opts(numberMatch=True)
    tq = client_for(api)
    start = run_guard(tq, 'jane@acme.com', 'LOGIN')
    assert start['body']['touchque']['number'] == '47'
    off = run_guard(tq, 'jane@acme.com', 'LOGIN', token=start['body']['token'], offline=True)
    assert off['body']['touchque']['offline']['challengeCode'] == '47'


def test_guard_frozen_rate_limited_blocked(fake_api):
    api = fake_api
    api.link('jane@acme.com')
    tq = client_for(api)

    api.opts(frozen=True)
    frozen = run_guard(tq, 'jane@acme.com', 'LOGIN')
    assert frozen['status'] == 423
    assert frozen['body']['touchque']['retryAfter'] == 900

    api.opts(frozen=False, rateLimited=True)
    limited = run_guard(tq, 'jane@acme.com', 'LOGIN')
    assert limited['status'] == 429

    api.opts(rateLimited=False, blocked='geo_policy')
    blocked = run_guard(tq, 'jane@acme.com', 'LOGIN')
    assert blocked['status'] == 403
    assert blocked['body']['touchque'] == {'state': 'blocked', 'reason': 'geo_policy', 'caseCode': 'REF-USE'}


def test_waiting_step_carries_the_telemetry_token(fake_api):
    # R1-04: the browser can only post behavioural signals with this token.
    fake_api.link('tel@acme.com')
    tq = client_for(fake_api)
    assert 'telemetryToken' not in tq.start('LOGIN', 'tel@acme.com')
    fake_api.opts(telemetry=True)
    assert tq.start('LOGIN', 'tel@acme.com')['telemetryToken'] == 'tt_test'


# ── Vishing Shield ──────────────────────────────────────────────────────

def test_first_waiting_step_carries_the_mirror_canary_polls_do_not(fake_api):
    fake_api.link('jane@acme.com')
    tq = client_for(fake_api)
    assert 'canary' not in tq.start('LOGIN', 'jane@acme.com')
    fake_api.opts(canary=True)
    first = run_guard(tq, 'jane@acme.com', 'LOGIN')
    assert first['body']['touchque']['canary']['url'].endswith('.gif')
    poll = run_guard(tq, 'jane@acme.com', 'LOGIN', token=first['body']['token'])
    assert poll['body']['touchque']['state'] == 'waiting'
    assert 'canary' not in poll['body']['touchque']


def test_push_tapped_during_a_call_becomes_passkey_required_also_from_the_offline_qr(fake_api):
    fake_api.link('jane@acme.com')
    tq = client_for(fake_api)
    first = run_guard(tq, 'jane@acme.com', 'LOGIN')
    rid = first['body']['touchque']['requestId']
    offline = run_guard(tq, 'jane@acme.com', 'LOGIN', token=first['body']['token'], offline=True)
    assert offline['body']['touchque']['state'] == 'offline'
    fake_api.escalate()
    poll = run_guard(tq, 'jane@acme.com', 'LOGIN', token=offline['body']['token'])
    assert poll['status'] == 202
    assert poll['body']['touchque']['state'] == 'passkey_required'
    assert poll['body']['touchque']['requestId'] == rid
    typed = run_guard(tq, 'jane@acme.com', 'LOGIN', token=offline['body']['token'], code='ABCD123')
    assert typed['body']['touchque']['state'] == 'passkey_required'


def test_provisional_approval_and_the_critical_action_lock(fake_api):
    fake_api.link('jane@acme.com')
    tq = client_for(fake_api)
    step = tq.start('LOGIN', 'jane@acme.com')
    fake_api.approve(provisional=True)
    approval = tq.complete(step['requestId'], 'jane@acme.com', 'LOGIN')
    assert approval['provisional'] is True
    assert approval['revoked'] is False
    assert tq.start('SEND_MONEY', 'jane@acme.com') == {'state': 'blocked', 'reason': 'provisional', 'caseCode': 'REF-USE'}
    fake_api.reconfirm(step['requestId'])
    assert tq.start('SEND_MONEY', 'jane@acme.com')['state'] == 'waiting'


def test_an_approval_taken_back_is_never_used(fake_api):
    fake_api.link('jane@acme.com')
    tq = client_for(fake_api)
    first = run_guard(tq, 'jane@acme.com', 'LOGIN')
    fake_api.approve()
    fake_api.revoke(reason='COACHED')
    done = run_guard(tq, 'jane@acme.com', 'LOGIN', token=first['body']['token'])
    assert done['status'] == 408
    assert done['body']['touchque'] == {'state': 'expired', 'reason': 'revoked'}


# ── first-time QR: one QR per enrollment, not one per poll ──────────────

def test_enroll_polls_keep_the_qr_until_the_phone_is_linked(fake_api):
    api = fake_api
    tq = client_for(api)
    first = run_guard(tq, 'new@acme.com', 'LOGIN', details={'Device': 'Mac'})
    qr = first['body']['touchque']['enroll']
    assert qr['qrCodeDataUrl'] == 'data:image/png;base64,QR-new@acme.com' and qr['recoveryCodes'] == ['r1']
    ee = _iso_ms(qr['expiresAt'])
    assert 290000 < ee - time.time() * 1000 <= 300000  # the API's own expiresAt (5 minutes)
    claims = verify_guard_token('test_secret', first['body']['token'])
    assert claims['st'] == 'enroll' and claims['ee'] == ee

    before = len(api.calls())
    poll = run_guard(tq, 'new@acme.com', 'LOGIN', details={'Device': 'Mac'}, token=first['body']['token'])
    assert poll['status'] == 202
    assert poll['body']['touchque'] == {'state': 'enroll', 'expiresAt': qr['expiresAt'],
                                        'details': [{'label': 'Device', 'value': 'Mac'}]}
    assert [c['path'] for c in api.calls()[before:]] == ['/users/new%40acme.com']  # no generate or reset
    again = verify_guard_token('test_secret', poll['body']['token'])
    assert again['st'] == 'enroll' and again['ee'] == ee

    api.link('new@acme.com')  # the phone scanned the QR
    waiting = run_guard(tq, 'new@acme.com', 'LOGIN', details={'Device': 'Mac'}, token=poll['body']['token'])
    assert waiting['status'] == 202 and waiting['body']['touchque']['state'] == 'waiting'


def test_an_enroll_qr_about_to_expire_is_replaced(fake_api):
    api = fake_api
    api.opts(secretTtlMs=1000)
    tq = client_for(api)
    first = run_guard(tq, 'new@acme.com', 'LOGIN')
    assert first['body']['touchque']['enroll']['qrCodeDataUrl'] == 'data:image/png;base64,QR-new@acme.com'
    poll = run_guard(tq, 'new@acme.com', 'LOGIN', token=first['body']['token'])
    assert poll['status'] == 202
    assert poll['body']['touchque']['enroll']['qrCodeDataUrl'] == 'data:image/png;base64,QR2-new@acme.com'
    assert '/auth/secret/reset' in api.paths()


def test_an_enroll_token_without_an_expiry_starts_again(fake_api):
    """No "ee" (an enroll step without a QR, or a 5.0 token): every poll starts again, as before."""
    api = fake_api
    tq = client_for(api)
    old = run_guard(tq, 'new@acme.com', 'LOGIN', enroll=False)
    assert old['body']['touchque'] == {'state': 'enroll', 'reason': 'enrollment_off'}
    assert 'ee' not in verify_guard_token('test_secret', old['body']['token'])
    assert is_status_poll(tq, 'new@acme.com', 'LOGIN', token=old['body']['token']) is False
    again = run_guard(tq, 'new@acme.com', 'LOGIN', token=old['body']['token'])
    assert again['body']['touchque']['enroll']['qrCodeDataUrl']
    assert '/users/new%40acme.com' not in api.paths()


def test_is_status_poll_counts_a_bound_enroll_token(fake_api):
    tq = client_for(fake_api)
    token = run_guard(tq, 'new@acme.com', 'LOGIN')['body']['token']
    assert is_status_poll(tq, 'new@acme.com', 'LOGIN', token=token) is True
    assert is_status_poll(tq, 'other@acme.com', 'LOGIN', token=token) is False
    assert is_status_poll(tq, 'new@acme.com', 'SEND_MONEY', token=token) is False
    assert is_status_poll(tq, 'new@acme.com', 'LOGIN', token=token, offline=True) is False

    # The poll that renews an expiring QR (or replays an old token) still counts against the limit.
    fake_api.opts(secretTtlMs=1000)
    expiring = run_guard(tq, 'late@acme.com', 'LOGIN')['body']['token']
    assert verify_guard_token('test_secret', expiring)['ee']
    assert is_status_poll(tq, 'late@acme.com', 'LOGIN', token=expiring) is False


def test_enroll_qr_expiry_is_the_apis_or_now_plus_ttl():
    from touchque.steps import _enroll_qr, _iso_from_ms
    assert _enroll_qr({'qrCodeDataUrl': 'qr', 'expiresAt': '2026-11-12T10:05:00.000Z', 'ttlMs': 1000})['enroll'][
        'expiresAt'] == '2026-11-12T10:05:00.000Z'
    before = int(time.time() * 1000)
    step = _enroll_qr({'qrCodeDataUrl': 'qr', 'expiresAt': 'soon', 'ttlMs': 60000})
    assert before + 60000 <= _iso_ms(step['enroll']['expiresAt']) <= time.time() * 1000 + 60000
    assert 'expiresAt' not in _enroll_qr({'qrCodeDataUrl': 'qr', 'expiresAt': 'soon'})['enroll']
    assert _iso_from_ms(_iso_ms('2026-11-12T12:05:00+02:00')) == '2026-11-12T10:05:00.000Z'
    assert _iso_ms('2026-13-12T10:05:00Z') is None and _iso_ms(1700000000000) is None


def test_before_start_runs_once_only_when_an_enroll_token_starts(fake_api):
    api = fake_api
    tq = client_for(api)
    seen = []

    def hook():
        seen.append(api.paths()[-1])
        return None

    token = run_guard(tq, 'new@acme.com', 'LOGIN', before_start=hook)['body']['token']  # a fresh attempt
    keep = run_guard(tq, 'new@acme.com', 'LOGIN', token=token, before_start=hook)  # keeps the QR
    assert keep['body']['touchque']['state'] == 'enroll' and seen == []

    api.link('new@acme.com')
    before = len(api.calls())
    refused = run_guard(tq, 'new@acme.com', 'LOGIN', token=token,
                        before_start=lambda: {'status': 429, 'body': {'error': 'RATE_LIMITED'}})
    assert refused == {'status': 429, 'body': {'error': 'RATE_LIMITED'}}
    assert api.paths()[before:] == ['/users/new%40acme.com']  # nothing started
    went = run_guard(tq, 'new@acme.com', 'LOGIN', token=token, before_start=hook)
    assert went['body']['touchque']['state'] == 'waiting' and seen == ['/users/new%40acme.com']

    api.opts(secretTtlMs=1000)  # a QR within 15 s of its expiry: the hook runs before the new QR
    late = run_guard(tq, 'late@acme.com', 'LOGIN')['body']['token']
    renewed = run_guard(tq, 'late@acme.com', 'LOGIN', token=late, before_start=hook)
    assert renewed['body']['touchque']['enroll']['qrCodeDataUrl'] and len(seen) == 2

    api.reset()
    fresh = run_guard(tq, 'gone@acme.com', 'LOGIN')['body']['token']
    api.reset()  # the QR is gone: GET /users answers 404, and the hook runs before the new QR
    gone = run_guard(tq, 'gone@acme.com', 'LOGIN', token=fresh, before_start=hook)
    assert gone['body']['touchque']['enroll']['qrCodeDataUrl'] and len(seen) == 3
    assert run_guard(tq, 'gone@acme.com', 'LOGIN', before_start=hook)['status'] == 202 and len(seen) == 3


# ── 5.2: the default client, polls that repeat expiresAt, enrollment_off ──

def test_run_guard_with_no_client_uses_the_default_one(fake_api, no_keys, monkeypatch, caplog):
    with caplog.at_level(logging.ERROR, logger='touchque'):
        for _ in range(2):
            assert run_guard(None, 'jane@acme.com', 'LOGIN') == {'status': 500, 'body': MISCONFIGURED}
        assert run_guard(None, None, 'LOGIN')['status'] == 401
        assert is_status_poll(None, 'jane@acme.com', 'LOGIN', token='v1.e30.x') is False
    assert [r.getMessage() for r in caplog.records if 'TQ_API_KEY' in r.getMessage()] == [NOT_SET_LINE]

    # The keys arrive: the next request builds the default client (a failed build is not kept).
    monkeypatch.setenv('TQ_API_KEY', 'tq_test_key')
    monkeypatch.setenv('TQ_API_SECRET', 'test_secret')
    monkeypatch.setenv('TQ_API_URL', fake_api.base_url)
    fake_api.link('jane@acme.com')
    first = run_guard(None, 'jane@acme.com', 'LOGIN')
    assert first['status'] == 202 and first['body']['touchque']['state'] == 'waiting'
    assert is_status_poll(None, 'jane@acme.com', 'LOGIN', token=first['body']['token']) is True
    fake_api.approve()
    done = run_guard(None, 'jane@acme.com', 'LOGIN', token=first['body']['token'])
    assert done['status'] == 200 and done['approved']['user'] == 'jane@acme.com'


def test_waiting_polls_repeat_the_requests_expires_at(fake_api):
    fake_api.link('jane@acme.com')
    tq = client_for(fake_api)
    first = run_guard(tq, 'jane@acme.com', 'LOGIN')
    expires_at = first['body']['touchque']['expiresAt']
    rx = _iso_ms(expires_at)
    assert rx and verify_guard_token('test_secret', first['body']['token'])['rx'] == rx

    token = first['body']['token']
    for _ in range(2):  # every poll, not only the first answer
        poll = run_guard(tq, 'jane@acme.com', 'LOGIN', token=token)
        assert poll['status'] == 202
        assert poll['body']['touchque']['state'] == 'waiting' and poll['body']['touchque']['expiresAt'] == expires_at
        token = poll['body']['token']
        assert verify_guard_token('test_secret', token)['rx'] == rx


def test_a_poll_after_a_passkey_escalation_carries_the_extended_expiry(fake_api):
    """Vishing Shield: the escalation keeps the request open 180 s for the ceremony; the poll answers that,
    not the push's first expiry, and the token keeps it as rx for the polls after it."""
    fake_api.link('jane@acme.com')
    tq = client_for(fake_api)
    first = run_guard(tq, 'jane@acme.com', 'LOGIN')
    pushed = _iso_ms(first['body']['touchque']['expiresAt'])
    fake_api.escalate()
    passkey = run_guard(tq, 'jane@acme.com', 'LOGIN', token=first['body']['token'])
    step = passkey['body']['touchque']
    extended = _iso_ms(step['expiresAt'])
    assert step['state'] == 'passkey_required'
    assert extended - pushed > 100000 and extended - time.time() * 1000 > 170000  # now + 180 s, not the push's 30 s
    assert verify_guard_token('test_secret', passkey['body']['token'])['rx'] == extended
    again = run_guard(tq, 'jane@acme.com', 'LOGIN', token=passkey['body']['token'])
    assert again['body']['touchque']['state'] == 'passkey_required'
    assert again['body']['touchque']['expiresAt'] == step['expiresAt']


def test_passkey_required_polls_repeat_the_requests_expires_at(fake_api):
    fake_api.link('jane@acme.com')
    fake_api.opts(passkeyOnly=True)
    tq = client_for(fake_api)
    first = run_guard(tq, 'jane@acme.com', 'LOGIN')
    step = first['body']['touchque']
    assert step['state'] == 'passkey_required' and step['expiresAt']
    poll = run_guard(tq, 'jane@acme.com', 'LOGIN', token=first['body']['token'])
    assert poll['body']['touchque']['state'] == 'passkey_required'
    assert poll['body']['touchque']['expiresAt'] == _iso_from_ms(_iso_ms(step['expiresAt']))


def test_the_offline_qr_keeps_the_request_expiry_and_a_switch_to_a_passkey_answers_the_live_one(fake_api):
    fake_api.link('jane@acme.com')
    tq = client_for(fake_api)
    first = run_guard(tq, 'jane@acme.com', 'LOGIN')
    expires_at = first['body']['touchque']['expiresAt']
    offline = run_guard(tq, 'jane@acme.com', 'LOGIN', token=first['body']['token'], offline=True)
    assert offline['body']['touchque']['state'] == 'offline'
    assert 'expiresAt' not in offline['body']['touchque']  # the offline step is the QR's own
    assert verify_guard_token('test_secret', offline['body']['token'])['rx'] == _iso_ms(expires_at)
    kept = run_guard(tq, 'jane@acme.com', 'LOGIN', token=offline['body']['token'])
    assert kept['body']['touchque']['state'] == 'offline'
    assert verify_guard_token('test_secret', kept['body']['token'])['rx'] == _iso_ms(expires_at)
    fake_api.escalate()
    passkey = run_guard(tq, 'jane@acme.com', 'LOGIN', token=kept['body']['token'])
    step = passkey['body']['touchque']
    assert step['state'] == 'passkey_required' and step['requestId'] == first['body']['touchque']['requestId']
    assert _iso_ms(step['expiresAt']) - _iso_ms(expires_at) > 100000  # the escalation's 180 s


def test_without_a_live_expiry_polls_carry_rx_and_a_5_1_token_none(monkeypatch):
    """A status answer without expiresAt: the poll falls back to the token's rx; a token without rx (5.1)
    answers without expiresAt, as before."""
    from touchque.testing import FakeTouchque
    tq = FakeTouchque()
    status = tq.login.status
    monkeypatch.setattr(tq.login, 'status', lambda rid: {k: v for k, v in status(rid).items() if k != 'expiresAt'})
    first = run_guard(tq, 'jane@acme.com', 'LOGIN')
    expires_at = first['body']['touchque']['expiresAt']
    poll = run_guard(tq, 'jane@acme.com', 'LOGIN', token=first['body']['token'])
    assert poll['body']['touchque']['expiresAt'] == expires_at
    assert verify_guard_token('fake_secret', poll['body']['token'])['rx'] == _iso_ms(expires_at)

    claims = verify_guard_token('fake_secret', first['body']['token'])
    del claims['rx']
    old = run_guard(tq, 'jane@acme.com', 'LOGIN', token=sign_guard_token('fake_secret', claims))  # a 5.1 token
    assert old['status'] == 202 and old['body']['touchque']['state'] == 'waiting'
    assert 'expiresAt' not in old['body']['touchque']
    assert 'rx' not in verify_guard_token('fake_secret', old['body']['token'])


def test_check_keeps_the_live_expiry(fake_api):
    fake_api.link('jane@acme.com')
    tq = client_for(fake_api)
    step = tq.start('LOGIN', 'jane@acme.com')
    assert tq.check(step['requestId'])['expiresAt'] == step['expiresAt']


def test_enroll_false_answers_enrollment_off(fake_api):
    tq = client_for(fake_api)
    first = run_guard(tq, 'new@acme.com', 'LOGIN', enroll=False)
    assert first['status'] == 202
    assert first['body']['touchque'] == {'state': 'enroll', 'reason': 'enrollment_off'}
    poll = run_guard(tq, 'new@acme.com', 'LOGIN', enroll=False, token=first['body']['token'])
    assert poll['status'] == 202
    assert poll['body']['touchque'] == {'state': 'enroll', 'reason': 'enrollment_off'}
    assert '/auth/generate-secret' not in fake_api.paths() and '/auth/secret/reset' not in fake_api.paths()
    assert guard_response(poll)[1] == {'Cache-Control': 'no-store'}  # a 202: no refusal headers


def test_guard_response_is_status_headers_and_body(fake_api):
    fake_api.link('jane@acme.com')
    tq = client_for(fake_api)
    first = run_guard(tq, 'jane@acme.com', 'LOGIN')
    assert guard_response(first) == (202, {'Cache-Control': 'no-store'}, first['body'])
    fake_api.reject()
    refused = run_guard(tq, 'jane@acme.com', 'LOGIN', token=first['body']['token'])
    step = refused['body']['touchque']
    assert guard_response(refused, lambda r: {'code': r['code']}) == (
        403, {'Cache-Control': 'no-store', 'X-Touchque-State': 'rejected'}, {'code': 'rejected', 'touchque': step})
    fake_api.opts(rateLimited=True)
    limited = run_guard(tq, 'jane@acme.com', 'LOGIN')
    assert guard_response(limited, lambda r: r['message']) == (
        429, {'Cache-Control': 'no-store', 'Retry-After': '60', 'X-Touchque-State': 'rate_limited'},
        'Too many attempts. Try again later.')
    fake_api.opts(rateLimited=False)
    first = run_guard(tq, 'jane@acme.com', 'LOGIN')
    fake_api.approve()
    approved = run_guard(tq, 'jane@acme.com', 'LOGIN', token=first['body']['token'])
    with pytest.raises(ValueError):
        guard_response(approved)


# ── The risk-fit contract (same scenarios as the Node SDK's riskFit.contract tests) ──

RF_USER = 'jane@acme.com'
LONG_ID = 'dre_' + 'z' * 90


def test_the_pages_identification_goes_whenever_it_is_a_string_empty_as_it_is_a_long_one_cut(fake_api):
    fake_api.link(RF_USER)
    tq = client_for(fake_api)
    sent = tq.login.request(RF_USER, device_risk_request_id='')
    assert fake_api.last_body('/login/request') == {'externalUsername': RF_USER, 'type': 'LOGIN', 'deviceRiskRequestId': ''}
    assert sent['riskLevel'] == 'low'
    assert fake_api.requests()[-1]['deviceRiskRequestId'] == ''
    tq.login.request(RF_USER, device_risk_request_id=LONG_ID)
    assert fake_api.requests()[-1]['deviceRiskRequestId'] == LONG_ID[:64]


def test_the_silent_checks_correlation_id_links_the_push_that_follows_and_a_made_up_one_is_ignored(fake_api):
    fake_api.link(RF_USER)
    tq = client_for(fake_api)
    risk = tq.risk.check(RF_USER, browser_proof='p')
    assert risk['prompt'] is True and len(risk['correlationId']) >= 8
    tq.login.request(RF_USER, parent_correlation_id=risk['correlationId'], passkey_capable=True)
    assert fake_api.last_body('/login/request') == {'externalUsername': RF_USER, 'type': 'LOGIN',
                                                    'parentCorrelationId': risk['correlationId'], 'passkeyCapable': True}
    last = fake_api.requests()[-1]
    assert (last['parentCorrelationId'], last['passkeyCapable']) == (risk['correlationId'], True)
    tq.login.request(RF_USER, parent_correlation_id='not-one-of-mine-0001')
    last = fake_api.requests()[-1]
    assert (last['parentCorrelationId'], last['passkeyCapable']) == (None, False)
    # Another user's check does not link this user's push.
    fake_api.link('bob@acme.com')
    bobs = tq.risk.check('bob@acme.com')
    tq.login.request(RF_USER, parent_correlation_id=bobs['correlationId'])
    assert fake_api.requests()[-1]['parentCorrelationId'] is None


def test_risk_level_is_on_the_answer_and_on_the_status(fake_api):
    fake_api.link(RF_USER)
    fake_api.opts(riskLevel='high')
    tq = client_for(fake_api)
    sent = tq.login.request(RF_USER)
    assert sent['riskLevel'] == 'high'
    assert tq.login.status(sent['requestId'])['riskLevel'] == 'high'


def test_no_verdict_refuses_the_push_retryably_and_the_silent_check_asks(fake_api):
    from touchque import TouchqueAPIException, TouchqueErrorCodes, TouchqueRiskUnavailableException
    fake_api.link(RF_USER)
    fake_api.opts(riskUnavailable=True)
    tq = client_for(fake_api)
    with pytest.raises(TouchqueRiskUnavailableException) as e:
        tq.login.request(RF_USER)
    err = e.value
    assert isinstance(err, TouchqueAPIException)
    assert (err.status, err.code, err.retry_after, err.retryable, err.case_code) == (503, TouchqueErrorCodes.RISK_UNAVAILABLE, 30, True, 'REF-USE')
    risk = tq.risk.check(RF_USER)
    assert risk['prompt'] is True and [r['code'] for r in risk['reasons']] == ['checks_incomplete'] and risk['correlationId']


def test_an_actions_refusal_is_blocked_with_reason_action(fake_api):
    from touchque import TouchqueAPIException, TouchqueErrorCodes, TouchqueRiskUnavailableException
    fake_api.link(RF_USER)
    fake_api.opts(actionDeny=True)
    tq = client_for(fake_api)
    with pytest.raises(TouchqueAPIException) as e:
        tq.login.request(RF_USER)
    assert not isinstance(e.value, TouchqueRiskUnavailableException) and e.value.retryable is False
    assert (e.value.status, e.value.code, e.value.reason, e.value.case_code) == (403, TouchqueErrorCodes.BLOCKED, 'action', 'REF-USE')


def test_a_passkey_sign_in_sends_the_evidence_and_a_step_up_names_its_correlation_id_for_the_push(fake_api):
    fake_api.link(RF_USER)
    tq = client_for(fake_api)
    credential_id = fake_api.passkey(RF_USER)
    first = tq.webauthn.primary_options(RF_USER)
    signed_in = tq.webauthn.primary_verify(first['attemptId'], {'id': credential_id}, client_ip='203.0.113.7', user_agent='UA',
                                           device_risk_request_id='dre_x', client_signals='cs1')
    assert fake_api.last_body('/webauthn/authenticate/primary/verify') == {
        'attemptId': first['attemptId'], 'response': {'id': credential_id}, 'clientIp': '203.0.113.7', 'userAgent': 'UA',
        'deviceRiskRequestId': 'dre_x', 'clientSignals': 'cs1'}
    assert (signed_in['success'], signed_in['externalUsername'], signed_in['riskLevel'], signed_in['caseCode']) == (True, RF_USER, 'low', 'PKY-2QX')
    assert 'correlationId' not in signed_in
    assert tq.login.status(signed_in['requestId'])['status'] == 'CONFIRMED'

    fake_api.opts(passkeyStepUp=True)
    autofill = tq.webauthn.primary_options()
    step_up = tq.webauthn.primary_verify(autofill['attemptId'], {'id': credential_id})
    assert (step_up['success'], step_up['requiresStepUp'], step_up['riskLevel']) == (False, True, 'medium')
    assert [r['code'] for r in step_up['reasons']] == ['number_match_requested']
    tq.login.request(step_up['externalUsername'], parent_correlation_id=step_up['correlationId'])
    assert fake_api.requests()[-1]['parentCorrelationId'] == step_up['correlationId']
    with pytest.raises(Exception) as e:  # an attempt is used once
        tq.webauthn.primary_verify(autofill['attemptId'], {'id': credential_id})
    assert e.value.status == 400
