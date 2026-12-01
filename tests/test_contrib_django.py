import dataclasses
import json

import pytest

django = pytest.importorskip('django')
from django.conf import settings as _settings
if not _settings.configured:  # test_relay_django.py may have configured it already
    _settings.configure(DEBUG=True, ALLOWED_HOSTS=['*'], DEFAULT_CHARSET='utf-8')
    import django as _django
    _django.setup()

from django.test import RequestFactory  # noqa: E402

from touchque import Config, Touchque  # noqa: E402
from touchque.contrib.django import require_touchque  # noqa: E402
from touchque.testing import FakeTouchque  # noqa: E402
from .fake_api import fake_api  # noqa: F401,E402
from .guard_helpers import (  # noqa: F401,E402
    BROWSER_UA, ERROR_BODIES, GUARD_RESULTS, MISCONFIGURED, browsers_sent, no_keys, result_named, sent,
)


def make_view(tq, action='SEND_MONEY'):
    @require_touchque(action, client=tq, user=lambda req: req.headers.get('X-User'),
                       details=lambda req: {'Amount': '5 EUR'})
    def transfer(request):
        from django.http import JsonResponse
        return JsonResponse({'done': True, 'touchque': request.touchque})
    return transfer


def test_full_flow(fake_api):
    fake_api.link('jane@acme.com')
    fake_api.opts(numberMatch=True)
    tq = Touchque(Config(api_key='tq_test_key', api_secret='test_secret', base_url=fake_api.base_url))
    view = make_view(tq)
    rf = RequestFactory()

    first = view(rf.post('/transfer', data=b'{}', content_type='application/json', HTTP_X_USER='jane@acme.com'))
    assert first.status_code == 202
    body = json.loads(first.content)
    assert body['touchque']['number'] == '47'

    fake_api.approve()
    done = view(rf.post('/transfer', data=b'{}', content_type='application/json',
                         HTTP_X_USER='jane@acme.com', HTTP_X_TOUCHQUE_TOKEN=body['token']))
    assert done.status_code == 200
    assert json.loads(done.content)['done'] is True


def test_silent_sign_in_runs_the_view_at_once_for_a_known_browser(fake_api):
    from .silent_vectors import PROOF
    from django.http import JsonResponse

    fake_api.link('jane@acme.com')
    fake_api.opts(silent=True)
    tq = Touchque(Config(api_key='tq_test_key', api_secret='test_secret', base_url=fake_api.base_url))

    @require_touchque('LOGIN', client=tq, user=lambda req: 'jane@acme.com', silent_sign_in=True)
    def login(request):
        return JsonResponse({'done': True, 'touchque': request.touchque})

    res = login(RequestFactory().post('/login/2fa', data=b'{}', content_type='application/json',
                                      HTTP_X_TOUCHQUE_BROWSER=PROOF))
    assert res.status_code == 200
    body = json.loads(res.content)
    assert body['touchque']['confirmedVia'] == 'SILENT'
    assert [r['code'] for r in body['touchque']['reasons']][0] == 'known_browser'
    assert fake_api.last_check()['browserProof'] == PROOF


def make_guarded_view(ran, **options):
    @require_touchque('SEND_MONEY', user=lambda req: req.headers.get('X-User'), **options)
    def transfer(request):
        from django.http import JsonResponse
        ran.append(True)
        return JsonResponse({'done': True})
    return transfer


def post(view, **headers):
    return view(RequestFactory().post('/transfer', data=b'{}', content_type='application/json', **headers))


def test_without_keys_the_view_answers_500_misconfigured_and_never_runs(no_keys):
    ran = []
    view = make_guarded_view(ran)  # no client: nothing raised at import
    res = post(view, HTTP_X_USER='jane@acme.com')
    assert res.status_code == 500
    assert json.loads(res.content) == MISCONFIGURED
    assert res['Cache-Control'] == 'no-store'
    anonymous = post(view)
    assert anonymous.status_code == 401 and json.loads(anonymous.content)['error']['code'] == 'unauthenticated'
    assert ran == []


def test_error_body_object_is_merged_and_anything_else_sent_as_it_is():
    tq, seen = FakeTouchque(), []

    def body(refusal):
        seen.append(refusal['status'])
        return {'message': refusal['message'], 'code': refusal['code']}

    view = make_guarded_view([], client=tq, error_body=body)
    first = post(view, HTTP_X_USER='jane@acme.com')
    assert first.status_code == 202 and seen == []
    tq.expire()
    res = post(view, HTTP_X_USER='jane@acme.com', HTTP_X_TOUCHQUE_TOKEN=json.loads(first.content)['token'])
    assert res.status_code == 408 and res['Cache-Control'] == 'no-store'
    assert json.loads(res.content) == {'message': 'The approval expired. Try again.', 'code': 'expired',
                                       'touchque': {'state': 'expired', 'requestId': tq.requests[-1]['id']}}
    assert seen == [408]

    listed = post(make_guarded_view([], client=tq, error_body=lambda r: [r['code']]))
    assert listed.status_code == 401 and json.loads(listed.content) == ['unauthenticated']


@dataclasses.dataclass
class Problem:
    code: str
    message: str


def test_refusal_headers_and_error_body_by_its_json_encoding():
    step = {'state': 'blocked', 'reason': 'unauthenticated'}
    res = post(make_guarded_view([], client=FakeTouchque(), error_body=lambda r: Problem(r['code'], r['message'])))
    assert res.status_code == 401
    assert json.loads(res.content) == {'code': 'unauthenticated', 'message': 'Sign in first.', 'touchque': step}
    assert res['X-Touchque-State'] == 'blocked' and res['X-Touchque-Reason'] == 'unauthenticated'

    broken = post(make_guarded_view([], client=FakeTouchque(), error_body=lambda r: {r['code']}))
    assert broken.status_code == 401 and json.loads(broken.content) == {
        'touchque': step, 'error': {'code': 'unauthenticated', 'message': 'Sign in first.'}}

    tq = FakeTouchque()
    view = make_guarded_view([], client=tq)
    first = post(view, HTTP_X_USER='jane@acme.com')
    assert first.status_code == 202 and not first.has_header('X-Touchque-State')
    tq.reject()
    res = post(view, HTTP_X_USER='jane@acme.com', HTTP_X_TOUCHQUE_TOKEN=json.loads(first.content)['token'])
    assert res.status_code == 403 and res['X-Touchque-State'] == 'rejected' and not res.has_header('X-Touchque-Reason')


# ── guard_response: the decorator sends what this module's helper gives ──

@pytest.mark.parametrize('error_body_name', ERROR_BODIES)
def test_the_decorator_sends_what_its_guard_response_gives(monkeypatch, error_body_name):
    from touchque.contrib import django as adapter
    error_body = ERROR_BODIES[error_body_name]
    for result_name in GUARD_RESULTS:
        monkeypatch.setattr(adapter, 'run_guard', lambda *a, _name=result_name, **k: result_named(_name))
        res = post(make_guarded_view([], client=FakeTouchque(), error_body=error_body), HTTP_X_USER='jane@acme.com')
        want = adapter.guard_response(result_named(result_name), error_body)
        assert res['Content-Type'] == 'application/json', result_name
        assert sent(res.status_code, lambda name: res[name] if res.has_header(name) else None,
                    json.loads(res.content)) == want, result_name


def test_the_core_helper_encodes_with_the_json_module_unless_given_encode():
    from touchque import guard_response
    from touchque.contrib import django as adapter
    at = ERROR_BODIES['datetime']
    default = guard_response(result_named('403 rejected'), at)  # the json module cannot encode a datetime
    assert default[2] == GUARD_RESULTS['403 rejected']['body']
    encoded = guard_response(result_named('403 rejected'), at, encode=adapter._encode)
    assert encoded == adapter.guard_response(result_named('403 rejected'), at)
    assert encoded[2] == {'code': 'rejected', 'at': '2026-11-12T10:05:00', 'touchque': {
        'state': 'rejected', 'requestId': 'r1'}}


# ── risk-fit: the page's Device risk identification and passkeyCapable ────

def _pushes(fake_api):
    return [c['body'] for c in fake_api.calls() if c['path'] == '/login/request']


def _guarded(tq, **options):
    from django.http import JsonResponse

    @require_touchque('SEND_MONEY', client=tq, user=lambda req: 'jane@acme.com', **options)
    def transfer(request):
        return JsonResponse({'done': True, 'amount': request.POST.get('amount')})
    return transfer


def test_device_risk_post_field_wins_over_the_header_and_polls_send_nothing(fake_api):
    fake_api.link('jane@acme.com')
    tq = Touchque(Config(api_key='tq_test_key', api_secret='test_secret', base_url=fake_api.base_url))
    view, rf = _guarded(tq), RequestFactory()
    form = {'amount': '5', 'touchque_request_id': 'dre_form'}
    first = view(rf.post('/transfer', data=form, HTTP_X_TOUCHQUE_DEVICE='dre_header'))
    assert first.status_code == 202
    assert _pushes(fake_api)[0]['deviceRiskRequestId'] == 'dre_form'
    token = json.loads(first.content)['token']
    view(rf.post('/transfer', data=form, HTTP_X_TOUCHQUE_TOKEN=token))
    assert len(_pushes(fake_api)) == 1

    view(rf.post('/transfer', data=b'{"touchque_request_id": "dre_json"}', content_type='application/json',
                 HTTP_X_TOUCHQUE_DEVICE='dre_header'))
    view(rf.post('/transfer', data=b'{}', content_type='application/json', HTTP_X_TOUCHQUE_DEVICE='dre_header'))
    view(rf.post('/transfer', data={'touchque_request_id': 'dre_' + 'x' * 80}))
    view(rf.post('/transfer', data=b'{}', content_type='application/json'))
    pushes = _pushes(fake_api)
    assert pushes[1]['deviceRiskRequestId'] == 'dre_json'
    assert pushes[2]['deviceRiskRequestId'] == 'dre_header'
    assert pushes[3]['deviceRiskRequestId'] == 'dre_' + 'x' * 60
    assert 'deviceRiskRequestId' not in pushes[4]

    fake_api.approve(fake_api.requests()[0]['id'])
    done = view(rf.post('/transfer', data=form, HTTP_X_TOUCHQUE_TOKEN=token))
    assert done.status_code == 200 and json.loads(done.content)['amount'] == '5'


def test_device_risk_required_false_own_source_silent_link_and_passkey_capable(fake_api):
    from .silent_vectors import PROOF
    fake_api.link('jane@acme.com')
    tq = Touchque(Config(api_key='tq_test_key', api_secret='test_secret', base_url=fake_api.base_url))
    rf = RequestFactory()
    _guarded(tq, device_risk_required=True)(rf.post('/transfer', data=b'{}', content_type='application/json'))
    _guarded(tq, device_risk=False)(rf.post('/transfer', data={'touchque_request_id': 'dre_form'},
                                            HTTP_X_TOUCHQUE_DEVICE='dre_header'))
    _guarded(tq, device_risk=lambda req: req.headers.get('X-Own-Device'), passkey_capable=True)(
        rf.post('/transfer', data={'touchque_request_id': 'dre_form'}, HTTP_X_OWN_DEVICE='dre_own'))
    _guarded(tq, silent_sign_in=True)(rf.post('/transfer', data={'touchque_request_id': 'dre_form'},
                                              HTTP_X_TOUCHQUE_BROWSER=PROOF))
    pushes = _pushes(fake_api)
    assert pushes[0]['deviceRiskRequestId'] == ''
    assert 'deviceRiskRequestId' not in pushes[1]
    assert pushes[2]['deviceRiskRequestId'] == 'dre_own' and pushes[2]['passkeyCapable'] is True
    assert fake_api.last_check()['deviceRiskRequestId'] == 'dre_form'
    assert pushes[3]['parentCorrelationId']
    assert fake_api.requests()[3]['parentCorrelationId'] == pushes[3]['parentCorrelationId']


def test_a_first_time_qr_gets_the_address_and_user_agent_the_push_gets():
    """2FA setup context. REMOTE_ADDR is the address; X-Forwarded-For, a header anyone can send, is never read."""
    tq = FakeTouchque()
    tq.unlink('new@acme.com')
    view = make_view(tq)
    rf = RequestFactory()
    for user in ('jane@acme.com', 'new@acme.com'):  # jane has a phone (a push), new has none (the first-time QR)
        view(rf.post('/transfer', data=b'{}', content_type='application/json', HTTP_X_USER=user,
                     REMOTE_ADDR='203.0.113.7', HTTP_USER_AGENT=BROWSER_UA, HTTP_X_FORWARDED_FOR='198.51.100.99'))
    assert browsers_sent(tq) == [('/login/request', 'jane@acme.com', '203.0.113.7', BROWSER_UA),
                                 ('/login/request', 'new@acme.com', '203.0.113.7', BROWSER_UA),
                                 ('/auth/generate-secret', 'new@acme.com', '203.0.113.7', BROWSER_UA)]
