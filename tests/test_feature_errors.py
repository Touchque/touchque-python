"""A feature the workspace's organization cannot use comes back as a typed
exception with the feature's id, still a TouchqueAPIException. Same scenarios
as the Node SDK, against the shared fake Touchque API."""
import pytest

from touchque import (
    Config, Touchque, TouchqueAPIException, TouchqueFeatureException, TouchqueFeatureNotInPlanException,
    TouchqueFeatureOffException, TouchqueFeatureReadOnlyException,
)
from .fake_api import fake_api  # noqa: F401 (fixture)


@pytest.fixture
def tq(fake_api):
    fake_api.link('jane@acme.com')
    return Touchque(Config(api_key='tq_test_key', api_secret='test_secret', base_url=fake_api.base_url))


@pytest.mark.parametrize('code,cls,reason', [
    ('feature_not_in_plan', TouchqueFeatureNotInPlanException, 'not_in_plan'),
    ('feature_read_only', TouchqueFeatureReadOnlyException, 'read_only'),
    ('feature_off', TouchqueFeatureOffException, 'off'),
])
def test_each_feature_refusal_has_its_own_exception(tq, fake_api, code, cls, reason):
    fake_api.opts(featureRefused=code, feature='device_risk')
    with pytest.raises(cls) as e:
        tq.login.request('jane@acme.com', type='LOGIN')
    assert isinstance(e.value, TouchqueFeatureException) and isinstance(e.value, TouchqueAPIException)
    assert e.value.status == 403 and e.value.feature == 'device_risk' and e.value.feature_reason == reason


def test_other_refusals_stay_plain_api_exceptions(tq, fake_api):
    fake_api.opts(featureRefused=None, blocked='access_policy')
    with pytest.raises(TouchqueAPIException) as e:
        tq.login.request('jane@acme.com', type='LOGIN')
    assert not isinstance(e.value, TouchqueFeatureException)


def test_risk_unavailable_is_a_retryable_typed_exception_and_the_other_refusals_stay_plain():
    from touchque import TouchqueErrorCodes, TouchqueRiskUnavailableException
    from touchque.exceptions import api_exception

    err = api_exception('unavailable', status=503, code='risk_unavailable', retry_after=45,
                        data={'code': 'risk_unavailable', 'error': 'risk_unavailable', 'retryAfter': 45, 'caseCode': 'REF-USE'},
                        case_code='REF-USE')
    assert isinstance(err, TouchqueRiskUnavailableException) and isinstance(err, TouchqueAPIException)
    assert (err.status, err.code, err.retry_after, err.retryable, err.case_code) == (503, 'risk_unavailable', 45, True, 'REF-USE')
    assert api_exception('x', status=503, data={'code': 'risk_unavailable'}).retry_after == 30
    assert api_exception('x', status=503, retry_after=-1, data={'error': 'risk_unavailable'}).retry_after == 30
    assert not isinstance(api_exception('x', status=503, data={'error': 'unavailable'}), TouchqueRiskUnavailableException)
    assert TouchqueAPIException('x', status=500).retryable is False

    codes = {k: v for k, v in vars(TouchqueErrorCodes).items() if not k.startswith('_')}
    assert codes == {'RISK_UNAVAILABLE': 'risk_unavailable', 'PHONE_NOT_ATTESTED': 'phone_not_attested',
                     'PASSKEY_REQUIRED': 'passkey_required', 'BLOCKED': 'blocked',
                     'REQUESTED_BY_NOT_ALLOWED': 'requested_by_not_allowed'}
    for status, data in ((403, {'code': 'phone_not_attested'}), (403, {'code': 'passkey_required', 'reason': 'action'}),
                         (403, {'code': 'blocked', 'reason': 'action'}), (400, {'code': 'requested_by_not_allowed'})):
        refused = api_exception('refused', status=status, code=data['code'], reason=data.get('reason'), data=data)
        assert type(refused) is TouchqueAPIException
        assert (refused.code, refused.reason) == (data['code'], data.get('reason'))
