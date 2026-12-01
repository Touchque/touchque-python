"""The end user's evidence that every assessing call sends the same way:
``login.request``, ``risk.check``, the offline QR and code, passkey sign-in and
recovery. Internal: the resources use it, nothing here is exported from
``touchque``."""
from datetime import datetime, timezone
from typing import Any, Dict, Optional

#: The longest Device risk identification Touchque reads (a ``dre_`` id is 26 characters).
DEVICE_RISK_REQUEST_ID_MAX = 64


def security_changes_body(changes: Dict[str, Any]) -> Dict[str, Any]:
    """datetimes go out as ISO 8601 (a naive one is taken as UTC); strings and epoch milliseconds as given."""
    out: Dict[str, Any] = {}
    for kind, at in changes.items():
        if at is None:
            continue
        if isinstance(at, datetime):
            out[kind] = (at if at.tzinfo else at.replace(tzinfo=timezone.utc)).isoformat()
        else:
            out[kind] = at
    return out


def device_risk_request_id_of(value: Any) -> Optional[str]:
    """The page's Device risk identification as it goes to the API: whenever it
    is a string, ``''`` included (the page should have carried one:
    ``device_identification_missing``), cut to 64 characters. Anything else is
    left out (``None``): the page has no Device risk tag."""
    return value[:DEVICE_RISK_REQUEST_ID_MAX] if isinstance(value, str) else None


def risk_evidence_body(
    device_risk_request_id: Optional[str] = None,
    device_risk: Optional[str] = None,
    client_signals: Optional[str] = None,
    security_changes: Optional[Dict[str, Any]] = None,
    context: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """The evidence fields of a request body, each only when given."""
    out: Dict[str, Any] = {}
    if client_signals:
        out['clientSignals'] = client_signals
    if device_risk:
        out['deviceRisk'] = device_risk
    request_id = device_risk_request_id_of(device_risk_request_id)
    if request_id is not None:
        out['deviceRiskRequestId'] = request_id
    if context:
        out['context'] = context
    if security_changes:
        out['securityChanges'] = security_changes_body(security_changes)
    return out
