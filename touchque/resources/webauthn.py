from typing import Dict, Any, Optional
from urllib.parse import quote
from ..http_client import HttpClient
from .risk_evidence import risk_evidence_body


class WebAuthn:
    """
    WebAuthn / FIDO2 (passkey) — a phishing-resistant approval path alongside
    the push + device flow (``login.verify``).

    Server-to-server, like every other resource here: the passkey ceremony runs
    in the browser (``navigator.credentials.create()`` / ``.get()``, or
    ``@touchque/web``), your backend collects that JSON and relays it through
    these methods. There is no client-side ceremony in this SDK.
    """

    def __init__(self, http: HttpClient):
        self._http = http

    # ── registration ────────────────────────────────────────────────────────
    def register_options(self, external_username: str, discoverable: bool = False,
                         approval_request_id: Optional[str] = None) -> Dict[str, Any]:
        """Step 1: options for ``navigator.credentials.create()``.

        ``discoverable=True`` registers a resident credential with forced user
        verification — the shape a passwordless-primary login authenticates
        against. Omit for a classic second-factor credential.

        ``approval_request_id`` is required when the user has a linked phone
        (the API answers 403 ``enrollment_approval_required`` otherwise): a
        ``PASSKEY_ENROLL`` request the user approved on the phone, at most 10
        minutes old, used once. The relay's /passkey/register/options runs
        that approval for you.
        """
        body: Dict[str, Any] = {'externalUsername': external_username}
        if discoverable:
            body['discoverable'] = True
        if approval_request_id:
            body['approvalRequestId'] = approval_request_id
        return self._http.post('/webauthn/register/options', body)

    def register_verify(self, external_username: str, response: Dict[str, Any], label: Optional[str] = None) -> Dict[str, Any]:
        """Step 2: verify the browser's registration response and store the credential.

        Returns ``{ verified, credentialId }``.
        """
        body: Dict[str, Any] = {'externalUsername': external_username, 'response': response}
        if label:
            body['label'] = label
        return self._http.post('/webauthn/register/verify', body)

    # ── second-factor authentication (against a pending LoginRequest) ────────
    def authenticate_options(self, request_id: str) -> Dict[str, Any]:
        """Step 1: options for ``navigator.credentials.get()``, scoped to a
        pending ``request_id`` from ``login.request()``."""
        return self._http.post('/webauthn/login/options', {'requestId': request_id})

    def authenticate_verify(self, request_id: str, response: Dict[str, Any]) -> Dict[str, Any]:
        """Step 2: verify the assertion — approves the LoginRequest on success.

        Returns ``{ success, message }``.
        """
        return self._http.post('/webauthn/login/verify', {'requestId': request_id, 'response': response})

    # ── passwordless-primary login (no password, no prior login.request) ────
    def primary_availability(self) -> Dict[str, Any]:
        """Whether passkey sign-in (``TenantPolicy.passwordlessLoginEnabled``)
        is on for your workspace. Ask before your sign-in page shows its passkey
        button and passkey autofill: when it is off, ``primary_options`` answers
        403 ``passwordless_login_disabled``. Read-only.

        Returns ``{ enabled, userVerification }`` (``userVerification`` is
        ``'required'``, ``'preferred'``, or ``None`` when off).
        """
        raw = self._http.get('/webauthn/authenticate/primary/availability') or {}
        enabled = raw.get('enabled') is True
        uv = raw.get('userVerification')
        return {'enabled': enabled, 'userVerification': uv if enabled and uv in ('required', 'preferred') else None}

    def primary_options(self, external_username: Optional[str] = None) -> Dict[str, Any]:
        """Step 1 of a passwordless-primary login. Requires
        ``TenantPolicy.passwordlessLoginEnabled``. A 404 ``no_passkey_registered``
        means the user has no passkey — fall back to password login.

        Without ``external_username`` the options accept any passkey of your
        site (passkey autofill, where nobody has typed an email yet), and
        ``primary_verify`` names the user the passkey belongs to.

        Returns ``{ attemptId, options }``.
        """
        body = {'externalUsername': external_username} if external_username else {}
        return self._http.post('/webauthn/authenticate/primary/options', body)

    def primary_verify(self, attempt_id: str, response: Dict[str, Any], client_ip: Optional[str] = None,
                       user_agent: Optional[str] = None, device_risk_request_id: Optional[str] = None,
                       device_risk: Optional[str] = None, client_signals: Optional[str] = None,
                       security_changes: Optional[Dict[str, Any]] = None,
                       context: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """Step 2 of a passwordless-primary login.

        On ``success=True`` the returned ``requestId`` is a CONFIRMED
        LoginRequest. On ``success=False`` with ``requiresStepUp=True``, start
        the normal ``login.request()`` / number-match flow instead, with the
        answer's ``correlationId`` as its ``parent_correlation_id``.

        Pass the end user's ``client_ip`` and ``user_agent``, and what the page
        sent (``device_risk_request_id``, ``client_signals`` ...), as you would to
        ``login.request``. Both answers carry ``externalUsername``, ``riskLevel``
        (how risky the risk engine found the sign-in), ``caseCode`` and, for a
        step-up, ``reasons``; ``riskScore`` is a capped sum of the risk flags'
        weights, not a probability: compare ``riskLevel``. A 503
        ``risk_unavailable`` raises ``TouchqueRiskUnavailableException``::

            r = tq.webauthn.primary_verify(attempt_id, response, client_ip=ip, user_agent=ua)
            if r.get('requiresStepUp'):
                tq.login.request(r['externalUsername'], type='LOGIN',
                                 parent_correlation_id=r.get('correlationId'))
        """
        body: Dict[str, Any] = {'attemptId': attempt_id, 'response': response}
        if client_ip:
            body['clientIp'] = client_ip
        if user_agent:
            body['userAgent'] = user_agent
        body.update(risk_evidence_body(device_risk_request_id, device_risk, client_signals, security_changes, context))
        return self._http.post('/webauthn/authenticate/primary/verify', body)

    # ── credential management ──────────────────────────────────────────────
    def list_credentials(self, external_username: str) -> Dict[str, Any]:
        """List a user's registered credentials (metadata only, no key material)."""
        return self._http.get('/webauthn/credentials', params={'externalUsername': external_username})

    def delete_credential(self, credential_record_id: str, external_username: Optional[str] = None) -> Dict[str, Any]:
        """Remove a registered credential. Pass ``external_username`` to scope
        the deletion to that user (recommended: without it, any credential id
        your API key can reach is deletable). Returns ``{ deleted: bool }``."""
        path = f"/webauthn/credentials/{quote(credential_record_id, safe='')}"
        if external_username:
            path += f"?externalUsername={quote(external_username, safe='')}"
        return self._http.delete(path)
