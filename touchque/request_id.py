"""The ``X-Request-Id`` every API call carries: the caller's own, or a generated ``rq_`` id."""
import re
import secrets
from typing import Any, Callable, Optional

#: The header Touchque reads and answers with.
REQUEST_ID_HEADER = 'X-Request-Id'

_VALID = re.compile(r'[A-Za-z0-9._-]{1,64}')
_ALPHABET = 'abcdefghijklmnopqrstuvwxyz234567'


def is_valid_request_id(value: Any) -> bool:
    """True when Touchque keeps ``value`` as sent: 1-64 of ``A-Z a-z 0-9 . _ -``."""
    return isinstance(value, str) and _VALID.fullmatch(value) is not None


def new_request_id() -> str:
    """A new id: ``rq_`` and 16 random lowercase base32 characters."""
    return 'rq_' + ''.join(secrets.choice(_ALPHABET) for _ in range(16))


def outgoing_request_id(provider: Optional[Callable[[], Optional[str]]] = None) -> str:
    """The id to send: the provider's when it gives a valid one, else a new one.
    A provider that raises is ignored."""
    if provider is not None:
        try:
            own = provider()
        except Exception:  # a provider must never break a request
            own = None
        if is_valid_request_id(own):
            return own  # type: ignore[return-value]
    return new_request_id()


def answered_request_id(header: Optional[str], body: Any, sent: Optional[str], status: int = 500) -> Optional[str]:
    """The id Touchque answered with: the response header, else (on a 5xx only) the body's
    ``requestId``, else the one sent. A 4xx body's ``requestId`` is an approval request's id."""
    if isinstance(header, str) and header:
        return header
    if status >= 500 and isinstance(body, dict) and isinstance(body.get('requestId'), str) and body['requestId']:
        return body['requestId']
    return sent if isinstance(sent, str) and sent else None
