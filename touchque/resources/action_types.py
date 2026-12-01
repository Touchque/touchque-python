import sys
from typing import Any, Dict, List, Optional

from ..http_client import HttpClient

if sys.version_info >= (3, 8):
    from typing import TypedDict
else:  # pragma: no cover - Python 3.7 has no typing.TypedDict: the same name, as a dict subclass
    TypedDict = dict

# The Second Thought questions an action type can ask (at most two).
SECOND_THOUGHT_QUESTIONS = (
    'someone_guiding',
    'safe_account',
    'remote_access',
    'asked_for_code',
    'support_call',
    'met_online',
    'promised_return',
    'know_recipient',
    'sim_in_hand',
)

# The categories an action type can have; they group the action type
# statistics (dashboard → Action types → Statistics).
ACTION_TYPE_CATEGORIES = (
    'sign_in',
    'payment',
    'transfer',
    'account',
    'security',
    'data_access',
    'admin',
    'other',
)

_KEEP: Any = object()


class ActionType(TypedDict):
    """An action type as ``action_types.define()`` and ``action_types.list()``
    return it, plain JSON. Other keys the API sends (``integrationId``,
    ``createdAt``…) are kept as they came."""
    id: str
    type: str
    name: str
    description: str
    critical: bool
    #: ``False`` when an admin turned it off in the Dashboard.
    active: bool
    #: ``{'questions': [...], 'locale': ...}``, or ``None`` when off.
    secondThought: Optional[Dict[str, Any]]
    #: One of ``ACTION_TYPE_CATEGORIES``, or ``None`` when it has none (or the server is older).
    category: Optional[str]


class ActionTypes:
    """Action types ("LOGIN", "SEND_MONEY", …) — what a user is asked to
    approve. Define them from code at start-up instead of clicking them
    into the Dashboard. (Before 4.0 this was ``tq.actions``; ``tq.actions``
    is Touchque Actions now.)"""

    def __init__(self, http: HttpClient):
        self._http = http

    def define(self, type: str, name: Optional[str] = None, description: Optional[str] = None,
               critical: Optional[bool] = None, second_thought: Optional[Dict[str, Any]] = _KEEP,
               category: Optional[str] = _KEEP) -> ActionType:
        """Creates the action type, or updates its name, description,
        critical flag, Second Thought questions and category. Safe to call on
        every start-up: it never re-enables a type an admin disabled.

        ``second_thought``: ``{'questions': [...], 'locale': 'tr'|'en'}``, at
        most two of ``SECOND_THOUGHT_QUESTIONS``, asked on the phone before
        Approve. A risky answer never refuses: the approval comes back
        ``provisional`` and the phone asks "Was this you?" later. ``None``
        turns them off; leave it out to keep what the Dashboard has.

        ``category``: one of ``ACTION_TYPE_CATEGORIES`` (case does not
        matter; stored lower-case), which groups the action type statistics.
        ``None`` clears it; leave it out to keep what the Dashboard has. Any
        other value raises ``TouchqueAPIException`` (400 ``invalid_request``,
        ``data['field'] == 'category'``).
        """
        body: Dict[str, Any] = {'type': type, 'name': name or type}
        if description is not None:
            body['description'] = description
        if critical is not None:
            body['critical'] = critical
        if second_thought is not _KEEP:
            body['secondThought'] = second_thought
        if category is not _KEEP:
            body['category'] = category
        return self._http.post('/action-types', body)  # type: ignore[return-value]

    def list(self) -> List[ActionType]:
        return self._http.get('/action-types')  # type: ignore[return-value]
