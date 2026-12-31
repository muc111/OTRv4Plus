# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
# Copyright (C) 2025-2026 muc111
"""What the apps' Python logging may write: a record's wording, never the
data put into it (docs/SECURITY_ISSUES.md I10).

Nothing in the apps configured logging, so a WARNING or worse from any
module went to stderr through logging's last-resort handler -- logcat on the
phone, the system journal on the desktop, both kept where other programs or
later readers find them. slixmpp's carry data: "Parse error: %r" the raw
bytes the server sent (addresses, a stranger's plain-text message), a
timed-out request whole with its address, an error's text as the other side
wrote it, and some of its plugins build the data into the message itself.

So in the apps every record is written as its template alone: the format
string a module's code wrote, without the arguments; for another package's
logger, a message that carried no arguments (which may have been built from
data) is withheld; an exception is named by its type, without its message
or traceback. A crash that is not caught still prints its traceback to
stderr, as before: that does not go through logging. The diagnostic trace
keeps what a report needs, as codes.
"""
from __future__ import annotations

import copy
import logging

#: Loggers whose code is this project's: their messages are fixed text or
#: a %-template with arguments, never text built from data.
OWN_LOGGERS = ("android_bridge", "desktop_bridge")

WITHHELD = "(message withheld)"

_HANDLER: "TemplateOnlyHandler | None" = None
_PREVIOUS_LAST_RESORT: "logging.Handler | None" = None


def _own(name: str) -> bool:
    return any(name == root or name.startswith(root + ".") for root in OWN_LOGGERS)


def template_only(record: logging.LogRecord) -> logging.LogRecord:
    """A copy of [record] that says what happened and carries no data: the
    record itself is shared with any other handler and is left alone."""
    kind = None
    if record.exc_info and record.exc_info[0] is not None:
        kind = record.exc_info[0].__name__
    if isinstance(record.msg, str) and (record.args or _own(record.name)):
        text = record.msg
    else:
        text = WITHHELD
    if kind:
        text = "%s [%s]" % (text, kind)
    out = copy.copy(record)
    # With no arguments left, logging does not apply % to the template.
    out.msg = text
    out.args = None
    out.exc_info = None
    out.exc_text = None
    out.stack_info = None
    return out


class TemplateOnlyHandler(logging.StreamHandler):
    """stderr, WARNING and worse, each record as [template_only] writes it."""

    def __init__(self) -> None:
        super().__init__()
        self.setLevel(logging.WARNING)
        self.setFormatter(logging.Formatter("%(levelname)s %(name)s: %(message)s"))

    def emit(self, record: logging.LogRecord) -> None:
        super().emit(template_only(record))


def install() -> bool:
    """Every record that reaches stderr is its template only. Idempotent.

    The handler goes on the root logger, and takes the place of logging's
    last-resort handler, used when a logger that does not propagate has no
    handler of its own."""
    global _HANDLER, _PREVIOUS_LAST_RESORT
    if _HANDLER is not None:
        return False
    handler = TemplateOnlyHandler()
    logging.getLogger().addHandler(handler)
    _PREVIOUS_LAST_RESORT = logging.lastResort
    logging.lastResort = handler
    _HANDLER = handler
    return True


def remove() -> bool:
    """Back to logging as it was (a debug build). Idempotent."""
    global _HANDLER, _PREVIOUS_LAST_RESORT
    if _HANDLER is None:
        return False
    logging.getLogger().removeHandler(_HANDLER)
    if logging.lastResort is _HANDLER:
        logging.lastResort = _PREVIOUS_LAST_RESORT
    _HANDLER = None
    _PREVIOUS_LAST_RESORT = None
    return True


def installed() -> bool:
    return _HANDLER is not None
