# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
# Copyright (C) 2025-2026 muc111
"""Questions waiting for the user are shown one at a time, with a counter.

Owner, 2026-12-12: "invites banner messages should be 1/10 so users can
progress through each invite or notification in app for example instead of
multiple below each other taking up the screen"; status banners stay
separate. Both apps used to draw one card per contact request, group
invitation and request to join, stacked. The paging itself is
org.otrv4plus.android.chat.AskPager (unit-tested in AskPagerTest.kt); these
pin that the screens use it, still let every question be answered, and that
the desktop build carries the shared helper.
"""
import os
import re

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ANDROID_UI = ("android", "app", "src", "main", "java", "org", "otrv4plus", "android", "ui")
DESKTOP_UI = ("desktop", "src", "main", "kotlin", "org", "otrv4plus", "desktop", "ui")


def _read(*parts):
    with open(os.path.join(ROOT, *parts), encoding="utf-8") as f:
        return f.read()


def _body(source, signature):
    """The text of one Kotlin function, from its signature to the next
    top-level declaration."""
    start = source.index(signature)
    nxt = re.search(r"\n(?:@Composable\n)?(?:private |internal )?fun ", source[start + 1:])
    return source[start:start + 1 + nxt.start()] if nxt else source[start:]


def test_android_shows_one_question_at_a_time():
    screen = _read(*ANDROID_UI, "ConversationsScreen.kt")
    banners = _body(screen, "private fun AccountBanners(")
    for stacked in ("for (request in model.pendingSubscriptions)",
                    "for (invite in model.groupInvites())",
                    "for (request in model.entryRequests())"):
        assert stacked not in banners, stacked
    assert "AskPager.at(" in banners and "AskPagerRow(" in banners
    # All three kinds are in the one queue.
    assert "model.pendingSubscriptions + model.groupInvites() + model.entryRequests()" in banners


def test_android_still_answers_every_kind():
    screen = _read(*ANDROID_UI, "ConversationsScreen.kt")
    for call in ("answerSubscription(", "dismissSubscription(", "acceptGroupInvite(",
                 "declineGroupInvite(", "answerEntryRequest(", "laterEntryRequest("):
        assert call in screen, call


def test_android_status_banners_stay_outside_the_queue():
    banners = _body(_read(*ANDROID_UI, "ConversationsScreen.kt"),
                    "private fun AccountBanners(")
    # Other sessions of this account: shown above the questions, not paged.
    assert banners.index("AccountSessions.banner(") < banners.index("AskPager.at(")


def test_the_desktop_shows_one_question_at_a_time():
    panes = _read(*DESKTOP_UI, "Panes.kt")
    for stacked in ("for (req in model.chat.pendingSubscriptions)",
                    "for (invite in model.chat.pendingGroupInvites)",
                    "for (request in model.entryRequests())"):
        assert stacked not in panes, stacked
    assert panes.count("AskPagerRow(at, ") == 2          # People, and Rooms
    for call in ("answerSubscription(", "acceptGroupInvite(", "declineGroupInvite(",
                 "answerEntryRequest(", "laterEntryRequest("):
        assert call in panes, call


def test_the_desktop_build_carries_the_shared_pager():
    gradle = _read("desktop", "build.gradle.kts")
    assert '"org/otrv4plus/android/chat/AskPager.kt"' in gradle
