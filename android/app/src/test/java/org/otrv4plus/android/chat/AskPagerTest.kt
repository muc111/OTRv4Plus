// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
// Copyright (C) 2025-2026 muc111
package org.otrv4plus.android.chat

import org.junit.Assert.assertEquals
import org.junit.Test

class AskPagerTest {

    @Test fun oneQuestionHasNoCounter() {
        assertEquals("", AskPager.label(0, 1))
        assertEquals("", AskPager.label(0, 0))
    }

    @Test fun theCounterSaysHowManyAreWaiting() {
        assertEquals("1/10", AskPager.label(0, 10))
        assertEquals("10/10", AskPager.label(9, 10))
    }

    @Test fun pagingStopsAtTheEnds() {
        assertEquals(0, AskPager.previous(0, 3))
        assertEquals(1, AskPager.next(0, 3))
        assertEquals(2, AskPager.next(2, 3))
    }

    @Test fun answeringTheLastShowsTheOneBeforeIt() {
        // Showing 3/3; it is answered and two are left: 2/2, not an empty card.
        assertEquals(1, AskPager.at(2, 2))
        assertEquals("2/2", AskPager.label(2, 2))
    }

    @Test fun answeringOneInTheMiddleShowsTheNextInItsPlace() {
        // Showing 2/5; it is answered: the next one is now at the same position.
        assertEquals(1, AskPager.at(1, 4))
        assertEquals("2/4", AskPager.label(1, 4))
    }

    @Test fun nothingWaitingIsPositionZero() {
        assertEquals(0, AskPager.at(5, 0))
    }
}
