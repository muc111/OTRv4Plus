// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
// Copyright (C) 2025-2026 muc111
package org.otrv4plus.android.bridge

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class CallLineTextTest {

    private val inCall = GroupCallState(inCall = true, participants = listOf("bob@x.i2p"))

    @Test fun aGoodLineSaysNothing() {
        assertEquals("", callLineText(inCall))
    }

    @Test fun outsideACallNothingIsSaid() {
        assertEquals("", callLineText(GroupCallState(notHeardBy = listOf("bob@x.i2p"))))
    }

    @Test fun whoCannotHearUs() {
        assertEquals("Poor line: bob@x.i2p can't hear you well.",
                     callLineText(inCall.copy(notHeardBy = listOf("bob@x.i2p"))))
    }

    @Test fun whomWeHearInPartAndThatItIsBeingRepaired() {
        val text = callLineText(inCall.copy(hardToHear = listOf("bob@x.i2p"), repairing = true))
        assertTrue(text.startsWith("Poor line: you can hear bob@x.i2p only in part."))
        assertTrue(text.endsWith("Repairing the call's connection…"))
    }

    @Test fun aLostConnectionIsTheirs() {
        assertEquals("bob@x.i2p: connection lost, waiting for them to come back.",
                     callLineText(inCall.copy(connectionLost = listOf("bob@x.i2p"))))
    }
}
