// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
// Copyright (C) 2025-2026 muc111
package org.otrv4plus.desktop

import org.otrv4plus.desktop.ui.deleteViewDirectory
import org.otrv4plus.desktop.ui.emptyDirectory
import org.otrv4plus.desktop.ui.privateDirectory
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * The viewer's directory is used only when it is a real directory of ours,
 * made 0700 (docs/SECURITY_ISSUES.md V2). A link another account planted
 * where it goes -- in /dev/shm, which everyone can write to -- is never
 * followed: not by the viewer, which writes and empties it, and not by Wipe &
 * Exit, which deletes it.
 */
class PrivateDirectoryTest {

    private fun scratch(): Path = Files.createTempDirectory("otrv4plus-v2-")

    /** One of the user's own folders, with a file in it. */
    private fun victim(root: Path): Path {
        val folder = Files.createDirectory(root.resolve("Documents"))
        Files.writeString(folder.resolve("thesis.txt"), "mine")
        return folder
    }

    private fun modeOf(path: Path) =
        PosixFilePermissions.toString(Files.getPosixFilePermissions(path, LinkOption.NOFOLLOW_LINKS))

    @Test
    fun aNewDirectoryIsMadeOwnerOnly() {
        val dir = scratch().resolve("view").toFile()
        assertEquals(dir, privateDirectory(dir))
        assertEquals("rwx------", modeOf(dir.toPath()))
    }

    @Test
    fun anExistingDirectoryOfOursIsTightened() {
        val path = Files.createDirectory(scratch().resolve("view"))
        Files.setPosixFilePermissions(path, PosixFilePermissions.fromString("rwxr-xr-x"))
        assertEquals(path.toFile(), privateDirectory(path.toFile()))
        assertEquals("rwx------", modeOf(path))
    }

    @Test
    fun aLinkPlantedWhereTheDirectoryGoesIsRefused() {
        val root = scratch()
        val folder = victim(root)
        val before = modeOf(folder)
        val link = Files.createSymbolicLink(root.resolve("otrv4plus-view-a"), folder)
        assertNull(privateDirectory(link.toFile()))
        emptyDirectory(link.toFile())
        assertTrue(Files.exists(folder.resolve("thesis.txt")), "emptying followed the link")
        assertEquals(before, modeOf(folder), "the link's target had its permissions changed")
    }

    @Test
    fun wipingALinkRemovesTheLinkAndLeavesWhatItPointsTo() {
        val root = scratch()
        val folder = victim(root)
        val link = Files.createSymbolicLink(root.resolve("otrv4plus-view-a"), folder)
        deleteViewDirectory(link.toFile())
        assertTrue(Files.exists(folder.resolve("thesis.txt")), "the wipe deleted the link's target")
        assertFalse(Files.exists(link, LinkOption.NOFOLLOW_LINKS), "the link itself is removed")
    }

    @Test
    fun emptyingNeverFollowsALinkInside() {
        val root = scratch()
        val folder = victim(root)
        val dir = assertNotNull(privateDirectory(root.resolve("view").toFile())).toPath()
        Files.writeString(dir.resolve("photo.jpg"), "plain")
        Files.createSymbolicLink(dir.resolve("docs"), folder)
        emptyDirectory(dir.toFile())
        assertFalse(Files.exists(dir.resolve("photo.jpg")))
        assertFalse(Files.exists(dir.resolve("docs"), LinkOption.NOFOLLOW_LINKS))
        assertTrue(Files.exists(folder.resolve("thesis.txt")), "emptying followed a link inside")
    }

    @Test
    fun wipingTheRealDirectoryRemovesItAndWhatIsInIt() {
        val dir = assertNotNull(privateDirectory(scratch().resolve("view").toFile())).toPath()
        Files.writeString(dir.resolve("photo.jpg"), "plain")
        deleteViewDirectory(dir.toFile())
        assertFalse(Files.exists(dir, LinkOption.NOFOLLOW_LINKS))
    }
}
