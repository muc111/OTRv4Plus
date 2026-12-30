// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-OTRv4Plus-Commercial
// Copyright (C) 2025-2026 muc111
package org.otrv4plus.desktop.ui

import java.io.File
import java.nio.file.FileAlreadyExistsException
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.attribute.PosixFileAttributeView
import java.nio.file.attribute.PosixFilePermission
import java.nio.file.attribute.PosixFilePermissions
import kotlin.io.path.ExperimentalPathApi
import kotlin.io.path.deleteRecursively

/**
 * The viewer's directory, made safe to write plaintext into and to empty
 * (2026-12-30, docs/SECURITY_ISSUES.md V2).
 *
 * Where there is no login session directory (no XDG_RUNTIME_DIR, as on a
 * system without logind), [viewDirectory] puts the viewer's decrypted copy in
 * /dev/shm, which every account on the machine can write to, under a name
 * anyone can work out. Another account could make that name first: as a link
 * to one of this user's own folders -- which emptying the directory, and Wipe
 * & Exit, would then have emptied -- or as a directory of its own, where it
 * could swap the file shown. So the directory is used only when it is a real
 * directory, never a link, owned by this user, and it is made owner-only
 * (0700) before anything is written to it or deleted from it. Otherwise
 * nothing is, and the viewer says the file could not be opened.
 *
 * Returns [dir], or null when it cannot be made private.
 */
fun privateDirectory(dir: File): File? = runCatching {
    val path = dir.toPath()
    val posix = "posix" in path.fileSystem.supportedFileAttributeViews()
    path.parent?.let { Files.createDirectories(it) }
    try {
        if (posix) Files.createDirectory(path, PosixFilePermissions.asFileAttribute(OWNER_ONLY))
        else Files.createDirectory(path)
    } catch (_: FileAlreadyExistsException) {
        // Made earlier, by this app or by someone else: checked below.
    }
    if (Files.isSymbolicLink(path) || !Files.isDirectory(path, LinkOption.NOFOLLOW_LINKS)) {
        return@runCatching null
    }
    if (posix) {
        val view = Files.getFileAttributeView(path, PosixFileAttributeView::class.java,
                                              LinkOption.NOFOLLOW_LINKS)
            ?: return@runCatching null
        if (view.readAttributes().owner().name != System.getProperty("user.name")) {
            return@runCatching null
        }
        view.setPermissions(OWNER_ONLY)
    }
    dir
}.getOrNull()

private val OWNER_ONLY: Set<PosixFilePermission> = PosixFilePermissions.fromString("rwx------")

/**
 * Delete what is in [dir] and nothing outside it: a link in it is removed,
 * never followed, and a directory in it is left alone (the viewer only puts
 * files there). Does nothing when [dir] is itself a link.
 */
fun emptyDirectory(dir: File) {
    val path = dir.toPath()
    if (Files.isSymbolicLink(path) || !Files.isDirectory(path, LinkOption.NOFOLLOW_LINKS)) return
    runCatching {
        Files.newDirectoryStream(path).use { entries ->
            for (entry in entries) {
                runCatching { Files.deleteIfExists(entry) }
            }
        }
    }
}

/**
 * Wipe & Exit's removal of the viewer's directory. A link where the directory
 * should be is removed itself, and what it points to is never touched:
 * `java.io.File.deleteRecursively` follows a link to a directory, so it would
 * have deleted that directory's contents.
 */
@OptIn(ExperimentalPathApi::class)
fun deleteViewDirectory(dir: File = viewDirectory()) {
    runCatching { dir.toPath().deleteRecursively() }
}
