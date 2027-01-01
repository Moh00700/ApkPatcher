package com.apkpatcher.analyzer

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Regression tests for app-own classification: open-source apps commonly
 * use `com.github.<author>.<app>` as their applicationId, so a blanket
 * `Lcom/github/` library prefix must not mark their own code third-party.
 */
class AppOwnTest {

    @Test
    fun githubHostedAppClassesAreAppOwn() {
        // Manifest root for com.github.someauthor.someapp is com/github.
        assertTrue(
            ApkAnalyzer.isAppOwn("Lcom/github/someauthor/someapp/Gate;", listOf("com/github"))
        )
    }

    @Test
    fun githubLibraryClassesInNormalAppAreNotAppOwn() {
        // In a normal app (root com/example) a bundled GitHub-hosted
        // library is still third-party via root matching.
        assertFalse(
            ApkAnalyzer.isAppOwn(
                "Lcom/github/chrisbanes/photoview/PhotoView;",
                listOf("com/example")
            )
        )
    }
}
