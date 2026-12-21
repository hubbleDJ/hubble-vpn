package dev.hvpn

import android.content.pm.PackageManager
import androidx.test.platform.app.InstrumentationRegistry
import java.io.File
import org.junit.Assert.*
import org.junit.Test

@Suppress("DEPRECATION")
class UpdatePackageTest {
    private val app=InstrumentationRegistry.getInstrumentation().targetContext
    private val pm=app.packageManager

    private fun rejects(issue:UpdateIssue,check:()->Unit) {
        try {
            check()
            fail("Expected $issue")
        } catch(e:InvalidUpdate) {
            assertEquals(issue,e.issue)
        }
    }

    @Test fun checksDownloadedApkAgainstInstalledSigners() {
        val file=File.createTempFile("update-", ".part.apk",app.cacheDir)
        try {
            File(app.applicationInfo.sourceDir).copyTo(file,overwrite=true)
            val archive=readUpdatePackage(pm,file)
            val local=pm.getPackageInfo(app.packageName,PackageManager.GET_SIGNING_CERTIFICATES)
            val target=UpdateRelease(local.versionName!!,local.longVersionCode.toInt(),file.length(),"")
            rejects(UpdateIssue.VERSION) { verifyUpdatePackage(archive,local,target) }

            // Simulate an older installation using only the detached PackageInfo.
            local.longVersionCode=local.longVersionCode-1
            verifyUpdatePackage(archive,local,target)
            rejects(UpdateIssue.VERSION) { verifyUpdatePackage(archive,local,target.copy(build=target.build+1)) }
            rejects(UpdateIssue.VERSION) { verifyUpdatePackage(archive,local,target.copy(version="other")) }
            archive.packageName="other"
            rejects(UpdateIssue.PACKAGE) { verifyUpdatePackage(archive,local,target) }
            archive.packageName=local.packageName

            archive.signingInfo=pm.getPackageInfo("android",PackageManager.GET_SIGNING_CERTIFICATES).signingInfo
            rejects(UpdateIssue.SIGNER) { verifyUpdatePackage(archive,local,target) }
            // A legacy signature alone must never authorize an update.
            archive.signatures=local.signingInfo!!.apkContentsSigners
            archive.signingInfo=null
            rejects(UpdateIssue.CERTIFICATE) { verifyUpdatePackage(archive,local,target) }
        } finally {
            file.delete()
        }
    }

    @Test fun rejectsUnreadableArchive() {
        val file=File.createTempFile("invalid-", ".apk",app.cacheDir)
        try {
            rejects(UpdateIssue.ARCHIVE) { readUpdatePackage(pm,file) }
        } finally {
            file.delete()
        }
    }
}
