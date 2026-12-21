package dev.hvpn

import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.os.Build
import java.io.File

@Suppress("DEPRECATION")
internal fun readUpdatePackage(pm:PackageManager,file:File):PackageInfo {
    // Android 9 and 10 collect archive certificates only with GET_SIGNATURES.
    // GET_SIGNING_CERTIFICATES still supplies the current signer set to compare.
    val flags=if(Build.VERSION.SDK_INT<=Build.VERSION_CODES.Q)
        PackageManager.GET_SIGNING_CERTIFICATES or PackageManager.GET_SIGNATURES
    else PackageManager.GET_SIGNING_CERTIFICATES
    return pm.getPackageArchiveInfo(file.path,flags) ?: throw InvalidUpdate(UpdateIssue.ARCHIVE)
}

internal fun verifyUpdatePackage(archive:PackageInfo,local:PackageInfo,target:UpdateRelease) {
    if(archive.packageName!=local.packageName)throw InvalidUpdate(UpdateIssue.PACKAGE)
    if(archive.longVersionCode!=target.build.toLong() || archive.versionName!=target.version ||
        archive.longVersionCode<=local.longVersionCode)throw InvalidUpdate(UpdateIssue.VERSION)

    // Legacy signatures can describe a past signer and are never a fallback.
    val installed=local.signingInfo?.apkContentsSigners?.toSet().orEmpty()
    val candidate=archive.signingInfo?.apkContentsSigners?.toSet().orEmpty()
    if(installed.isEmpty() || candidate.isEmpty())throw InvalidUpdate(UpdateIssue.CERTIFICATE)
    if(installed!=candidate)throw InvalidUpdate(UpdateIssue.SIGNER)
}
