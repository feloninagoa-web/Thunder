package com.thunder.detector

import android.app.ZygotePreload
import android.content.pm.ApplicationInfo
import android.os.Build
import androidx.annotation.RequiresApi
import java.io.File
import java.security.MessageDigest

@RequiresApi(Build.VERSION_CODES.Q)
class ThunderAppZygote : ZygotePreload {
    override fun doPreload(appInfo: ApplicationInfo) {
        System.loadLibrary("thunder_native")
        val mapsText = runCatching { File("/proc/self/maps").readText() }.getOrDefault("")
        preloadMapsSha256 = sha256(mapsText)
        zygiskDetectedInPreload = mapsText.contains("zygisk") || mapsText.contains("liblspd")
    }

    private fun sha256(input: String): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(input.toByteArray())
        return digest.joinToString("") { "%02x".format(it) }
    }

    companion object {
        @Volatile var preloadMapsSha256: String = ""
        @Volatile var zygiskDetectedInPreload: Boolean = false
    }
}
