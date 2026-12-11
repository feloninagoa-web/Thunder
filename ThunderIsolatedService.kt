package com.thunder.detector

import android.app.Service
import android.content.Intent
import android.os.Binder
import android.os.IBinder
import android.os.Parcel
import android.os.Process
import java.io.File

/**
 * Runs inside android:isolatedProcess="true" (UID 99000..99999).
 * Often escapes per-app Magisk DenyList / Shamiko unmount targeting.
 */
class ThunderIsolatedService : Service() {
    private val detector = ThunderDetector()

    private val binder = object : Binder() {
        override fun onTransact(code: Int, data: Parcel, reply: Parcel?, flags: Int): Boolean {
            if (code == TRANSACTION_RUN_ISOLATED_PROBE) {
                val uid = Process.myUid()
                val mounts = runCatching { File("/proc/self/mounts").readText() }.getOrElse { "ERROR:${it.message}" }
                val hasSuspiciousMount = mounts.contains("magisk") || mounts.contains("ksu") || mounts.contains("overlay")
                val nativeResult = detector.nativeRunKernelProbe()
                reply?.writeNoException()
                reply?.writeInt(uid)
                reply?.writeInt(if (hasSuspiciousMount) 1 else 0)
                reply?.writeString(nativeResult)
                return true
            }
            return super.onTransact(code, data, reply, flags)
        }
    }

    override fun onBind(intent: Intent?): IBinder = binder

    companion object {
        const val TRANSACTION_RUN_ISOLATED_PROBE = IBinder.FIRST_CALL_TRANSACTION + 1
    }
}
