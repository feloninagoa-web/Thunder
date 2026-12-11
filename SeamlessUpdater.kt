package com.thunder.detector

import android.app.Activity
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageInstaller
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.os.Build
import androidx.appcompat.app.AlertDialog
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.InputStream
import java.net.HttpURLConnection
import java.net.URL
import java.security.MessageDigest

class SeamlessUpdater(private val context: Context) {

    fun isInternetConnected(): Boolean {
        val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
        val caps = cm.getNetworkCapabilities(cm.activeNetwork) ?: return false
        return caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) &&
            caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)
    }

    /**
     * Shows a mandatory update dialog that cannot be canceled by Back or outside tap.
     * It only closes automatically if the user turns off their internet connection.
     */
    fun showMandatoryUpdateDialog(
        activity: Activity,
        versionName: String,
        apkUrl: String,
        expectedSha256: String,
        scope: CoroutineScope
    ) {
        if (!isInternetConnected()) return
        val cm = activity.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
        var dialog: AlertDialog? = null

        val networkCallback = object : ConnectivityManager.NetworkCallback() {
            override fun onLost(network: Network) {
                if (!isInternetConnected()) {
                    activity.runOnUiThread { dialog?.dismiss() }
                }
            }
        }

        dialog = MaterialAlertDialogBuilder(activity)
            .setTitle("Update Required (v$versionName)")
            .setMessage("A new version of Thunder is ready. Install it to continue while online, or turn off your internet to use Thunder offline.")
            .setCancelable(false)
            .setPositiveButton("Update Now", null)
            .create()

        dialog.setOnShowListener {
            cm.registerNetworkCallback(NetworkRequest.Builder().build(), networkCallback)
            dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener { btn ->
                btn.isEnabled = false
                scope.launch {
                    downloadAndInstallInApp(apkUrl, expectedSha256)
                }
            }
        }
        dialog.setOnDismissListener {
            runCatching { cm.unregisterNetworkCallback(networkCallback) }
        }
        dialog.show()
    }

    suspend fun downloadAndInstallInApp(
        apkUrl: String,
        expectedSha256: String
    ): Result<String> = withContext(Dispatchers.IO) {
        if (!isInternetConnected()) {
            return@withContext Result.failure(IllegalStateException("INTERNET_OFFLINE"))
        }
        val conn = (URL(apkUrl).openConnection() as HttpURLConnection).apply {
            connectTimeout = 12_000
            readTimeout = 30_000
        }
        val installer = context.packageManager.packageInstaller
        val params = PackageInstaller.SessionParams(PackageInstaller.SessionParams.MODE_FULL_INSTALL)
        val sessionId = installer.createSession(params)
        installer.openSession(sessionId).use { session ->
            conn.inputStream.use { input ->
                val actualHash = streamAndHash(input, session)
                if (!actualHash.equals(expectedSha256, ignoreCase = true)) {
                    session.abandon()
                    return@withContext Result.failure(SecurityException("SHA256_MISMATCH"))
                }
            }
            val intent = Intent(context, UpdateResultReceiver::class.java)
            val mutabilityFlag = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                PendingIntent.FLAG_MUTABLE
            } else {
                0
            }
            val pi = PendingIntent.getBroadcast(
                context, sessionId, intent,
                PendingIntent.FLAG_UPDATE_CURRENT or mutabilityFlag
            )
            session.commit(pi.intentSender)
        }
        Result.success("OTA_SESSION_COMMITTED")
    }

    private fun streamAndHash(input: InputStream, session: PackageInstaller.Session): String {
        val digest = MessageDigest.getInstance("SHA-256")
        session.openWrite("thunder_update.apk", 0, -1).use { out ->
            val buf = ByteArray(16 * 1024)
            var read: Int
            while (input.read(buf).also { read = it } != -1) {
                digest.update(buf, 0, read)
                out.write(buf, 0, read)
            }
            session.fsync(out)
        }
        return digest.digest().joinToString("") { "%02x".format(it) }
    }
}
