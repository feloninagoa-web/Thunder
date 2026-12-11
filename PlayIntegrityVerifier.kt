package com.thunder.detector

import android.content.Context
import com.google.android.play.core.integrity.IntegrityManagerFactory
import com.google.android.play.core.integrity.StandardIntegrityManager.PrepareIntegrityTokenRequest
import com.google.android.play.core.integrity.StandardIntegrityManager.StandardIntegrityTokenRequest
import com.google.firebase.FirebaseApp
import com.google.firebase.firestore.FieldValue
import com.google.firebase.firestore.FirebaseFirestore

class PlayIntegrityVerifier(
    private val context: Context,
    private val cloudProjectNumber: Long
) {
    fun requestStandardIntegrity(
        serverNonce: String,
        onVerdict: (token: String?, errorCode: String?) -> Unit
    ) {
        val manager = IntegrityManagerFactory.createStandard(context)
        val prepareReq = PrepareIntegrityTokenRequest.builder()
            .setCloudProjectNumber(cloudProjectNumber)
            .build()

        manager.prepareIntegrityToken(prepareReq)
            .addOnSuccessListener { tokenProvider ->
                val req = StandardIntegrityTokenRequest.builder()
                    .setRequestHash(serverNonce)
                    .build()
                tokenProvider.request(req)
                    .addOnSuccessListener { response -> onVerdict(response.token(), null) }
                    .addOnFailureListener { e -> onVerdict(null, "INTEGRITY_TOKEN_ERROR:${e.message}") }
            }
            .addOnFailureListener { e ->
                onVerdict(null, "INTEGRITY_PREPARE_ERROR:${e.message}")
            }
    }

    fun persistAuditToFirebase(uid: String, reportMap: Map<String, Any>) {
        if (FirebaseApp.getApps(context).isEmpty()) return
        val db = FirebaseFirestore.getInstance()
        val payload = reportMap.toMutableMap().apply {
            put("ownerId", uid)
            put("createdAt", FieldValue.serverTimestamp())
        }
        db.collection("users").document(uid)
            .collection("scan_reports")
            .add(payload)
    }
}
