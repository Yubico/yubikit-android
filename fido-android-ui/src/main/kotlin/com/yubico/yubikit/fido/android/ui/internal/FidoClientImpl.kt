/*
 * Copyright (C) 2025-2026 Yubico.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *       http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package com.yubico.yubikit.fido.android.ui.internal

import android.app.Activity
import android.content.Context
import android.content.Intent
import android.os.Looper
import androidx.activity.ComponentActivity
import androidx.activity.result.ActivityResultLauncher
import androidx.activity.result.contract.ActivityResultContract
import androidx.annotation.MainThread
import androidx.fragment.app.Fragment
import com.yubico.yubikit.fido.android.ui.FidoClient
import com.yubico.yubikit.fido.android.ui.FidoConfigManager
import com.yubico.yubikit.fido.android.ui.Origin
import com.yubico.yubikit.fido.android.ui.WebAuthnClientException
import com.yubico.yubikit.fido.client.extensions.Extension
import kotlinx.coroutines.CancellableContinuation
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException

internal class FidoClientImpl : FidoClient {
    internal data class FidoRequest(
        val operation: FidoClientService.Operation,
        val origin: Origin,
        val clientDataHash: String?,
        val request: String,
        val callerLabel: String?,
    )

    private var currentContinuation: CancellableContinuation<Result<String>>? = null
    private var launcher: ActivityResultLauncher<FidoRequest>

    constructor(
        fragment: Fragment,
        extensions: List<Extension>? = null,
    ) {
        launcher =
            fragment.registerForActivityResult(FidoActivityResultContract()) { result ->
                handleResult(result)
            }
        extensions?.let { FidoConfigManager.setExtensions(it) }
    }

    constructor(
        activity: ComponentActivity,
        extensions: List<Extension>? = null,
    ) {
        launcher =
            activity.registerForActivityResult(FidoActivityResultContract()) { result ->
                handleResult(result)
            }
        extensions?.let { FidoConfigManager.setExtensions(it) }
    }

    internal constructor(launcher: ActivityResultLauncher<FidoRequest>) {
        this.launcher = launcher
    }

    private fun checkMainThread() {
        check(Looper.myLooper() == Looper.getMainLooper()) {
            "FidoClient must be called from the main thread. " +
                "Use Dispatchers.Main or lifecycleScope/viewLifecycleOwner.lifecycleScope."
        }
    }

    @MainThread
    private fun handleResult(result: Result<String>) {
        checkMainThread()
        currentContinuation?.let { continuation ->
            currentContinuation = null
            continuation.resume(result)
        }
    }

    @MainThread
    private suspend fun execute(
        type: FidoClientService.Operation,
        origin: Origin,
        clientDataHash: String?,
        request: String,
        callerLabel: String?,
    ): Result<String> {
        checkMainThread()
        if (request.length > FidoMessageBridge.MAX_MESSAGE_LENGTH) {
            return Result.failure(WebAuthnClientException("NotAllowedError", "Request is too large"))
        }
        return suspendCancellableCoroutine { continuation ->
            if (currentContinuation != null) {
                continuation.resumeWithException(IllegalStateException("A FIDO request is already in progress"))
                return@suspendCancellableCoroutine
            }
            currentContinuation = continuation
            continuation.invokeOnCancellation {
                if (currentContinuation === continuation) {
                    currentContinuation = null
                }
            }
            try {
                launcher.launch(FidoRequest(type, origin, clientDataHash, request, callerLabel))
            } catch (e: Exception) {
                // e.g. a request too large for the Intent; don't leave the request pending
                if (currentContinuation === continuation) {
                    currentContinuation = null
                }
                continuation.resume(Result.failure(e))
            }
        }
    }

    override suspend fun makeCredential(
        origin: Origin,
        request: String,
        clientDataHash: String?,
        callerLabel: String?,
    ): Result<String> = execute(
        FidoClientService.Operation.MAKE_CREDENTIAL,
        origin,
        clientDataHash,
        request,
        callerLabel,
    )

    override suspend fun getAssertion(
        origin: Origin,
        request: String,
        clientDataHash: String?,
        callerLabel: String?,
    ): Result<String> = execute(
        FidoClientService.Operation.GET_ASSERTION,
        origin,
        clientDataHash,
        request,
        callerLabel,
    )

    private class FidoActivityResultContract : ActivityResultContract<FidoRequest, Result<String>>() {
        override fun createIntent(
            context: Context,
            input: FidoRequest,
        ): Intent = Intent(context, YubiKitFidoActivity::class.java).apply {
            putExtra("type", input.operation.ordinal)
            putExtra("callingAppOrigin", input.origin.callingApp)
            putExtra("resolvedOrigin", input.origin.resolved)
            putExtra("clientDataHash", input.clientDataHash)
            putExtra("request", input.request)
            putExtra("callerLabel", input.callerLabel)
        }

        override fun parseResult(
            resultCode: Int,
            intent: Intent?,
        ): Result<String> = parseFidoActivityResult(resultCode, intent)
    }
}

/**
 * Maps a [YubiKitFidoActivity] result into the [Result] the FIDO API returns. Extracted from the
 * [ActivityResultContract] so the mapping — in particular the terminal [RESULT_ERROR] path that
 * carries a WebAuthn `DOMException` name — is unit-testable without an Activity.
 */
@Suppress("IntroduceWhenSubject")
internal fun parseFidoActivityResult(
    resultCode: Int,
    intent: Intent?,
): Result<String> = when {
    resultCode == Activity.RESULT_OK && intent != null -> {
        intent.getStringExtra("credential")?.let { credentialJson ->
            Result.success(credentialJson)
        }
            ?: Result.failure(IllegalStateException("Credential missing in Intent result"))
    }

    resultCode == Activity.RESULT_CANCELED -> {
        Result.failure(CancellationException("User cancelled FIDO operation"))
    }

    resultCode == RESULT_KEY_REMOVED -> {
        Result.failure(CancellationException("Key was removed"))
    }

    resultCode == RESULT_ERROR -> {
        // A terminal, request-level failure: return the real error (with its WebAuthn
        // DOMException name) rather than a cancellation, so the caller can react to it.
        Result.failure(
            WebAuthnClientException(
                webAuthnError =
                intent?.getStringExtra(EXTRA_ERROR_NAME)
                    ?: "NotSupportedError",
                message = intent?.getStringExtra(EXTRA_ERROR_MESSAGE),
            ),
        )
    }

    else -> {
        Result.failure(IllegalStateException("Unknown error occurred (resultCode: $resultCode)"))
    }
}
