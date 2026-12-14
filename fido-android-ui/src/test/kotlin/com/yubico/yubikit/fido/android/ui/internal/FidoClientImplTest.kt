/*
 * Copyright (C) 2026 Yubico.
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
import android.content.Intent
import androidx.activity.result.ActivityResultLauncher
import androidx.activity.result.contract.ActivityResultContract
import androidx.core.app.ActivityOptionsCompat
import com.yubico.yubikit.fido.android.ui.Origin
import com.yubico.yubikit.fido.android.ui.WebAuthnClientException
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/** Unit tests for [parseFidoActivityResult] and for starting requests in [FidoClientImpl]. */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class FidoClientImplTest {

    @Test
    fun `RESULT_ERROR returns WebAuthnClientException carrying name and message`() {
        val intent = Intent()
            .putExtra(EXTRA_ERROR_NAME, "NotSupportedError")
            .putExtra(EXTRA_ERROR_MESSAGE, "largeBlob write requires exactly one allowed credential")

        val error = parseFidoActivityResult(RESULT_ERROR, intent).exceptionOrNull()

        assertTrue(error is WebAuthnClientException)
        error as WebAuthnClientException
        assertEquals("NotSupportedError", error.webAuthnError)
        assertEquals("largeBlob write requires exactly one allowed credential", error.message)
    }

    @Test
    fun `RESULT_ERROR without a name falls back to NotSupportedError`() {
        val error = parseFidoActivityResult(RESULT_ERROR, Intent()).exceptionOrNull()

        assertTrue(error is WebAuthnClientException)
        assertEquals("NotSupportedError", (error as WebAuthnClientException).webAuthnError)
        assertNull(error.message)
    }

    @Test
    fun `RESULT_CANCELED is a cancellation, not a WebAuthnClientException`() {
        val error = parseFidoActivityResult(Activity.RESULT_CANCELED, null).exceptionOrNull()

        assertTrue(error is CancellationException)
    }

    @Test
    fun `RESULT_OK returns the credential JSON`() {
        val intent = Intent().putExtra("credential", "{\"id\":\"abc\"}")

        val result = parseFidoActivityResult(Activity.RESULT_OK, intent)

        assertEquals("{\"id\":\"abc\"}", result.getOrNull())
    }

    @Test
    fun `failed launch returns the error and does not block the next request`() = runTest {
        val launched = mutableListOf<FidoClientImpl.FidoRequest>()
        var failure: RuntimeException? = RuntimeException("Request too large")
        val launcher =
            object : ActivityResultLauncher<FidoClientImpl.FidoRequest>() {
                override val contract: ActivityResultContract<FidoClientImpl.FidoRequest, *>
                    get() = throw UnsupportedOperationException()

                override fun launch(
                    input: FidoClientImpl.FidoRequest,
                    options: ActivityOptionsCompat?,
                ) {
                    launched += input
                    failure?.let { throw it }
                }

                override fun unregister() = Unit
            }
        val client = FidoClientImpl(launcher)
        val origin = Origin("https://example.com")

        val result = client.makeCredential(origin, "{}", null)
        assertEquals("Request too large", result.exceptionOrNull()?.message)

        failure = null
        val pending = launch { client.getAssertion(origin, "{}", null) }
        runCurrent()
        assertEquals(2, launched.size)
        pending.cancel()
    }

    @Test
    fun `oversized request fails without launching`() = runTest {
        val launched = mutableListOf<FidoClientImpl.FidoRequest>()
        val launcher =
            object : ActivityResultLauncher<FidoClientImpl.FidoRequest>() {
                override val contract: ActivityResultContract<FidoClientImpl.FidoRequest, *>
                    get() = throw UnsupportedOperationException()

                override fun launch(
                    input: FidoClientImpl.FidoRequest,
                    options: ActivityOptionsCompat?,
                ) {
                    launched += input
                }

                override fun unregister() = Unit
            }
        val client = FidoClientImpl(launcher)
        val origin = Origin("https://example.com")

        val oversized = "x".repeat(FidoMessageBridge.MAX_MESSAGE_LENGTH + 1)
        val error = client.makeCredential(origin, oversized, null).exceptionOrNull()
        assertEquals("NotAllowedError", (error as WebAuthnClientException).webAuthnError)
        assertTrue(launched.isEmpty())

        val pending = launch { client.getAssertion(origin, "{}", null) }
        runCurrent()
        assertEquals(1, launched.size)
        pending.cancel()
    }
}
