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

import android.net.Uri
import android.webkit.WebView
import androidx.webkit.JavaScriptReplyProxy
import androidx.webkit.WebMessageCompat
import com.yubico.yubikit.fido.android.ui.FidoClient
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.mockito.kotlin.any
import org.mockito.kotlin.anyOrNull
import org.mockito.kotlin.argumentCaptor
import org.mockito.kotlin.doReturn
import org.mockito.kotlin.doThrow
import org.mockito.kotlin.mock
import org.mockito.kotlin.never
import org.mockito.kotlin.verify
import org.mockito.kotlin.verifyBlocking
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/** Unit tests for the reject-response JSON contract shared with fido.js and message filtering. */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class FidoMessageBridgeTest {
    private val fidoClient =
        mock<FidoClient> {
            onBlocking { makeCredential(any(), any(), anyOrNull(), anyOrNull()) } doReturn
                Result.success("{}")
        }
    private val bridge = FidoMessageBridge(CoroutineScope(Dispatchers.Unconfined), fidoClient)
    private val webView = mock<WebView>()
    private val https = Uri.parse("https://example.com")

    private val request =
        JSONObject()
            .put("method", "create")
            .put("promiseUuid", "uuid-1")
            .put("options", JSONObject().put("publicKey", JSONObject()).toString())
            .toString()

    /** Posts [message] and returns the single reply. */
    private fun reply(
        message: WebMessageCompat,
        origin: Uri = https,
        isMainFrame: Boolean = true,
    ): JSONObject {
        val replyProxy = mock<JavaScriptReplyProxy>()
        bridge.onPostMessage(webView, message, origin, isMainFrame, replyProxy)
        val reply = argumentCaptor<String>()
        verify(replyProxy).postMessage(reply.capture())
        return JSONObject(reply.firstValue)
    }

    /** Posts [message] and returns the message of the single reply. */
    private fun replyTo(
        message: WebMessageCompat,
        origin: Uri = https,
        isMainFrame: Boolean = true,
    ): String = reply(message, origin, isMainFrame).getString("message")

    private fun verifyFidoClientNotCalled() {
        verifyBlocking(fidoClient, never()) { makeCredential(any(), any(), anyOrNull(), anyOrNull()) }
        verifyBlocking(fidoClient, never()) { getAssertion(any(), any(), anyOrNull(), anyOrNull()) }
    }

    @Test
    fun `array buffer message is rejected without reading it`() {
        assertEquals("Invalid message format", replyTo(WebMessageCompat(byteArrayOf(1, 2))))
        verifyFidoClientNotCalled()

        // A string request is still handled afterwards
        bridge.onPostMessage(webView, WebMessageCompat(request), https, true, mock())
        verifyBlocking(fidoClient) { makeCredential(any(), any(), anyOrNull(), anyOrNull()) }
    }

    @Test
    fun `frame and origin are checked before the payload is read`() {
        val arrayBuffer = WebMessageCompat(byteArrayOf(1, 2))
        assertEquals(
            "WebAuthn is not supported in sub-frames",
            replyTo(arrayBuffer, isMainFrame = false),
        )
        assertEquals(
            "WebAuthn requires an HTTPS origin",
            replyTo(arrayBuffer, origin = Uri.parse("http://example.com")),
        )
        verifyFidoClientNotCalled()
    }

    @Test
    fun `frame and origin rejections of a string message carry its promiseUuid`() {
        val subFrame = reply(WebMessageCompat(request), isMainFrame = false)
        assertEquals("WebAuthn is not supported in sub-frames", subFrame.getString("message"))
        assertEquals("uuid-1", subFrame.getString("promiseUuid"))

        val http = reply(WebMessageCompat(request), origin = Uri.parse("http://example.com"))
        assertEquals("WebAuthn requires an HTTPS origin", http.getString("message"))
        assertEquals("uuid-1", http.getString("promiseUuid"))

        // A binary message has no promiseUuid
        assertFalse(reply(WebMessageCompat(byteArrayOf(1)), isMainFrame = false).has("promiseUuid"))
        verifyFidoClientNotCalled()
    }

    @Test
    fun `oversized message is rejected before parsing`() {
        val padding = "x".repeat(FidoMessageBridge.MAX_MESSAGE_LENGTH)
        // Same layout as fido.js: method and promiseUuid first
        val uuid = "0b9e5c3a-3f1d-4c52-9a8e-2f6d7c1b4e90"
        val oversized = "{\"method\":\"create\",\"promiseUuid\":\"$uuid\",\"options\":\"$padding\"}"
        val reply = reply(WebMessageCompat(oversized))
        assertEquals("Request is too large", reply.getString("message"))
        assertEquals(uuid, reply.getString("promiseUuid"))
        verifyFidoClientNotCalled()
    }

    @Test
    fun `injected script applies the bridge's message length limit`() {
        val script = FidoMessageBridge.script()
        assertTrue(
            script.contains(
                "var __fido_max_message_length__ = ${FidoMessageBridge.MAX_MESSAGE_LENGTH}\n",
            ),
        )
    }

    @Test
    fun `failure while handling a message does not propagate`() {
        val replyProxy =
            mock<JavaScriptReplyProxy> {
                on { postMessage(any<String>()) } doThrow IllegalStateException("Frame is gone")
            }
        bridge.onPostMessage(webView, WebMessageCompat(request), https, false, replyProxy)
        verifyFidoClientNotCalled()
    }

    @Test
    fun `error response carries the errorName when provided`() {
        val json = JSONObject(
            FidoMessageBridge.errorResponseJson(
                promiseUuid = "uuid-1",
                message = "This request isn't supported.",
                errorName = "NotSupportedError",
            ),
        )

        assertEquals("reject", json.getString("type"))
        assertEquals("uuid-1", json.getString("promiseUuid"))
        assertEquals("This request isn't supported.", json.getString("message"))
        // fido.js reads data.errorName to pick the DOMException name.
        assertEquals("NotSupportedError", json.getString("errorName"))
    }

    @Test
    fun `error response omits errorName when absent`() {
        val json = JSONObject(
            FidoMessageBridge.errorResponseJson(
                promiseUuid = "uuid-1",
                message = "The operation failed",
            ),
        )

        // No errorName -> fido.js defaults to NotAllowedError.
        assertFalse(json.has("errorName"))
    }
}
