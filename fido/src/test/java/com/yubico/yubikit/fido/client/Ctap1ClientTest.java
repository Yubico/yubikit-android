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

package com.yubico.yubikit.fido.client;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.yubico.yubikit.core.application.CommandState;
import com.yubico.yubikit.core.smartcard.ApduException;
import com.yubico.yubikit.core.smartcard.SW;
import com.yubico.yubikit.fido.client.clientdata.ClientDataProvider;
import com.yubico.yubikit.fido.ctap.Ctap1Session;
import com.yubico.yubikit.fido.webauthn.PublicKeyCredential;
import com.yubico.yubikit.fido.webauthn.PublicKeyCredentialCreationOptions;
import com.yubico.yubikit.fido.webauthn.PublicKeyCredentialDescriptor;
import com.yubico.yubikit.fido.webauthn.PublicKeyCredentialRequestOptions;
import com.yubico.yubikit.fido.webauthn.PublicKeyCredentialRpEntity;
import com.yubico.yubikit.fido.webauthn.PublicKeyCredentialType;
import com.yubico.yubikit.fido.webauthn.PublicKeyCredentialUserEntity;
import com.yubico.yubikit.fido.webauthn.UserVerificationRequirement;
import java.io.IOException;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import org.junit.Test;

public class Ctap1ClientTest {
  private static final byte[] CREDENTIAL_ID = {1, 2, 3, 4};
  private static final byte[] FOREIGN_ID = {9, 9, 9, 9};
  private static final byte[] OTHER_FOREIGN_ID = {8, 8, 8, 8};
  private static final byte[] MAX_LENGTH_ID = new byte[255];
  private static final byte[] OVERSIZED_ID = new byte[256];

  private final Ctap1Session session = mock(Ctap1Session.class);
  private final Ctap1Client client = new Ctap1Client(session);
  private final ClientDataProvider clientData = mock(ClientDataProvider.class);

  private static List<PublicKeyCredentialDescriptor> descriptors(byte[]... ids) {
    PublicKeyCredentialDescriptor[] descriptors = new PublicKeyCredentialDescriptor[ids.length];
    for (int i = 0; i < ids.length; i++) {
      descriptors[i] =
          new PublicKeyCredentialDescriptor(PublicKeyCredentialType.PUBLIC_KEY, ids[i]);
    }
    return Arrays.asList(descriptors);
  }

  private PublicKeyCredentialRequestOptions options(
      String userVerification, List<PublicKeyCredentialDescriptor> allowCredentials) {
    return new PublicKeyCredentialRequestOptions(
        new byte[32], null, null, allowCredentials, userVerification, null);
  }

  private PublicKeyCredentialCreationOptions creationOptions(
      List<PublicKeyCredentialDescriptor> excludeCredentials) {
    return new PublicKeyCredentialCreationOptions(
        new PublicKeyCredentialRpEntity("Example", "example.com"),
        new PublicKeyCredentialUserEntity("user", new byte[] {1}, "A User"),
        new byte[32],
        Collections.emptyList(),
        null,
        excludeCredentials,
        null,
        null,
        null);
  }

  private void stubAssertion() throws Exception {
    when(clientData.getHash()).thenReturn(new byte[32]);
    when(clientData.getClientDataJson()).thenReturn(new byte[] {'{', '}'});
    Ctap1Session.SignatureData signatureData = mock(Ctap1Session.SignatureData.class);
    when(signatureData.getSignature()).thenReturn(new byte[] {5, 6});
    when(session.authenticate(any(), any(), any(), anyBoolean())).thenReturn(signatureData);
  }

  private PublicKeyCredential getAssertion(String userVerification) throws Exception {
    stubAssertion();
    return getAssertion(userVerification, descriptors(CREDENTIAL_ID));
  }

  private PublicKeyCredential getAssertion(
      String userVerification, List<PublicKeyCredentialDescriptor> allowCredentials)
      throws Exception {
    return client.getAssertion(
        clientData, options(userVerification, allowCredentials), "example.com", null, null);
  }

  private static ApduException apduError(short sw) {
    return new ApduException(new byte[0], sw);
  }

  @Test
  public void requiredUserVerificationIsRejectedBeforeAuthenticating() throws Exception {
    ClientError error =
        assertThrows(ClientError.class, () -> getAssertion(UserVerificationRequirement.REQUIRED));
    assertEquals(ClientError.Code.CONFIGURATION_UNSUPPORTED, error.getErrorCode());
    verify(session, never()).authenticate(any(), any(), any(), anyBoolean());
  }

  @Test
  public void preferredAndDiscouragedUserVerificationStillAuthenticate() throws Exception {
    for (String uv :
        new String[] {
          UserVerificationRequirement.PREFERRED, UserVerificationRequirement.DISCOURAGED, null
        }) {
      assertArrayEquals(CREDENTIAL_ID, getAssertion(uv).getRawId());
    }
  }

  @Test
  public void emptyPubKeyCredParamsDefaultToEs256AndRegister() throws Exception {
    when(clientData.getHash()).thenReturn(new byte[32]);
    when(session.register(any(), any())).thenThrow(new IOException("register reached"));
    PublicKeyCredentialCreationOptions options = creationOptions(null);

    assertThrows(
        IOException.class,
        () -> client.makeCredential(clientData, options, "example.com", null, null, null));
    verify(session).register(any(), any());
  }

  private void stubUnknownKeyHandles() throws Exception {
    for (byte[] id : new byte[][] {FOREIGN_ID, OTHER_FOREIGN_ID}) {
      when(session.authenticate(any(), any(), eq(id), anyBoolean()))
          .thenThrow(apduError(SW.INCORRECT_PARAMETERS));
    }
  }

  @Test
  public void getAssertionSkipsUnknownAndOversizedKeyHandles() throws Exception {
    stubAssertion();
    stubUnknownKeyHandles();

    PublicKeyCredential credential =
        getAssertion(null, descriptors(OVERSIZED_ID, FOREIGN_ID, OTHER_FOREIGN_ID, MAX_LENGTH_ID));

    assertArrayEquals(MAX_LENGTH_ID, credential.getRawId());
    verify(session, never()).authenticate(any(), any(), eq(OVERSIZED_ID), anyBoolean());
  }

  @Test
  public void getAssertionWithOnlyUnknownKeyHandlesIsIneligible() throws Exception {
    stubAssertion();
    stubUnknownKeyHandles();

    ClientError error =
        assertThrows(
            ClientError.class, () -> getAssertion(null, descriptors(FOREIGN_ID, OTHER_FOREIGN_ID)));
    assertEquals(ClientError.Code.DEVICE_INELIGIBLE, error.getErrorCode());
    assertTrue(error.getMessage().endsWith("No matching credentials found"));
  }

  @Test
  public void getAssertionStopsOnTransportError() throws Exception {
    stubAssertion();
    when(session.authenticate(any(), any(), eq(FOREIGN_ID), anyBoolean()))
        .thenThrow(new IOException("transport"));

    assertThrows(
        IOException.class, () -> getAssertion(null, descriptors(FOREIGN_ID, CREDENTIAL_ID)));
    verify(session, never()).authenticate(any(), any(), eq(CREDENTIAL_ID), anyBoolean());
  }

  /** Cancelling while waiting for touch is a timeout, as in CTAP2. */
  @Test
  public void getAssertionCancelledTimesOut() throws Exception {
    stubAssertion();
    CommandState state = new CommandState();
    state.cancel();

    ClientError error =
        assertThrows(
            ClientError.class,
            () ->
                client.getAssertion(
                    clientData,
                    options(null, descriptors(CREDENTIAL_ID)),
                    "example.com",
                    null,
                    state));
    assertEquals(ClientError.Code.TIMEOUT, error.getErrorCode());
  }

  @Test
  public void makeCredentialIgnoresUnknownAndOversizedExcludedKeyHandles() throws Exception {
    when(clientData.getHash()).thenReturn(new byte[32]);
    when(session.authenticate(any(), any(), eq(FOREIGN_ID), eq(true)))
        .thenThrow(apduError(SW.INCORRECT_PARAMETERS));
    when(session.register(any(), any())).thenThrow(new IOException("register reached"));
    PublicKeyCredentialCreationOptions options =
        creationOptions(descriptors(OVERSIZED_ID, FOREIGN_ID));

    assertThrows(
        IOException.class,
        () -> client.makeCredential(clientData, options, "example.com", null, null, null));
    verify(session).register(any(), any());
    verify(session, never()).authenticate(any(), any(), eq(OVERSIZED_ID), anyBoolean());
  }

  @Test
  public void makeCredentialFailsForExcludedKeyHandle() throws Exception {
    stubUnknownKeyHandles();
    when(session.authenticate(any(), any(), eq(CREDENTIAL_ID), eq(true)))
        .thenThrow(apduError(SW.CONDITIONS_NOT_SATISFIED));
    PublicKeyCredentialCreationOptions options =
        creationOptions(descriptors(FOREIGN_ID, OTHER_FOREIGN_ID, CREDENTIAL_ID));

    ClientError error =
        assertThrows(
            ClientError.class,
            () -> client.makeCredential(clientData, options, "example.com", null, null, null));
    assertEquals(ClientError.Code.DEVICE_INELIGIBLE, error.getErrorCode());
    verify(session).register(any(), any());
  }

  /** Cancelling while waiting for touch on an excluded credential is a timeout, as in CTAP2. */
  @Test
  public void makeCredentialCancelledOnExcludedKeyHandleTimesOut() throws Exception {
    when(session.authenticate(any(), any(), eq(CREDENTIAL_ID), eq(true)))
        .thenThrow(apduError(SW.CONDITIONS_NOT_SATISFIED));
    PublicKeyCredentialCreationOptions options = creationOptions(descriptors(CREDENTIAL_ID));
    CommandState state = new CommandState();
    state.cancel();

    ClientError error =
        assertThrows(
            ClientError.class,
            () -> client.makeCredential(clientData, options, "example.com", null, null, state));
    assertEquals(ClientError.Code.TIMEOUT, error.getErrorCode());
  }

  /** A check-only authenticate must not succeed; if it does, the client reports OTHER_ERROR. */
  @Test
  public void makeCredentialRejectsSucceedingCheckOnlyAuthenticate() throws Exception {
    PublicKeyCredentialCreationOptions options = creationOptions(descriptors(CREDENTIAL_ID));

    ClientError error =
        assertThrows(
            ClientError.class,
            () -> client.makeCredential(clientData, options, "example.com", null, null, null));
    assertEquals(ClientError.Code.OTHER_ERROR, error.getErrorCode());
    verify(session, never()).register(any(), any());
  }
}
