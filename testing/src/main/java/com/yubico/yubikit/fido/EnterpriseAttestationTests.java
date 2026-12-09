/*
 * Copyright (C) 2020-2026 Yubico.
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

package com.yubico.yubikit.fido;

import static java.lang.Boolean.FALSE;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assume.assumeTrue;

import com.yubico.yubikit.core.application.CommandException;
import com.yubico.yubikit.core.application.CommandState;
import com.yubico.yubikit.core.util.Pair;
import com.yubico.yubikit.fido.client.ClientError;
import com.yubico.yubikit.fido.client.Ctap2Client;
import com.yubico.yubikit.fido.ctap.ClientPin;
import com.yubico.yubikit.fido.ctap.Config;
import com.yubico.yubikit.fido.ctap.Ctap2Session;
import com.yubico.yubikit.fido.utils.TestData;
import com.yubico.yubikit.fido.webauthn.AttestationConveyancePreference;
import com.yubico.yubikit.fido.webauthn.AuthenticatorSelectionCriteria;
import com.yubico.yubikit.fido.webauthn.ClientExtensionResults;
import com.yubico.yubikit.fido.webauthn.PublicKeyCredentialCreationOptions;
import com.yubico.yubikit.fido.webauthn.PublicKeyCredentialRpEntity;
import com.yubico.yubikit.fido.webauthn.PublicKeyCredentialUserEntity;
import com.yubico.yubikit.fido.webauthn.ResidentKeyRequirement;
import java.io.IOException;
import java.util.Collections;
import java.util.Objects;
import org.jspecify.annotations.Nullable;

public class EnterpriseAttestationTests {

  static void enableEp(Ctap2Session session, FidoTestState state)
      throws CommandException, IOException {
    // enable ep if not enabled
    if (FALSE.equals(session.getCachedInfo().getOptions().get("ep"))) {

      ClientPin clientPin = new ClientPin(session, state.getPinUvAuthProtocol());
      byte[] pinToken = clientPin.getPinToken(TestData.PIN, ClientPin.PIN_PERMISSION_ACFG, null);
      final Config config = new Config(session, state.getPinUvAuthProtocol(), pinToken);
      config.enableEnterpriseAttestation();
    }
  }

  // test with RP ID in platform RP ID list
  public static void testSupportedPlatformManagedEA(Ctap2Session session, FidoTestState state)
      throws Throwable {
    assumeTrue(
        "Enterprise attestation not supported",
        session.getCachedInfo().getOptions().containsKey("ep"));
    enableEp(session, state);
    EpClient webauthn = new EpClient(session);
    webauthn
        .getUserAgentConfiguration()
        .setEpSupportedRpIds(Collections.singletonList(TestData.RP_ID));

    Boolean epAtt = enterpriseAttestation(webauthn, AttestationConveyancePreference.ENTERPRISE, 2);
    assertEquals(Boolean.TRUE, epAtt);
  }

  // test with RP ID which is not in platform RP ID list
  public static void testUnsupportedPlatformManagedEA(Ctap2Session session, FidoTestState state)
      throws Throwable {
    assumeTrue(
        "Enterprise attestation not supported",
        session.getCachedInfo().getOptions().containsKey("ep"));

    enableEp(session, state);
    EpClient webauthn = new EpClient(session);

    Boolean epAtt = enterpriseAttestation(webauthn, AttestationConveyancePreference.ENTERPRISE, 2);
    assertTrue(epAtt == null || FALSE.equals(epAtt));
  }

  public static void testVendorFacilitatedEA(Ctap2Session session, FidoTestState state)
      throws Throwable {
    assumeTrue(
        "Enterprise attestation not supported",
        session.getCachedInfo().getOptions().containsKey("ep"));

    enableEp(session, state);
    EpClient webauthn = new EpClient(session);
    webauthn
        .getUserAgentConfiguration()
        .setEpSupportedRpIds(Collections.singletonList(TestData.RP_ID));

    Boolean epAtt = enterpriseAttestation(webauthn, AttestationConveyancePreference.ENTERPRISE, 1);
    assertEquals(Boolean.TRUE, epAtt);
  }

  // test with different PublicKeyCredentialCreationOptions AttestationConveyancePreference
  // values
  public static void testCreateOptionsAttestationPreference(FidoTestState state) throws Throwable {

    state.withCtap2(
        session -> {
          assumeTrue(
              "Enterprise attestation not supported",
              session.getCachedInfo().getOptions().containsKey("ep"));
          enableEp(session, state);
        });

    // attestation = null
    state.withCtap2(
        session -> {
          final EpClient webauthn = setupClient(session);
          Boolean epAtt = enterpriseAttestation(webauthn, null, 2);
          assertNull(epAtt);
        });

    // attestation = DIRECT
    state.withCtap2(
        session -> {
          final EpClient webauthn = setupClient(session);
          Boolean epAtt =
              enterpriseAttestation(webauthn, AttestationConveyancePreference.DIRECT, 2);
          assertNull(epAtt);
        });

    // attestation = INDIRECT
    state.withCtap2(
        session -> {
          final EpClient webauthn = setupClient(session);
          Boolean epAtt =
              enterpriseAttestation(webauthn, AttestationConveyancePreference.INDIRECT, 2);
          assertNull(epAtt);
        });

    // attestation = ENTERPRISE but null enterpriseAttestation
    state.withCtap2(
        session -> {
          final EpClient webauthn = setupClient(session);
          Boolean epAtt =
              enterpriseAttestation(webauthn, AttestationConveyancePreference.ENTERPRISE, null);
          assertNull(epAtt);
        });

    // attestation = ENTERPRISE
    state.withCtap2(
        session -> {
          final EpClient webauthn = setupClient(session);
          Boolean epAtt =
              enterpriseAttestation(webauthn, AttestationConveyancePreference.ENTERPRISE, 2);
          assertEquals(Boolean.TRUE, epAtt);
        });
  }

  private static EpClient setupClient(Ctap2Session session) throws IOException, CommandException {
    EpClient webauthn = new EpClient(session);
    webauthn
        .getUserAgentConfiguration()
        .setEpSupportedRpIds(Collections.singletonList(TestData.RP_ID));
    return webauthn;
  }

  /** Helper method which creates test PublicKeyCredentialCreationOptions */
  private static PublicKeyCredentialCreationOptions getCredentialCreationOptions(
      @Nullable String attestation) {
    PublicKeyCredentialUserEntity user = TestData.USER;
    PublicKeyCredentialRpEntity rp = TestData.RP;
    AuthenticatorSelectionCriteria criteria =
        new AuthenticatorSelectionCriteria(null, ResidentKeyRequirement.REQUIRED, null);
    return new PublicKeyCredentialCreationOptions(
        rp,
        user,
        TestData.CHALLENGE,
        Collections.singletonList(TestData.PUB_KEY_CRED_PARAMS_ES256),
        (long) 90000,
        null,
        criteria,
        attestation,
        null);
  }

  /**
   * Creates a credential with specific attestation and enterpriseAttestation and returns the epAtt
   * value from the authenticator, which is not part of the WebAuthn attestation object.
   */
  @Nullable
  private static Boolean enterpriseAttestation(
      EpClient webauthn, @Nullable String attestation, @Nullable Integer enterpriseAttestation)
      throws ClientError, IOException, CommandException {
    PublicKeyCredentialCreationOptions creationOptions = getCredentialCreationOptions(attestation);
    return webauthn
        .ctapMakeCredential(
            TestData.CLIENT_DATA_HASH,
            creationOptions,
            Objects.requireNonNull(creationOptions.getRp().getId()),
            TestData.PIN,
            enterpriseAttestation,
            null)
        .first
        .getEnterpriseAttestation();
  }

  /** Exposes the CTAP response of makeCredential. */
  private static class EpClient extends Ctap2Client {
    EpClient(Ctap2Session session) throws IOException, CommandException {
      super(session);
    }

    @Override
    protected Pair<Ctap2Session.CredentialData, ClientExtensionResults> ctapMakeCredential(
        byte[] clientDataHash,
        PublicKeyCredentialCreationOptions options,
        String effectiveDomain,
        char @Nullable [] pin,
        @Nullable Integer enterpriseAttestation,
        @Nullable CommandState state)
        throws IOException, CommandException, ClientError {
      return super.ctapMakeCredential(
          clientDataHash, options, effectiveDomain, pin, enterpriseAttestation, state);
    }
  }
}
