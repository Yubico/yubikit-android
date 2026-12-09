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

package com.yubico.yubikit.piv.jca;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import com.yubico.yubikit.core.keys.MlDsaParameterValues;
import com.yubico.yubikit.core.keys.PublicKeyValues;
import com.yubico.yubikit.core.util.Callback;
import com.yubico.yubikit.core.util.Result;
import com.yubico.yubikit.piv.KeyType;
import com.yubico.yubikit.piv.PivSession;
import com.yubico.yubikit.piv.Slot;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PublicKey;
import java.security.Signature;
import java.security.SignatureException;
import java.security.spec.ECGenParameterSpec;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import javax.crypto.Cipher;
import org.junit.Test;

/** Checks that each signature resets the message, also when signing fails. */
public class PivSignatureSpiTest {
  private static final byte[] FIRST = "first".getBytes(StandardCharsets.UTF_8);
  private static final byte[] SECOND = "second".getBytes(StandardCharsets.UTF_8);
  private static final byte[] THIRD = "third".getBytes(StandardCharsets.UTF_8);

  private final PivSession session = mock(PivSession.class);
  private final Callback<Callback<Result<PivSession, Exception>>> provider =
      callback -> callback.invoke(Result.success(session));
  private final List<byte[]> payloads = new ArrayList<>();
  private final List<byte[]> passedArrays = new ArrayList<>();

  private interface Signer {
    byte[] sign(byte[] message) throws SignatureException;
  }

  private void assertMessageResetAfterSign(Signer signer) throws Exception {
    // The first signature fails on the card
    when(session.rawSignOrDecrypt(eq(Slot.SIGNATURE), any(), any()))
        .thenAnswer(
            invocation -> {
              byte[] payload = invocation.getArgument(2);
              passedArrays.add(payload);
              payloads.add(payload.clone());
              if (payloads.size() == 1) {
                throw new IOException("Card error");
              }
              return new byte[0];
            });

    assertThrows(SignatureException.class, () -> signer.sign(FIRST));
    signer.sign(SECOND);
    signer.sign(THIRD);

    assertEquals(3, payloads.size());
    assertArrayEquals(FIRST, payloads.get(0));
    assertArrayEquals(SECOND, payloads.get(1));
    assertArrayEquals(THIRD, payloads.get(2));
    // The copies passed to the card are wiped after use
    for (byte[] passed : passedArrays) {
      assertArrayEquals(new byte[passed.length], passed);
    }
  }

  @Test
  public void prehashedEcResetsMessage() throws Exception {
    KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
    generator.initialize(new ECGenParameterSpec("secp256r1"));
    PublicKey publicKey = generator.generateKeyPair().getPublic();

    PivEcSignatureSpi spi = new PivEcSignatureSpi.Prehashed(provider);
    spi.engineInitSign(PivPrivateKey.from(publicKey, Slot.SIGNATURE, null, null, null));

    assertMessageResetAfterSign(
        message -> {
          spi.engineUpdate(message, 0, message.length);
          return spi.engineSign();
        });
  }

  @Test
  public void mlDsaResetsMessage() throws Exception {
    MlDsaParameterValues params = MlDsaParameterValues.MLDSA_44;
    byte[] encoded =
        new PublicKeyValues.MlDsa(params, new byte[params.getPublicKeyLength()]).getEncoded();

    PivMlDsaSignatureSpi spi = new PivMlDsaSignatureSpi(provider);
    spi.engineInitSign(
        PivPrivateKey.from(new EncodedPublicKey(encoded), Slot.SIGNATURE, null, null, null));

    assertMessageResetAfterSign(
        message -> {
          spi.engineUpdate(message, 0, message.length);
          return spi.engineSign();
        });
  }

  @Test
  public void rsaResetsMessageWhenPaddingFails() throws Exception {
    KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
    generator.initialize(2048);
    KeyPair keyPair = generator.generateKeyPair();
    KeyPair ecKeyPair = KeyPairGenerator.getInstance("EC").generateKeyPair();

    // An EC public key makes the raw RSA step fail after the message has been hashed
    Map<KeyType, KeyPair> dummyKeys = new HashMap<>();
    dummyKeys.put(KeyType.RSA2048, new KeyPair(ecKeyPair.getPublic(), keyPair.getPrivate()));

    // Acts as a card holding the RSA private key
    Cipher rawRsa = Cipher.getInstance("RSA/ECB/NoPadding");
    rawRsa.init(Cipher.DECRYPT_MODE, keyPair.getPrivate());
    when(session.rawSignOrDecrypt(eq(Slot.SIGNATURE), eq(KeyType.RSA2048), any()))
        .thenAnswer(invocation -> rawRsa.doFinal(invocation.getArgument(2)));

    PivRsaSignatureSpi spi = new PivRsaSignatureSpi(provider, dummyKeys, "SHA256withRSA");
    spi.engineInitSign(PivPrivateKey.from(keyPair.getPublic(), Slot.SIGNATURE, null, null, null));

    spi.engineUpdate(FIRST, 0, FIRST.length);
    assertThrows(SignatureException.class, spi::engineSign);

    dummyKeys.put(KeyType.RSA2048, keyPair);
    spi.engineUpdate(SECOND, 0, SECOND.length);
    byte[] signature = spi.engineSign();

    Signature verifier = Signature.getInstance("SHA256withRSA");
    verifier.initVerify(keyPair.getPublic());
    verifier.update(SECOND);
    assertTrue(verifier.verify(signature));
  }

  private static class EncodedPublicKey implements PublicKey {
    private final byte[] encoded;

    EncodedPublicKey(byte[] encoded) {
      this.encoded = encoded;
    }

    @Override
    public String getAlgorithm() {
      return "ML-DSA";
    }

    @Override
    public String getFormat() {
      return "X.509";
    }

    @Override
    public byte[] getEncoded() {
      return encoded;
    }
  }
}
