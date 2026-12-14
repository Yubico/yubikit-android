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

import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertSame;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doCallRealMethod;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.yubico.yubikit.core.Version;
import com.yubico.yubikit.core.smartcard.ApduException;
import com.yubico.yubikit.core.smartcard.SW;
import com.yubico.yubikit.core.util.Result;
import com.yubico.yubikit.piv.PivSession;
import com.yubico.yubikit.piv.Slot;
import java.security.KeyStore;
import java.security.cert.X509Certificate;
import org.junit.Test;

public class PivKeyStoreSpiTest {
  private static final String ALIAS = Slot.AUTHENTICATION.getStringAlias();

  private static PivSession session(int major, int minor, int micro) {
    PivSession session = mock(PivSession.class);
    when(session.getVersion()).thenReturn(new Version(major, minor, micro));
    doCallRealMethod().when(session).supports(any());
    return session;
  }

  private static PivKeyStoreSpi keyStore(PivSession session) {
    return new PivKeyStoreSpi(callback -> callback.invoke(Result.success(session)));
  }

  @Test
  public void deleteEntryDeletesKeyWhereSupported() throws Exception {
    PivSession session = session(5, 7, 0);
    keyStore(session).engineDeleteEntry(ALIAS);
    verify(session).deleteKey(Slot.AUTHENTICATION);
    verify(session).deleteCertificate(Slot.AUTHENTICATION);

    // Empty slot
    PivSession empty = session(5, 7, 0);
    doThrow(new ApduException(new byte[0], SW.REFERENCED_DATA_NOT_FOUND))
        .when(empty)
        .deleteKey(Slot.AUTHENTICATION);
    keyStore(empty).engineDeleteEntry(ALIAS);
    verify(empty).deleteCertificate(Slot.AUTHENTICATION);

    // No command to delete a key before 5.7
    PivSession older = session(5, 4, 3);
    keyStore(older).engineDeleteEntry(ALIAS);
    verify(older, never()).deleteKey(any());
    verify(older).deleteCertificate(Slot.AUTHENTICATION);
  }

  @Test
  public void deleteEntryKeepsAttestationKey() throws Exception {
    PivSession session = session(5, 7, 0);
    keyStore(session).engineDeleteEntry(Slot.ATTESTATION.getStringAlias());
    verify(session, never()).deleteKey(any());
    verify(session).deleteCertificate(Slot.ATTESTATION);
  }

  @Test
  public void getEntryOfCertificateWithoutKey() throws Exception {
    PivSession session = session(5, 7, 0);
    X509Certificate certificate = mock(X509Certificate.class);
    when(session.getCertificate(Slot.AUTHENTICATION)).thenReturn(certificate);
    when(session.getSlotMetadata(Slot.AUTHENTICATION))
        .thenThrow(new ApduException(new byte[0], SW.REFERENCED_DATA_NOT_FOUND));

    KeyStore.Entry entry = keyStore(session).engineGetEntry(ALIAS, null);
    assertSame(certificate, ((KeyStore.TrustedCertificateEntry) entry).getTrustedCertificate());
  }

  @Test
  public void getKeyOfEmptySlotIsNull() throws Exception {
    PivSession session = session(5, 7, 0);
    when(session.getSlotMetadata(Slot.AUTHENTICATION))
        .thenThrow(new ApduException(new byte[0], SW.REFERENCED_DATA_NOT_FOUND));
    assertNull(keyStore(session).engineGetKey(ALIAS, null));
  }
}
