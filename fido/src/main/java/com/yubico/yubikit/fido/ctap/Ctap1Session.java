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

package com.yubico.yubikit.fido.ctap;

import com.yubico.yubikit.core.Version;
import com.yubico.yubikit.core.application.ApplicationNotAvailableException;
import com.yubico.yubikit.core.application.BadResponseException;
import com.yubico.yubikit.core.application.CommandException;
import com.yubico.yubikit.core.application.CommandState;
import com.yubico.yubikit.core.fido.CtapException;
import com.yubico.yubikit.core.fido.FidoConnection;
import com.yubico.yubikit.core.fido.FidoProtocol;
import com.yubico.yubikit.core.keys.EllipticCurveValues;
import com.yubico.yubikit.core.keys.PublicKeyValues;
import com.yubico.yubikit.core.smartcard.Apdu;
import com.yubico.yubikit.core.smartcard.ApduException;
import com.yubico.yubikit.core.smartcard.AppId;
import com.yubico.yubikit.core.smartcard.SW;
import com.yubico.yubikit.core.smartcard.SmartCardConnection;
import com.yubico.yubikit.core.smartcard.SmartCardProtocol;
import com.yubico.yubikit.core.smartcard.scp.ScpKeyParams;
import com.yubico.yubikit.fido.webauthn.AttestationObject;
import com.yubico.yubikit.fido.webauthn.AttestedCredentialData;
import com.yubico.yubikit.fido.webauthn.AuthenticatorData;
import java.io.ByteArrayInputStream;
import java.io.Closeable;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.InvalidKeyException;
import java.security.NoSuchAlgorithmException;
import java.security.PublicKey;
import java.security.Signature;
import java.security.SignatureException;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.spec.InvalidKeySpecException;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.Locale;
import java.util.Map;
import org.jspecify.annotations.Nullable;
import org.slf4j.LoggerFactory;

/**
 * Implementation of the CTAP1 (U2F) specification.
 *
 * <p>This class provides methods for U2F registration and authentication operations using the
 * legacy CTAP1 protocol, also known as FIDO U2F.
 *
 * <p>Instances are not thread-safe. Use an instance from one thread at a time, such as the thread
 * running a {@link com.yubico.yubikit.core.YubiKeyDevice#requestConnection} callback, or serialize
 * access to it externally.
 *
 * @see <a
 *     href="https://fidoalliance.org/specs/fido-u2f-v1.2-ps-20170411/fido-u2f-raw-message-formats-v1.2-ps-20170411.html">FIDO
 *     U2F Raw Message Formats</a>
 * @see <a
 *     href="https://fidoalliance.org/specs/fido-u2f-v1.2-ps-20170411/fido-u2f-nfc-protocol-v1.2-ps-20170411.html">FIDO
 *     NFC Protocol Specification v1.0</a>
 * @see <a
 *     href="https://fidoalliance.org/specs/fido-u2f-v1.2-ps-20170411/fido-u2f-hid-protocol-v1.2-ps-20170411.html">FIDO
 *     U2F HID Protocol Specification</a>
 */
public class Ctap1Session extends CtapSession {
  static final byte INS_REGISTER = 0x01;
  static final byte INS_AUTHENTICATE = 0x02;
  static final byte INS_VERSION = 0x03;

  static final byte P1_CHECK_ONLY = 0x07;
  static final byte P1_ENFORCE_USER_PRESENCE = 0x03;
  static final org.slf4j.Logger logger = LoggerFactory.getLogger(Ctap1Session.class);

  private final Backend<?> backend;
  private final Version version;

  public Ctap1Session(SmartCardConnection connection) throws IOException, CommandException {
    this(connection, null);
  }

  /**
   * Creates a new CTAP1 session from a SmartCard connection.
   *
   * @param connection a SmartCard/NFC connection
   * @throws IOException if communication with the device fails
   * @throws ApplicationNotAvailableException if the FIDO application is not available
   */
  public Ctap1Session(SmartCardConnection connection, @Nullable ScpKeyParams scpKeyParams)
      throws IOException, CommandException {
    this(new SmartCardProtocol(connection), scpKeyParams);
  }

  Ctap1Session(SmartCardProtocol protocol, @Nullable ScpKeyParams scpKeyParams)
      throws IOException, CommandException {

    // CTAP1 doesn't have version information accessible via NFC
    this.version = new Version(0, 0, 0);
    this.backend = getSmartCardProtocolBackend(protocol, scpKeyParams);
    logger.debug("Ctap1Session initialized for SmartCard connection");
  }

  /**
   * Creates a new CTAP1 session from a FIDO connection.
   *
   * @param connection a FIDO HID connection
   * @throws IOException if communication with the device fails
   */
  public Ctap1Session(FidoConnection connection) throws IOException, CommandException {
    this(new FidoProtocol(connection));
  }

  Ctap1Session(FidoProtocol protocol) {
    this(protocol.getVersion(), new FidoBackend(protocol));
  }

  Ctap1Session(Version version, Backend<?> backend) {
    this.version = version;
    this.backend = backend;
  }

  @Override
  public void close() throws IOException {
    backend.close();
  }

  /**
   * Gets the version of the YubiKey firmware.
   *
   * <p>For USB connections, this returns the version from the HID device. For NFC connections,
   * version information is not available and returns 0.0.0.
   *
   * @return the YubiKey firmware version
   */
  @Override
  public Version getVersion() {
    return version;
  }

  /**
   * Gets the U2F version implemented by the authenticator. The only version specified is "U2F_V2".
   *
   * @return a U2F version string
   * @throws IOException if communication fails
   * @throws ApduException if the command returns an error status
   */
  public String getU2fVersion() throws IOException, ApduException, CtapException {
    byte[] response = backend.sendApdu(INS_VERSION, (byte) 0, new byte[0], null);
    return new String(response, StandardCharsets.UTF_8);
  }

  /**
   * Registers a new U2F credential.
   *
   * @param clientParam SHA256 hash of the ClientData used for the request
   * @param appParam SHA256 hash of the app ID used for the request
   * @return the registration response from the authenticator
   * @throws IOException if communication fails, or the response is malformed (caused by a {@link
   *     BadResponseException})
   * @throws ApduException if the command returns an error status
   * @see <a
   *     href="https://fidoalliance.org/specs/fido-u2f-v1.2-ps-20170411/fido-u2f-raw-message-formats-v1.2-ps-20170411.html#registration-messages">Registration
   *     Messages</a>
   */
  public RegistrationData register(byte[] clientParam, byte[] appParam)
      throws IOException, ApduException, CtapException {

    if (clientParam.length != 32) {
      throw new IllegalArgumentException("clientParam must be 32 bytes");
    }
    if (appParam.length != 32) {
      throw new IllegalArgumentException("appParam must be 32 bytes");
    }

    ByteBuffer buffer =
        ByteBuffer.allocate(clientParam.length + appParam.length).put(clientParam).put(appParam);

    byte[] response = backend.sendApdu(INS_REGISTER, (byte) 0, buffer.array(), null);
    try {
      return new RegistrationData(response);
    } catch (IllegalArgumentException e) {
      // Wrapped in IOException to keep the signature, as SmartCardProtocol does
      throw new IOException(new BadResponseException("Malformed registration response", e));
    }
  }

  /**
   * Authenticates a previously registered credential.
   *
   * @param clientParam SHA256 hash of the ClientData used for the request
   * @param appParam SHA256 hash of the app ID used for the request
   * @param keyHandle the binary key handle of the credential, at most 255 bytes
   * @param checkOnly true to send a "check-only" request to determine if a key handle is known
   * @return the authentication response from the authenticator
   * @throws IOException if communication fails
   * @throws ApduException if the command returns an error status
   * @see <a
   *     href="https://fidoalliance.org/specs/fido-u2f-v1.2-ps-20170411/fido-u2f-raw-message-formats-v1.2-ps-20170411.html#authentication-messages">Authentication
   *     Messages</a>
   */
  public SignatureData authenticate(
      byte[] clientParam, byte[] appParam, byte[] keyHandle, boolean checkOnly)
      throws IOException, ApduException, CtapException {
    if (clientParam.length != 32) {
      throw new IllegalArgumentException("clientParam must be 32 bytes");
    }
    if (appParam.length != 32) {
      throw new IllegalArgumentException("appParam must be 32 bytes");
    }
    if (keyHandle.length > 255) {
      throw new IllegalArgumentException("keyHandle must be at most 255 bytes");
    }

    ByteBuffer buffer =
        ByteBuffer.allocate(clientParam.length + appParam.length + 1 + keyHandle.length)
            .put(clientParam)
            .put(appParam)
            .put((byte) keyHandle.length)
            .put(keyHandle);
    byte p1 = checkOnly ? P1_CHECK_ONLY : P1_ENFORCE_USER_PRESENCE;
    byte[] response = backend.sendApdu(INS_AUTHENTICATE, p1, buffer.array(), null);
    return new SignatureData(response);
  }

  abstract static class Backend<T extends Closeable> implements Closeable {
    protected final T delegate;

    protected Backend(T delegate) {
      this.delegate = delegate;
    }

    abstract byte[] sendApdu(byte ins, byte p1, byte[] data, @Nullable CommandState state)
        throws IOException, ApduException, CtapException;

    @Override
    public void close() throws IOException {
      delegate.close();
    }
  }

  static class SmartCardBackend extends Backend<SmartCardProtocol> {
    protected SmartCardBackend(SmartCardProtocol delegate) {
      super(delegate);
    }

    @Override
    public byte[] sendApdu(byte ins, byte p1, byte[] data, @Nullable CommandState state)
        throws IOException, ApduException {
      return delegate.sendAndReceive(new Apdu(0x00, ins, p1, 0x00, data));
    }
  }

  static class FidoBackend extends Backend<FidoProtocol> {
    static final byte CLA = 0x00;
    static final byte CTAPHID_MSG = (byte) 0x83;

    protected FidoBackend(FidoProtocol delegate) {
      super(delegate);
    }

    @Override
    public byte[] sendApdu(byte ins, byte p1, byte[] data, @Nullable CommandState state)
        throws IOException, ApduException {
      ByteBuffer buffer =
          ByteBuffer.allocate(9 + data.length)
              .put(CLA)
              .put(ins)
              .put(p1)
              .put((byte) 0)
              .put((byte) 0) // Extended length Lc high byte
              .putShort((short) data.length)
              .put(data)
              .put((byte) 0) // Le high
              .put((byte) 0); // Le low (256 bytes expected)

      byte[] response = delegate.sendAndReceive(CTAPHID_MSG, buffer.array(), null);

      // Check status word (last 2 bytes)
      if (response.length < 2) {
        throw new IOException("Response too short");
      }

      short sw =
          (short)
              (((response[response.length - 2] & 0xFF) << 8)
                  | (response[response.length - 1] & 0xFF));
      byte[] responseData = new byte[response.length - 2];
      System.arraycopy(response, 0, responseData, 0, responseData.length);

      if (sw != SW.OK) {
        throw new ApduException(responseData, sw);
      }

      return responseData;
    }
  }

  private static Backend<SmartCardProtocol> getSmartCardProtocolBackend(
      SmartCardProtocol protocol, @Nullable ScpKeyParams scpKeyParams)
      throws IOException, ApplicationNotAvailableException {

    protocol.select(AppId.FIDO);
    protocol.configure(new Version(4, 0, 0));
    if (scpKeyParams != null) {
      try {
        protocol.initScp(scpKeyParams);
      } catch (BadResponseException | ApduException e) {
        throw new IllegalStateException(e);
      }
    }
    return new SmartCardBackend(protocol);
  }

  /**
   * Binary response data for a CTAP1 (U2F) registration.
   *
   * <p>This class parses and provides access to the components of a U2F registration response,
   * including the credential public key, key handle, attestation certificate, and signature.
   */
  public static class RegistrationData {
    static final byte RESERVED_BYTE = 0x05;
    private static final int PUBLIC_KEY_LENGTH = 65;
    private static final byte CERTIFICATE_TAG = 0x30;

    private final byte[] data;
    private final byte[] publicKey;
    private final byte[] keyHandle;
    private final byte[] certificate;
    private final byte[] signature;

    /**
     * Parses a RegistrationData from raw bytes.
     *
     * @param data the binary response data from the authenticator
     * @throws IllegalArgumentException if the data is malformed
     */
    public RegistrationData(byte[] data) {
      this.data = Arrays.copyOf(data, data.length);

      ByteBuffer reader = ByteBuffer.wrap(data);

      // Check reserved byte
      if (read(reader, 1, "reserved byte")[0] != RESERVED_BYTE) {
        throw new IllegalArgumentException("Reserved byte != 0x05");
      }

      // Read public key (65 bytes: 0x04 + 32-byte X + 32-byte Y for P-256)
      publicKey = read(reader, PUBLIC_KEY_LENGTH, "public key");

      // Read key handle length and key handle
      int keyHandleLength = read(reader, 1, "key handle length")[0] & 0xFF;
      keyHandle = read(reader, keyHandleLength, "key handle");

      // Parse certificate
      certificate = parseCertificate(reader);

      // Remaining bytes are the signature
      if (!reader.hasRemaining()) {
        throw new IllegalArgumentException("Missing attestation signature");
      }
      signature = new byte[reader.remaining()];
      reader.get(signature);
    }

    /**
     * Reads a field of a fixed length from the buffer.
     *
     * @throws IllegalArgumentException if fewer than {@code length} bytes remain
     */
    private static byte[] read(ByteBuffer reader, int length, String field) {
      if (reader.remaining() < length) {
        throw new IllegalArgumentException(
            String.format(
                Locale.ROOT,
                "Truncated %s: %d bytes needed, %d remaining",
                field,
                length,
                reader.remaining()));
      }
      byte[] value = new byte[length];
      reader.get(value);
      return value;
    }

    /**
     * Reads the X.509 certificate from the buffer. Its DER header gives its length; the bytes after
     * it are the signature.
     *
     * @param reader the buffer to read from
     * @return the DER-encoded certificate bytes
     * @throws IllegalArgumentException if the certificate is missing, empty or truncated
     * @see <a
     *     href="https://fidoalliance.org/specs/fido-u2f-v1.2-ps-20170411/fido-u2f-raw-message-formats-v1.2-ps-20170411.html#registration-response-message-success">Registration
     *     Response Message: Success</a>
     */
    private static byte[] parseCertificate(ByteBuffer reader) {
      int start = reader.position();
      if (read(reader, 1, "certificate tag")[0] != CERTIFICATE_TAG) {
        throw new IllegalArgumentException("Attestation certificate is not a DER SEQUENCE");
      }
      int length = read(reader, 1, "certificate length")[0] & 0xFF;
      if (length > 0x80 && length <= 0x84) {
        byte[] lengthBytes = read(reader, length - 0x80, "certificate length");
        length = 0;
        for (byte b : lengthBytes) {
          length = (length << 8) | (b & 0xFF);
        }
      } else if (length >= 0x80) {
        throw new IllegalArgumentException("Unsupported attestation certificate length");
      }
      if (length <= 0) {
        throw new IllegalArgumentException("Empty attestation certificate");
      }
      read(reader, length, "certificate");
      int end = reader.position();
      reader.position(start);
      return read(reader, end - start, "certificate");
    }

    /**
     * Gets the raw binary data.
     *
     * @return the complete registration data bytes
     */
    public byte[] getData() {
      return Arrays.copyOf(data, data.length);
    }

    /**
     * Gets the credential public key in uncompressed format (0x04 + X + Y).
     *
     * @return the 65-byte public key
     */
    public byte[] getPublicKey() {
      return Arrays.copyOf(publicKey, publicKey.length);
    }

    /**
     * Gets the credential key handle.
     *
     * @return the key handle bytes
     */
    public byte[] getKeyHandle() {
      return Arrays.copyOf(keyHandle, keyHandle.length);
    }

    /**
     * Gets the attestation certificate in DER format.
     *
     * @return the DER-encoded X.509 certificate
     */
    public byte[] getCertificate() {
      return Arrays.copyOf(certificate, certificate.length);
    }

    /**
     * Gets the attestation signature.
     *
     * @return the signature bytes
     */
    public byte[] getSignature() {
      return Arrays.copyOf(signature, signature.length);
    }

    /**
     * Parses the attestation certificate as an X509Certificate object.
     *
     * @return the parsed certificate
     * @throws CertificateException if the certificate cannot be parsed
     */
    public X509Certificate parseCertificate() throws CertificateException {
      CertificateFactory factory = CertificateFactory.getInstance("X.509");
      return (X509Certificate) factory.generateCertificate(new ByteArrayInputStream(certificate));
    }

    /**
     * Parses the public key as a PublicKey object.
     *
     * @return the parsed public key
     * @throws NoSuchAlgorithmException if EC algorithm is not available
     * @throws InvalidKeySpecException if the key data is invalid
     */
    public PublicKey parsePublicKey() throws NoSuchAlgorithmException, InvalidKeySpecException {
      return PublicKeyValues.Ec.fromEncodedPoint(EllipticCurveValues.SECP256R1, publicKey)
          .toPublicKey();
    }

    /**
     * Verifies the attestation signature.
     *
     * <p>This verifies that the signature was created by the private key corresponding to the
     * certificate's public key, over the correct registration data.
     *
     * @param appParam the SHA256 hash of the app ID
     * @param clientParam the SHA256 hash of the ClientData
     * @throws SignatureException if the signature is invalid
     * @throws CertificateException if the certificate cannot be parsed
     * @throws NoSuchAlgorithmException if required algorithms are not available
     * @throws InvalidKeyException if the certificate's public key is invalid
     */
    public void verify(byte[] appParam, byte[] clientParam)
        throws SignatureException,
            CertificateException,
            NoSuchAlgorithmException,
            InvalidKeyException {
      // Reconstruct the signed data
      // Format: 0x00 || appParam || clientParam || keyHandle || publicKey
      ByteBuffer signedData =
          ByteBuffer.allocate(
                  1 + appParam.length + clientParam.length + keyHandle.length + publicKey.length)
              .put((byte) 0x00)
              .put(appParam)
              .put(clientParam)
              .put(keyHandle)
              .put(publicKey);

      // Parse certificate and verify signature
      X509Certificate cert = parseCertificate();
      Signature sig = Signature.getInstance("SHA256withECDSA");
      sig.initVerify(cert.getPublicKey());
      sig.update(signedData.array());

      if (!sig.verify(signature)) {
        throw new SignatureException("Invalid attestation signature");
      }
    }

    /**
     * Create an AttestationObject from CTAP1 registration data (U2F). Equivalent to Python's
     * AttestationObject.from_ctap1.
     */
    public AttestationObject getAttestation(byte[] appParam) {
      // Flags: UP (0x01) | AT (0x40)
      byte flags = (byte) (0x01 | 0x40);
      int signCount = 0;
      // AAGUID is all zeros for U2F
      byte[] aaguid = new byte[16];
      // Credential ID is the key handle
      byte[] credentialId = getKeyHandle();
      // Convert U2F public key to COSE
      byte[] u2fPublicKey = getPublicKey();
      Map<Integer, Object> coseKey = new HashMap<>();
      coseKey.put(1, 2); // kty: EC2
      coseKey.put(3, -7); // alg: ES256
      coseKey.put(-1, 1); // crv: P-256
      coseKey.put(-2, Arrays.copyOfRange(u2fPublicKey, 1, 33));
      coseKey.put(-3, Arrays.copyOfRange(u2fPublicKey, 33, 65));
      // Build AttestedCredentialData
      AttestedCredentialData credentialData =
          new AttestedCredentialData(aaguid, credentialId, coseKey);
      byte[] credentialDataBytes = credentialData.getBytes();

      // Build AuthenticatorData
      // NB: rewind() doesn't return a ByteBuffer before Java 9.
      AuthenticatorData authData =
          AuthenticatorData.parseFrom(
              ByteBuffer.wrap(
                  ByteBuffer.allocate(32 + 1 + 4 + credentialDataBytes.length)
                      .put(appParam)
                      .put(flags)
                      .putInt(signCount)
                      .put(credentialDataBytes)
                      .array()));

      // Build attestation statement
      Map<String, Object> attStmt = new HashMap<>();
      attStmt.put("x5c", Collections.singletonList(getCertificate()));
      attStmt.put("sig", getSignature());
      // Return the attestation object
      return new AttestationObject("fido-u2f", authData, attStmt, null, null, null);
    }
  }

  /**
   * Binary response data for a CTAP1 (U2F) authentication.
   *
   * <p>This class parses and provides access to the components of a U2F authentication response,
   * including the user presence byte, signature counter, and cryptographic signature.
   */
  public static class SignatureData {
    private final byte[] data;
    private final byte userPresence;
    private final int counter;
    private final byte[] signature;

    /**
     * Parses a SignatureData from raw bytes.
     *
     * @param data the binary response data from the authenticator
     * @throws IllegalArgumentException if the data is malformed
     */
    public SignatureData(byte[] data) {
      if (data.length < 5) {
        throw new IllegalArgumentException("SignatureData too short");
      }

      this.data = Arrays.copyOf(data, data.length);

      ByteBuffer reader = ByteBuffer.wrap(data);

      // Read user presence byte
      userPresence = reader.get();

      // Read counter (4 bytes, big-endian)
      counter = reader.getInt();

      // Remaining bytes are the signature
      signature = new byte[reader.remaining()];
      reader.get(signature);
    }

    /**
     * Gets the raw binary data.
     *
     * @return the complete signature data bytes
     */
    public byte[] getData() {
      return Arrays.copyOf(data, data.length);
    }

    /**
     * Gets the user presence byte.
     *
     * <p>Bit 0 indicates user presence (1 = present, 0 = not present). Other bits are reserved for
     * future use (RFU).
     *
     * @return the user presence byte
     */
    public byte getUserPresence() {
      return userPresence;
    }

    /**
     * Checks if the user presence flag is set.
     *
     * @return true if the user was present during authentication
     */
    public boolean isUserPresent() {
      return (userPresence & 0x01) != 0;
    }

    /**
     * Gets the signature counter value.
     *
     * <p>This counter is incremented by the authenticator each time it performs an authentication
     * operation. It can be used to detect cloned authenticators.
     *
     * @return the signature counter
     */
    public int getCounter() {
      return counter;
    }

    /**
     * Gets the cryptographic signature.
     *
     * @return the signature bytes in DER format
     */
    public byte[] getSignature() {
      return Arrays.copyOf(signature, signature.length);
    }

    /**
     * Verifies the authentication signature.
     *
     * <p>This verifies that the signature was created by the private key corresponding to the given
     * public key, over the correct authentication data.
     *
     * @param appParam the SHA256 hash of the app ID
     * @param clientParam the SHA256 hash of the ClientData
     * @param publicKey the credential public key to verify against
     * @throws SignatureException if the signature is invalid
     * @throws NoSuchAlgorithmException if required algorithms are not available
     * @throws InvalidKeyException if the public key is invalid
     */
    public void verify(byte[] appParam, byte[] clientParam, PublicKey publicKey)
        throws SignatureException, NoSuchAlgorithmException, InvalidKeyException {
      // Reconstruct the signed data
      // Format: appParam || userPresence || counter || clientParam
      ByteBuffer signedData =
          ByteBuffer.allocate(appParam.length + 1 + 4 + clientParam.length)
              .put(appParam)
              .put(userPresence)
              .putInt(counter)
              .put(clientParam);

      // Verify signature
      Signature sig = Signature.getInstance("SHA256withECDSA");
      sig.initVerify(publicKey);
      sig.update(signedData.array());

      if (!sig.verify(signature)) {
        throw new SignatureException("Invalid authentication signature");
      }
    }

    /**
     * Verifies the authentication signature using a raw P-256 public key.
     *
     * <p>This is a convenience method that accepts the raw 65-byte public key format (0x04 +
     * 32-byte X + 32-byte Y) as returned by {@link RegistrationData#getPublicKey()}.
     *
     * @param appParam the SHA256 hash of the app ID
     * @param clientParam the SHA256 hash of the ClientData
     * @param rawPublicKey the raw 65-byte P-256 public key
     * @throws SignatureException if the signature is invalid
     * @throws NoSuchAlgorithmException if required algorithms are not available
     * @throws InvalidKeyException if the public key is invalid
     * @throws IllegalArgumentException if the public key format is invalid
     */
    public void verify(byte[] appParam, byte[] clientParam, byte[] rawPublicKey)
        throws SignatureException, NoSuchAlgorithmException, InvalidKeyException {
      if (rawPublicKey.length != 65 || rawPublicKey[0] != 0x04) {
        throw new IllegalArgumentException("Invalid public key format");
      }
      try {
        PublicKey publicKey =
            PublicKeyValues.Ec.fromEncodedPoint(EllipticCurveValues.SECP256R1, rawPublicKey)
                .toPublicKey();
        verify(appParam, clientParam, publicKey);
      } catch (InvalidKeySpecException e) {
        throw new InvalidKeyException("Failed to parse public key", e);
      }
    }
  }
}
