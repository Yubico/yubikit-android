/*
 * Copyright (C) 2019-2026 Yubico.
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

package com.yubico.yubikit.piv;

import static com.yubico.yubikit.core.application.SessionVersionOverride.overrideOf;
import static com.yubico.yubikit.core.util.ByteUtils.intToLength;

import com.yubico.yubikit.core.Version;
import com.yubico.yubikit.core.application.ApplicationNotAvailableException;
import com.yubico.yubikit.core.application.ApplicationSession;
import com.yubico.yubikit.core.application.BadResponseException;
import com.yubico.yubikit.core.application.Feature;
import com.yubico.yubikit.core.application.InvalidPinException;
import com.yubico.yubikit.core.keys.EllipticCurveValues;
import com.yubico.yubikit.core.keys.PrivateKeyValues;
import com.yubico.yubikit.core.keys.PublicKeyValues;
import com.yubico.yubikit.core.smartcard.Apdu;
import com.yubico.yubikit.core.smartcard.ApduException;
import com.yubico.yubikit.core.smartcard.AppId;
import com.yubico.yubikit.core.smartcard.SW;
import com.yubico.yubikit.core.smartcard.SmartCardConnection;
import com.yubico.yubikit.core.smartcard.SmartCardProtocol;
import com.yubico.yubikit.core.smartcard.scp.ScpKeyParams;
import com.yubico.yubikit.core.util.RandomUtils;
import com.yubico.yubikit.core.util.Tlv;
import com.yubico.yubikit.core.util.Tlvs;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.math.BigInteger;
import java.nio.BufferUnderflowException;
import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.StandardCharsets;
import java.security.InvalidKeyException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.cert.CertificateEncodingException;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import javax.crypto.BadPaddingException;
import javax.crypto.Cipher;
import javax.crypto.IllegalBlockSizeException;
import javax.crypto.NoSuchPaddingException;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import org.jspecify.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Personal Identity Verification (PIV) interface specified in NIST SP 800-73 document
 * "Cryptographic Algorithms and Key Sizes for PIV".
 *
 * <p>This enables you to perform RSA or ECC sign/decrypt operations using a private key stored on
 * the smart card, through common transports like PKCS#11.
 *
 * <p>Instances are not thread-safe. Use an instance from one thread at a time, such as the thread
 * running a {@link com.yubico.yubikit.core.YubiKeyDevice#requestConnection} callback, or serialize
 * access to it externally.
 */
public class PivSession extends ApplicationSession<PivSession> {
  // Features
  /** Support for the NIST P-348 elliptic curve. */
  public static final Feature<PivSession> FEATURE_P384 =
      new Feature.Versioned<>("Curve P384", 4, 0, 0);

  /** Support for custom PIN or Touch policy. */
  public static final Feature<PivSession> FEATURE_USAGE_POLICY =
      new Feature.Versioned<>("PIN/Touch Policy", 4, 0, 0);

  /** Support for the CACHED Touch policy. */
  public static final Feature<PivSession> FEATURE_TOUCH_CACHED =
      new Feature.Versioned<>("Cached Touch Policy", 4, 3, 0);

  /** Support for Attestation of generated keys. */
  public static final Feature<PivSession> FEATURE_ATTESTATION =
      new Feature.Versioned<>("Attestation", 4, 3, 0);

  /** Support for reading the YubiKey serial number. */
  public static final Feature<PivSession> FEATURE_SERIAL =
      new Feature.Versioned<>("Serial Number", 5, 0, 0);

  /** Support for getting PIN/PUK/Management key and private key metadata. */
  public static final Feature<PivSession> FEATURE_METADATA =
      new Feature.Versioned<>("Metadata", 5, 3, 0);

  /** Support for AES management keys. */
  public static final Feature<PivSession> FEATURE_AES_KEY =
      new Feature.Versioned<>("AES Management Key", 5, 4, 0);

  /** Support for generating RSA keys. */
  public static final Feature<PivSession> FEATURE_RSA_GENERATION =
      new Feature<PivSession>("RSA key generation") {
        @Override
        public boolean isSupportedBy(Version version) {
          return version.isLessThan(4, 2, 6) || version.isAtLeast(4, 3, 5);
        }
      };

  /** Support for moving and deleting keys. */
  public static final Feature<PivSession> FEATURE_MOVE_KEY =
      new Feature.Versioned<>("Move or delete keys", 5, 7, 0);

  /** Support for the curve 25519 keys. */
  public static final Feature<PivSession> FEATURE_CV25519 =
      new Feature.Versioned<>("Curve 25519", 5, 7, 0);

  /** Support for larger RSA key sizes. */
  public static final Feature<PivSession> FEATURE_RSA3072_RSA4096 =
      new Feature.Versioned<>("RSA3072 and RSA4096 keys", 5, 7, 0);

  // First firmware version which no longer supports RSA1024 keys or TDES management keys.
  private static final Version YK6 = new Version(6, 0, 0);

  /** Support for RSA1024 keys. Not available on newer devices. */
  public static final Feature<PivSession> FEATURE_RSA1024 = removedInYk6("RSA1024 keys");

  /** Support for TDES management keys. Not available on newer devices. */
  public static final Feature<PivSession> FEATURE_TDES_KEY = removedInYk6("TDES Management Key");

  private static Feature<PivSession> removedInYk6(String featureName) {
    return new Feature<PivSession>(featureName) {
      @Override
      public boolean isSupportedBy(Version version) {
        return version.isLessThan(YK6.major, YK6.minor, YK6.micro);
      }
    };
  }

  /** Support for ML-DSA (post-quantum) signature keys. */
  public static final Feature<PivSession> FEATURE_MLDSA =
      new Feature.Versioned<>("ML-DSA keys", YK6.major, YK6.minor, YK6.micro);

  /** Support for ML-KEM (post-quantum) key encapsulation keys. */
  public static final Feature<PivSession> FEATURE_MLKEM =
      new Feature.Versioned<>("ML-KEM keys", YK6.major, YK6.minor, YK6.micro);

  private static final int ML_DSA_MAX_CONTEXT_LENGTH = 255;
  private static final int ML_DSA_MU_LENGTH = 64;

  private static final int PIN_LEN = 8;
  private static final int TEMPORARY_PIN_LEN = 16;

  // Special slot for the Management Key
  private static final int SLOT_CARD_MANAGEMENT = 0x9b;

  // Special slot for bio metadata
  private static final int SLOT_OCC_AUTH = 0x96;

  // Instruction set
  static final byte INS_VERIFY = 0x20;
  static final byte INS_CHANGE_REFERENCE = 0x24;
  static final byte INS_RESET_RETRY = 0x2c;
  static final byte INS_GENERATE_ASYMMETRIC = 0x47;
  static final byte INS_AUTHENTICATE = (byte) 0x87;
  static final byte INS_GET_DATA = (byte) 0xcb;
  static final byte INS_PUT_DATA = (byte) 0xdb;
  static final byte INS_MOVE_KEY = (byte) 0xf6;
  static final byte INS_GET_METADATA = (byte) 0xf7;
  static final byte INS_GET_SERIAL = (byte) 0xf8;
  static final byte INS_ATTEST = (byte) 0xf9;
  static final byte INS_SET_PIN_RETRIES = (byte) 0xfa;
  static final byte INS_RESET = (byte) 0xfb;
  static final byte INS_GET_VERSION = (byte) 0xfd;
  static final byte INS_IMPORT_KEY = (byte) 0xfe;
  static final byte INS_SET_MGMKEY = (byte) 0xff;

  // Tags for parsing responses and preparing requests
  static final int TAG_AUTH_WITNESS = 0x80;
  static final int TAG_AUTH_CHALLENGE = 0x81;
  static final int TAG_AUTH_RESPONSE = 0x82;
  static final int TAG_AUTH_EXPONENTIATION = 0x85;
  static final int TAG_AUTH_KEM = 0x86;
  static final int TAG_AUTH_CONTEXT = 0x87;
  static final int TAG_AUTH_MU = 0x88;
  // Tags of the public key in the data returned from a YubiKey
  static final int TAG_PUBLIC_KEY_MLDSA = 0x87;
  static final int TAG_PUBLIC_KEY_MLKEM = 0x88;
  static final int TAG_GEN_ALGORITHM = 0x80;
  static final int TAG_OBJ_DATA = 0x53;
  static final int TAG_OBJ_ID = 0x5c;
  static final int TAG_CERTIFICATE = 0x70;
  static final int TAG_CERT_INFO = 0x71;
  static final int TAG_DYN_AUTH = 0x7c;
  static final int TAG_LRC = 0xfe;
  static final int TAG_PIN_POLICY = 0xaa;
  static final int TAG_TOUCH_POLICY = 0xab;

  // Metadata tags
  static final int TAG_METADATA_ALGO = 0x01;
  static final int TAG_METADATA_POLICY = 0x02;
  static final int TAG_METADATA_ORIGIN = 0x03;
  static final int TAG_METADATA_PUBLIC_KEY = 0x04;
  static final int TAG_METADATA_IS_DEFAULT = 0x05;
  static final int TAG_METADATA_RETRIES = 0x06;
  static final int TAG_METADATA_BIO_CONFIGURED = 0x07;
  static final int TAG_METADATA_TEMPORARY_PIN = 0x08;

  // Public keys hold one or two TLVs; the cap leaves room for TLVs added by later firmware
  private static final int MAX_PUBLIC_KEY_TLVS = 16;

  static final byte ORIGIN_GENERATED = 1;
  static final byte ORIGIN_IMPORTED = 2;

  static final int INDEX_PIN_POLICY = 0;
  static final int INDEX_TOUCH_POLICY = 1;
  static final int INDEX_RETRIES_TOTAL = 0;
  static final int INDEX_RETRIES_REMAINING = 1;

  static final byte PIN_P2 = (byte) 0x80;
  static final byte PUK_P2 = (byte) 0x81;

  private final SmartCardProtocol protocol;
  private final Version version;
  private int currentPinAttempts = 3; // Internal guess as to number of PIN retries.
  private int maxPinAttempts = 3; // Internal guess as to max number of PIN retries.
  private ManagementKeyType managementKeyType;

  private static final Logger logger = LoggerFactory.getLogger(PivSession.class);

  /**
   * Create new instance of {@link PivSession} and selects the application for use
   *
   * @param connection connection with YubiKey
   * @throws IOException in case of communication error
   * @throws ApduException in case of an error response from the YubiKey
   * @throws ApplicationNotAvailableException if the application is missing or disabled
   */
  public PivSession(SmartCardConnection connection)
      throws IOException, ApduException, ApplicationNotAvailableException {
    this(connection, null);
  }

  /**
   * Create new instance of {@link PivSession} and selects the application for use
   *
   * @param connection connection with YubiKey
   * @throws IOException in case of communication error
   * @throws ApduException in case of an error response from the YubiKey
   * @throws ApplicationNotAvailableException if the application is missing or disabled
   */
  public PivSession(SmartCardConnection connection, @Nullable ScpKeyParams scpKeyParams)
      throws IOException, ApduException, ApplicationNotAvailableException {
    this(new SmartCardProtocol(connection), scpKeyParams);
  }

  PivSession(SmartCardProtocol protocol, @Nullable ScpKeyParams scpKeyParams)
      throws IOException, ApduException, ApplicationNotAvailableException {
    this.protocol = protocol;
    protocol.select(AppId.PIV);
    if (scpKeyParams != null) {
      try {
        protocol.initScp(scpKeyParams);
      } catch (BadResponseException e) {
        throw new IllegalStateException(e);
      }
    }

    version =
        overrideOf(
            Version.fromBytes(protocol.sendAndReceive(new Apdu(0, INS_GET_VERSION, 0, 0, null))));
    protocol.configure(version);

    try {
      managementKeyType = getManagementKeyMetadata().getKeyType();
    } catch (UnsupportedOperationException unsupportedOperationException) {
      managementKeyType = ManagementKeyType.TDES;
    }
    logger.debug("PIV session initialized (version={})", version);
  }

  @Override
  public void close() throws IOException {
    protocol.close();
  }

  /**
   * Get the PIV application version from the YubiKey. For YubiKey 4 and later this will match the
   * YubiKey firmware version.
   *
   * @return application version
   */
  @Override
  public Version getVersion() {
    return version;
  }

  /**
   * Get the serial number from the YubiKey. NOTE: This requires the SERIAL_API_VISIBLE flag to be
   * set on one of the YubiOTP slots (it is set by default).
   *
   * <p>This functionality requires support for {@link #FEATURE_SERIAL}, available on YubiKey 5 or
   * later.
   *
   * @return The YubiKey's serial number
   * @throws IOException in case of connection error
   * @throws ApduException in case of an error response from the YubiKey
   */
  public int getSerialNumber() throws IOException, ApduException {
    require(FEATURE_SERIAL);
    return ByteBuffer.wrap(protocol.sendAndReceive(new Apdu(0, INS_GET_SERIAL, 0, 0, null)))
        .getInt();
  }

  /**
   * Resets the application to just-installed state.
   *
   * @throws IOException in case of connection error
   * @throws ApduException in case of an error response from the YubiKey
   */
  public void reset() throws IOException, ApduException {
    logger.debug("Preparing PIV reset");

    try {
      BioMetadata bioMetadata = getBioMetadata();
      if (bioMetadata.isConfigured()) {
        throw new IllegalArgumentException(
            "Cannot perform PIV reset when biometrics are configured");
      }
    } catch (UnsupportedOperationException e) {
      // ignored
    }

    blockPin();
    blockPuk();
    logger.debug("Sending reset");
    protocol.sendAndReceive(new Apdu(0, INS_RESET, 0, 0, null));
    currentPinAttempts = 3;
    maxPinAttempts = 3;

    // update management key type
    try {
      managementKeyType = getManagementKeyMetadata().getKeyType();
    } catch (UnsupportedOperationException unsupportedOperationException) {
      managementKeyType = ManagementKeyType.TDES;
    }

    logger.info("PIV application data reset performed");
  }

  /**
   * Authenticate with the Management Key.
   *
   * @param managementKey management key as byte array The default 3DES/AES192 management key (9B)
   *     is 010203040506070801020304050607080102030405060708.
   * @throws IOException in case of connection error
   * @throws ApduException in case of an error response from the YubiKey
   * @throws BadResponseException in case of incorrect YubiKey response
   */
  public void authenticate(byte[] managementKey)
      throws IOException, ApduException, BadResponseException {
    logger.debug("Authenticating with key type: {}", managementKeyType);
    if (managementKey.length != managementKeyType.keyLength) {
      throw new IllegalArgumentException(
          String.format("Management Key must be %d bytes", managementKeyType.keyLength));
    }
    // An empty witness is a request for a witness.
    byte[] request = new Tlv(TAG_DYN_AUTH, new Tlv(TAG_AUTH_WITNESS, null).getBytes()).getBytes();
    byte[] response =
        protocol.sendAndReceive(
            new Apdu(0, INS_AUTHENTICATE, managementKeyType.value, SLOT_CARD_MANAGEMENT, request));

    // Witness (tag '80') contains encrypted data (unrevealed fact).
    byte[] witness = Tlvs.unpackValue(TAG_AUTH_WITNESS, Tlvs.unpackValue(TAG_DYN_AUTH, response));
    SecretKey key = new SecretKeySpec(managementKey, managementKeyType.cipherName);
    try {
      Map<Integer, byte[]> dataTlvs = new LinkedHashMap<>();
      Cipher cipher = Cipher.getInstance(managementKeyType.cipherName + "/ECB/NoPadding");
      // This decrypted witness
      cipher.init(Cipher.DECRYPT_MODE, key);
      dataTlvs.put(TAG_AUTH_WITNESS, cipher.doFinal(witness));
      //  The challenge (tag '81') contains clear data (byte sequence),
      byte[] challenge = RandomUtils.getRandomBytes(managementKeyType.challengeLength);
      dataTlvs.put(TAG_AUTH_CHALLENGE, challenge);

      request = new Tlv(TAG_DYN_AUTH, Tlvs.encodeMap(dataTlvs)).getBytes();
      response =
          protocol.sendAndReceive(
              new Apdu(
                  0, INS_AUTHENTICATE, managementKeyType.value, SLOT_CARD_MANAGEMENT, request));

      // (tag '82') contains either the decrypted data from tag '80' or the encrypted data from tag
      // '81'.
      byte[] encryptedData =
          Tlvs.unpackValue(TAG_AUTH_RESPONSE, Tlvs.unpackValue(TAG_DYN_AUTH, response));
      cipher.init(Cipher.ENCRYPT_MODE, key);
      byte[] expectedData = cipher.doFinal(challenge);
      if (!MessageDigest.isEqual(encryptedData, expectedData)) {
        logger.trace("Authentication response mismatch");
        throw new BadResponseException("Calculated response for challenge is incorrect");
      }
    } catch (NoSuchAlgorithmException
        | InvalidKeyException
        | NoSuchPaddingException
        | BadPaddingException
        | IllegalBlockSizeException e) {
      // This should never happen
      throw new RuntimeException(e);
    }
  }

  /**
   * Performs a private key operation on the given payload. Any hashing and/or padding required
   * should already be done prior to calling this method.
   *
   * <p>More commonly, the JCA classes provided should be used instead of directly calling this.
   *
   * @param slot the slot containing the private key to use
   * @param keyType the type of the key stored in the slot
   * @param payload the data to operate on
   * @return the result of the operation
   * @throws IOException in case of connection error
   * @throws ApduException in case of an error response from the YubiKey
   * @throws BadResponseException in case of incorrect YubiKey response
   */
  public byte[] rawSignOrDecrypt(Slot slot, KeyType keyType, byte[] payload)
      throws IOException, ApduException, BadResponseException {
    if (keyType.params.algorithm == KeyType.Algorithm.MLKEM) {
      throw new IllegalArgumentException("ML-KEM keys are used through decapsulate");
    }
    int byteLength = keyType.params.bitLength / 8;
    byte[] padded;
    if (keyType == KeyType.ED25519
        || keyType == KeyType.X25519
        || keyType.params.algorithm == KeyType.Algorithm.MLDSA) {
      // The payload is used as-is, the card performs any hashing internally.
      padded = payload;
    } else if (payload.length > byteLength) {
      if (keyType.params.algorithm == KeyType.Algorithm.EC) {
        // Truncate
        padded = Arrays.copyOf(payload, byteLength);
      } else {
        throw new IllegalArgumentException("Payload too large for key");
      }
    } else if (payload.length < byteLength) {
      // Left pad, with no external dependencies!
      padded = new byte[byteLength];
      System.arraycopy(payload, 0, padded, padded.length - payload.length, payload.length);
    } else {
      padded = payload;
    }
    logger.debug("Decrypting data with key in slot {} of type {}", slot, keyType);
    return usePrivateKey(slot, keyType, TAG_AUTH_CHALLENGE, padded);
  }

  /**
   * Signs a message with an ML-DSA key, using a context string (FIPS 204). An empty context is the
   * same as {@link #rawSignOrDecrypt}.
   *
   * <p>The message is signed as-is, any pre-hashing is up to the caller.
   *
   * @param slot the slot containing the private key to use
   * @param keyType the type of the key stored in the slot, which must be an ML-DSA key type
   * @param message the message to sign
   * @param context the context string, at most 255 bytes
   * @return the signature
   * @throws IOException in case of connection error
   * @throws ApduException in case of an error response from the YubiKey
   * @throws BadResponseException in case of incorrect YubiKey response
   */
  public byte[] rawSignWithContext(Slot slot, KeyType keyType, byte[] message, byte[] context)
      throws IOException, ApduException, BadResponseException {
    requireMlDsa(keyType);
    if (context.length > ML_DSA_MAX_CONTEXT_LENGTH) {
      throw new IllegalArgumentException(
          String.format(
              Locale.ROOT, "ML-DSA context must be at most %d bytes", ML_DSA_MAX_CONTEXT_LENGTH));
    }
    Map<Integer, byte[]> operands = new LinkedHashMap<>();
    if (context.length > 0) {
      operands.put(TAG_AUTH_CONTEXT, context);
    }
    operands.put(TAG_AUTH_CHALLENGE, message);
    logger.debug("Signing data with context using key in slot {} of type {}", slot, keyType);
    return usePrivateKey(slot, keyType, operands);
  }

  /**
   * Signs an externally computed ML-DSA message representative, μ (FIPS 204 "external μ"). The
   * signature verifies against the message and context that μ was computed from.
   *
   * @param slot the slot containing the private key to use
   * @param keyType the type of the key stored in the slot, which must be an ML-DSA key type
   * @param mu the message representative, 64 bytes
   * @return the signature
   * @throws IOException in case of connection error
   * @throws ApduException in case of an error response from the YubiKey
   * @throws BadResponseException in case of incorrect YubiKey response
   */
  public byte[] rawSignExternalMu(Slot slot, KeyType keyType, byte[] mu)
      throws IOException, ApduException, BadResponseException {
    requireMlDsa(keyType);
    if (mu.length != ML_DSA_MU_LENGTH) {
      throw new IllegalArgumentException(
          String.format(Locale.ROOT, "ML-DSA mu must be exactly %d bytes", ML_DSA_MU_LENGTH));
    }
    logger.debug("Signing external mu using key in slot {} of type {}", slot, keyType);
    return usePrivateKey(slot, keyType, TAG_AUTH_MU, mu);
  }

  /**
   * Performs ML-KEM decapsulation, recovering the shared secret from a ciphertext which was
   * encapsulated to the public key of the key in the slot.
   *
   * @param slot the slot containing the private ML-KEM key
   * @param keyType the type of the key stored in the slot, which must be an ML-KEM key type
   * @param ciphertext the ciphertext to decapsulate
   * @return the shared secret
   * @throws IOException in case of connection error
   * @throws ApduException in case of an error response from the YubiKey
   * @throws BadResponseException in case of incorrect YubiKey response
   */
  public byte[] decapsulate(Slot slot, KeyType keyType, byte[] ciphertext)
      throws IOException, ApduException, BadResponseException {
    if (keyType.params.algorithm != KeyType.Algorithm.MLKEM) {
      throw new IllegalArgumentException("Decapsulation is only supported for ML-KEM keys");
    }
    int expectedLength =
        ((KeyType.MlKemKeyParams) keyType.params).getParameterValues().getCiphertextLength();
    if (ciphertext.length != expectedLength) {
      throw new IllegalArgumentException(
          String.format(Locale.ROOT, "ML-KEM ciphertext must be %d bytes", expectedLength));
    }
    logger.debug("Decapsulating with key in slot {} of type {}", slot, keyType);
    return usePrivateKey(slot, keyType, TAG_AUTH_KEM, ciphertext);
  }

  private static void requireMlDsa(KeyType keyType) {
    if (keyType.params.algorithm != KeyType.Algorithm.MLDSA) {
      throw new IllegalArgumentException("Only supported for ML-DSA keys");
    }
  }

  /**
   * Perform an ECDH operation with a given public key to compute a shared secret.
   *
   * @param slot the slot containing the private EC key
   * @param peerPublicKeyValues the peer public key values for the operation
   * @return the shared secret, comprising the x-coordinate of the ECDH result point.
   * @throws IOException in case of connection error
   * @throws ApduException in case of an error response from the YubiKey
   * @throws BadResponseException in case of incorrect YubiKey response
   * @throws NoSuchAlgorithmException in case of unsupported PublicKey type
   */
  public byte[] calculateSecret(Slot slot, PublicKeyValues peerPublicKeyValues)
      throws IOException, ApduException, BadResponseException, NoSuchAlgorithmException {
    if (peerPublicKeyValues instanceof PublicKeyValues.Cv25519) {
      PublicKeyValues.Cv25519 publicKeyValues = (PublicKeyValues.Cv25519) peerPublicKeyValues;
      KeyType keyType;
      if (publicKeyValues.getCurveParams() == EllipticCurveValues.X25519) {
        keyType = KeyType.X25519;
      } else {
        throw new NoSuchAlgorithmException("Illegal public key");
      }
      logger.debug("Performing key agreement with key in slot {} of type {}", slot, keyType);
      return usePrivateKey(slot, keyType, TAG_AUTH_EXPONENTIATION, publicKeyValues.getBytes());
    } else if (peerPublicKeyValues instanceof PublicKeyValues.Ec) {
      PublicKeyValues.Ec publicKeyValues = (PublicKeyValues.Ec) peerPublicKeyValues;
      EllipticCurveValues ellipticCurveValues = publicKeyValues.getCurveParams();
      KeyType keyType =
          ellipticCurveValues.getBitLength() > 256 ? KeyType.ECCP384 : KeyType.ECCP256;
      logger.debug("Performing key agreement with key in slot {} of type {}", slot, keyType);
      return usePrivateKey(
          slot, keyType, TAG_AUTH_EXPONENTIATION, publicKeyValues.getEncodedPoint());
    } else {
      throw new NoSuchAlgorithmException("Illegal public key");
    }
  }

  private byte[] usePrivateKey(Slot slot, KeyType keyType, int tag, byte[] message)
      throws IOException, ApduException, BadResponseException {
    return usePrivateKey(slot, keyType, Collections.singletonMap(tag, message));
  }

  private byte[] usePrivateKey(Slot slot, KeyType keyType, Map<Integer, byte[]> operands)
      throws IOException, ApduException, BadResponseException {
    // using generic authentication for sign requests
    Map<Integer, byte[]> dataTlvs = new LinkedHashMap<>();
    dataTlvs.put(TAG_AUTH_RESPONSE, null);
    dataTlvs.putAll(operands);
    byte[] request = new Tlv(TAG_DYN_AUTH, Tlvs.encodeMap(dataTlvs)).getBytes();

    try {
      byte[] response =
          protocol.sendAndReceive(
              new Apdu(0, INS_AUTHENTICATE, keyType.value, slot.value, request));
      return Tlvs.unpackValue(TAG_AUTH_RESPONSE, Tlvs.unpackValue(TAG_DYN_AUTH, response));
    } catch (ApduException e) {
      if (SW.INCORRECT_PARAMETERS == e.getSw()) {
        // TODO: Replace with new CommandException subclass, wrapping e.
        throw new ApduException(
            e.getData(),
            e.getSw(),
            String.format(
                Locale.ROOT,
                "Make sure that %s key is generated on slot %02X",
                keyType.name(),
                slot.value));
      }
      throw e;
    }
  }

  /**
   * Change management key This method requires authentication {@link #authenticate}.
   *
   * <p>Thi setting requireTouch=true requires support for {@link #FEATURE_USAGE_POLICY}, available
   * on YubiKey 4 or later.
   *
   * <p>AES key types require {@link #FEATURE_AES_KEY}, available on YubiKey 5.4 or later. The TDES
   * key type requires {@link #FEATURE_TDES_KEY}, which newer devices do not support.
   *
   * @param managementKey new value of management key
   * @param requireTouch true to require touch for authentication
   * @throws IOException in case of connection error
   * @throws ApduException in case of an error response from the YubiKey
   */
  public void setManagementKey(
      ManagementKeyType keyType, byte[] managementKey, boolean requireTouch)
      throws IOException, ApduException {
    logger.debug("Setting management key of type: {}", keyType);
    if (keyType == ManagementKeyType.TDES) {
      require(FEATURE_TDES_KEY);
    } else {
      require(FEATURE_AES_KEY);
    }
    if (requireTouch) {
      require(FEATURE_USAGE_POLICY);
    }
    if (managementKey.length != keyType.keyLength) {
      throw new IllegalArgumentException(
          String.format("Management key must be %d bytes", keyType.keyLength));
    }

    ByteArrayOutputStream stream = new ByteArrayOutputStream();
    stream.write(keyType.value);
    stream.write(new Tlv(SLOT_CARD_MANAGEMENT, managementKey).getBytes());

    // NOTE: if p2=0xfe key requires touch
    // Require touch is only available on YubiKey 4 & 5.
    protocol.sendAndReceive(
        new Apdu(0, INS_SET_MGMKEY, 0xff, requireTouch ? 0xfe : 0xff, stream.toByteArray()));
    managementKeyType = keyType;
    logger.info("Management key set");
  }

  /**
   * Authenticate with pin 0 - PIN authentication blocked. Note: that 15 is the highest value that
   * will be returned even if remaining tries is higher.
   *
   * @param pin string with pin (UTF-8) The default PIN code is 123456.
   * @throws IOException in case of connection error
   * @throws ApduException in case of an error response from the YubiKey
   * @throws InvalidPinException in case if pin is invalid
   */
  public void verifyPin(char[] pin) throws IOException, ApduException, InvalidPinException {
    try {
      logger.debug("Verifying PIN");
      protocol.sendAndReceive(new Apdu(0, INS_VERIFY, 0, PIN_P2, pinBytes(pin)));
      currentPinAttempts = maxPinAttempts;
    } catch (ApduException e) {
      int retries = getRetriesFromCode(e.getSw());
      if (retries >= 0) {
        currentPinAttempts = retries;
        throw new InvalidPinException(retries);
      } else {
        // status code returned error, not number of retries
        throw e;
      }
    }
  }

  /**
   * Reads metadata specific to YubiKey Bio multi-protocol.
   *
   * @return metadata about a slot
   * @throws IOException in case of connection error, or if the response is malformed (caused by a
   *     {@link BadResponseException})
   * @throws ApduException in case of an error response from the YubiKey
   * @throws UnsupportedOperationException in case the metadata cannot be retrieved
   */
  public BioMetadata getBioMetadata() throws IOException, ApduException {
    logger.debug("Getting bio metadata");
    try {
      Map<Integer, byte[]> data =
          decodeMetadata(
              protocol.sendAndReceive(new Apdu(0, INS_GET_METADATA, 0, SLOT_OCC_AUTH, null)));
      byte[] retries = requireMetadata(data, TAG_METADATA_RETRIES, 1, "retries");
      // A missing flag reads as false, as in yubikit (Rust)
      return new BioMetadata(
          isFlagSet(data.get(TAG_METADATA_BIO_CONFIGURED)),
          retries[0],
          isFlagSet(data.get(TAG_METADATA_TEMPORARY_PIN)));
    } catch (ApduException apduException) {
      short sw = apduException.getSw();
      if (sw == SW.REFERENCED_DATA_NOT_FOUND || sw == SW.INVALID_INSTRUCTION) {
        throw new UnsupportedOperationException(
            "Biometric verification not supported by this YubiKey");
      }
      throw apduException;
    }
  }

  private static boolean isFlagSet(byte @Nullable [] value) {
    return value != null && value.length > 0 && value[0] == 1;
  }

  /** Decodes a GET METADATA response, reporting malformed TLVs as a bad response. */
  private static Map<Integer, byte[]> decodeMetadata(byte[] response) throws IOException {
    try {
      return Tlvs.decodeMap(response);
    } catch (BufferUnderflowException | IllegalArgumentException e) {
      throw badMetadata("Malformed metadata", e);
    }
  }

  /** Returns the value of a metadata tag, which must be present with at least minLength bytes. */
  private static byte[] requireMetadata(
      Map<Integer, byte[]> data, int tag, int minLength, String name) throws IOException {
    byte[] value = data.get(tag);
    if (value == null || value.length < minLength) {
      throw badMetadata("Metadata is missing the " + name, null);
    }
    return value;
  }

  private static IOException badMetadata(String message, @Nullable Exception cause) {
    // Wrapped in IOException to keep the signatures, as SmartCardProtocol does
    return new IOException(
        cause == null
            ? new BadResponseException(message)
            : new BadResponseException(message, cause));
  }

  /**
   * Authenticate with YubiKey Bio multi-protocol capabilities.
   *
   * <p>Before calling this method, clients must verify that the authenticator is bio-capable and
   * not blocked for bio matching.
   *
   * @param requestTemporaryPin after successful match generate a temporary PIN
   * @param checkOnly check verification state of biometrics, don't perform UV
   * @return temporary pin if requestTemporaryPin is true, otherwise null.
   * @throws IOException in case of connection error
   * @throws ApduException in case of an error response from the YubiKey
   * @throws InvalidPinException in case of unsuccessful match
   * @throws IllegalArgumentException in case of invalid key configuration
   * @throws UnsupportedOperationException in case bio specific verification is not supported
   */
  public byte @Nullable [] verifyUv(boolean requestTemporaryPin, boolean checkOnly)
      throws IOException, ApduException, com.yubico.yubikit.core.application.InvalidPinException {
    if (requestTemporaryPin && checkOnly) {
      throw new IllegalArgumentException(
          "Cannot request temporary pin when doing check-only verification");
    }

    try {
      final int TAG_GET_TEMPORARY_PIN = 0x02;
      final int TAG_VERIFY_UV = 0x03;
      byte[] data = null;
      if (!checkOnly) {
        if (requestTemporaryPin) {
          data = new Tlv(TAG_GET_TEMPORARY_PIN, null).getBytes();
        } else {
          data = new Tlv(TAG_VERIFY_UV, null).getBytes();
        }
      }

      byte[] response = protocol.sendAndReceive(new Apdu(0, INS_VERIFY, 0, SLOT_OCC_AUTH, data));
      return requestTemporaryPin ? response : null;
    } catch (ApduException e) {
      if (e.getSw() == SW.REFERENCED_DATA_NOT_FOUND) {
        throw new UnsupportedOperationException(
            "Biometric verification not supported by this YubiKey");
      }
      int retries = getRetriesFromCode(e.getSw());
      if (retries >= 0) {
        throw new InvalidPinException(
            retries, "Fingerprint mismatch, " + retries + " attempts remaining");
      } else {
        // status code returned error, not number of retries
        throw e;
      }
    }
  }

  /**
   * Authenticate YubiKey Bio multi-protocol with temporary PIN.
   *
   * <p>The PIN has to be generated by calling {@link #verifyUv(boolean, boolean)} and is valid only
   * for operations during this session and depending on slot {@link PinPolicy}.
   *
   * <p>Before calling this method, clients must verify that the authenticator is bio-capable and
   * not blocked for bio matching.
   *
   * @param pin temporary pin
   * @throws IOException in case of connection error
   * @throws ApduException in case of an error response from the YubiKey
   * @throws InvalidPinException in case of unsuccessful match
   * @throws IllegalArgumentException in case of invalid key configuration
   * @throws UnsupportedOperationException in case bio specific verification is not supported
   */
  public void verifyTemporaryPin(byte[] pin)
      throws IOException, ApduException, InvalidPinException {
    if (pin.length != TEMPORARY_PIN_LEN) {
      throw new IllegalArgumentException(
          "Temporary PIN must be exactly " + TEMPORARY_PIN_LEN + " bytes");
    }

    try {
      final int TAG_VERIFY_TEMPORARY_PIN = 0x01;
      protocol.sendAndReceive(
          new Apdu(
              0, INS_VERIFY, 0, SLOT_OCC_AUTH, new Tlv(TAG_VERIFY_TEMPORARY_PIN, pin).getBytes()));
    } catch (ApduException e) {
      if (e.getSw() == SW.REFERENCED_DATA_NOT_FOUND) {
        throw new UnsupportedOperationException(
            "Biometric verification not supported by this YubiKey");
      }
      int retries = getRetriesFromCode(e.getSw());
      if (retries >= 0) {
        throw new InvalidPinException(
            retries, "Invalid temporary PIN, " + retries + " attempts remaining");
      } else {
        // status code returned error, not number of retries
        throw e;
      }
    }
  }

  /**
   * Receive number of attempts left for PIN from YubiKey
   *
   * <p>NOTE: If this command is run in a session where the correct PIN has already been verified,
   * the correct value will not be retrievable, and the value returned may be incorrect if the
   * number of total attempts has been changed from the default.
   *
   * @return number of attempts left
   * @throws IOException in case of connection error
   * @throws ApduException in case of an error response from the YubiKey
   */
  public int getPinAttempts() throws IOException, ApduException {
    logger.debug("Getting PIN attempts");
    if (supports(FEATURE_METADATA)) {
      // If metadata is available, use that
      return getPinMetadata().getAttemptsRemaining();
    }
    try {
      // Null as data will not cause actual tries to decrement
      protocol.sendAndReceive(new Apdu(0, INS_VERIFY, 0, PIN_P2, null));
      // Already verified, no way to know true count
      logger.debug("Using cached value, may be incorrect");
      return currentPinAttempts;
    } catch (ApduException e) {
      int retries = getRetriesFromCode(e.getSw());
      if (retries >= 0) {
        currentPinAttempts = retries;
        logger.debug("Using value from empty verify");
        return retries;
      } else {
        // status code returned error, not number of retries
        throw e;
      }
    }
  }

  /**
   * Change PIN.
   *
   * @param oldPin old pin for verification
   * @param newPin new pin to set
   * @throws IOException in case of connection error
   * @throws ApduException in case of an error response from the YubiKey
   * @throws InvalidPinException in case if pin is invalid
   */
  public void changePin(char[] oldPin, char[] newPin)
      throws IOException, ApduException, InvalidPinException {
    logger.debug("Changing PIN");
    changeReference(INS_CHANGE_REFERENCE, PIN_P2, oldPin, newPin);
    logger.info("New PIN set");
  }

  /**
   * Change PUK.
   *
   * @param oldPuk old puk for verification
   * @param newPuk new puk to set
   * @throws IOException in case of connection error
   * @throws ApduException in case of an error response from the YubiKey
   * @throws InvalidPinException in case if puk is invalid
   */
  public void changePuk(char[] oldPuk, char[] newPuk)
      throws IOException, ApduException, InvalidPinException {
    logger.debug("Changing PUK");
    changeReference(INS_CHANGE_REFERENCE, PUK_P2, oldPuk, newPuk);
    logger.info("New PUK set");
  }

  /**
   * Reset a blocked PIN to a new value using the PUK.
   *
   * @param puk puk for verification The default PUK code is 12345678.
   * @param newPin new pin to set
   * @throws IOException in case of connection error
   * @throws ApduException in case of an error response from the YubiKey
   * @throws InvalidPinException in case if puk is invalid
   */
  public void unblockPin(char[] puk, char[] newPin)
      throws IOException, ApduException, InvalidPinException {
    logger.debug("Using PUK to set new PIN");
    changeReference(INS_RESET_RETRY, PIN_P2, puk, newPin);
    logger.info("New PIN set");
  }

  /**
   * Set the number of retries available for PIN and PUK entry.
   *
   * <p>This method requires authentication {@link #authenticate} and verification with pin {@link
   * #verifyPin(char[])}}.
   *
   * @param pinAttempts the number of attempts to allow for PIN entry before blocking the PIN
   * @param pukAttempts the number of attempts to allow for PUK entry before blocking the PUK
   * @throws IOException in case of connection error
   * @throws ApduException in case of an error response from the YubiKey
   */
  public void setPinAttempts(int pinAttempts, int pukAttempts) throws IOException, ApduException {
    logger.debug("Setting PIN/PUK attempts ({}, {})", pinAttempts, pukAttempts);
    protocol.sendAndReceive(new Apdu(0, INS_SET_PIN_RETRIES, pinAttempts, pukAttempts, null));
    maxPinAttempts = pinAttempts;
    currentPinAttempts = pinAttempts;
    logger.info("PIN/PUK attempts set");
  }

  /**
   * Reads metadata about the PIN, such as total number of retries, attempts left, and if the PIN
   * has been changed from the default value.
   *
   * <p>This functionality requires support for {@link #FEATURE_METADATA}, available on YubiKey 5.3
   * or later.
   *
   * @return metadata about the PIN
   * @throws IOException in case of connection error, or if the response is malformed (caused by a
   *     {@link BadResponseException})
   * @throws ApduException in case of an error response from the YubiKey
   */
  public PinMetadata getPinMetadata() throws IOException, ApduException {
    logger.debug("Getting PIN metadata");
    return getPinPukMetadata(PIN_P2);
  }

  /**
   * Reads metadata about the PUK, such as total number of retries, attempts left, and if the PUK
   * has been changed from the default value.
   *
   * <p>This functionality requires support for {@link #FEATURE_METADATA}, available on YubiKey 5.3
   * or later.
   *
   * @return metadata about the PUK
   * @throws IOException in case of connection error, or if the response is malformed (caused by a
   *     {@link BadResponseException})
   * @throws ApduException in case of an error response from the YubiKey
   */
  public PinMetadata getPukMetadata() throws IOException, ApduException {
    logger.debug("Getting PUK metadata");
    return getPinPukMetadata(PUK_P2);
  }

  private PinMetadata getPinPukMetadata(byte p2) throws IOException, ApduException {
    require(FEATURE_METADATA);
    Map<Integer, byte[]> data =
        decodeMetadata(protocol.sendAndReceive(new Apdu(0, INS_GET_METADATA, 0, p2, null)));
    byte[] retries = requireMetadata(data, TAG_METADATA_RETRIES, 2, "retries");
    return new PinMetadata(
        requireMetadata(data, TAG_METADATA_IS_DEFAULT, 1, "default flag")[0] != 0,
        retries[INDEX_RETRIES_TOTAL],
        retries[INDEX_RETRIES_REMAINING]);
  }

  /**
   * Reads metadata about the card management key.
   *
   * <p>This functionality requires support for {@link #FEATURE_METADATA}, available on YubiKey 5.3
   * or later.
   *
   * @return metadata about the card management key, such as the Touch policy and if the default
   *     value has been changed
   * @throws IOException in case of connection error, or if the response is malformed (caused by a
   *     {@link BadResponseException})
   * @throws ApduException in case of an error response from the YubiKey
   */
  public ManagementKeyMetadata getManagementKeyMetadata() throws IOException, ApduException {
    logger.debug("Getting management key metadata");
    require(FEATURE_METADATA);
    Map<Integer, byte[]> data =
        decodeMetadata(
            protocol.sendAndReceive(new Apdu(0, INS_GET_METADATA, 0, SLOT_CARD_MANAGEMENT, null)));
    boolean isDefault = requireMetadata(data, TAG_METADATA_IS_DEFAULT, 1, "default flag")[0] != 0;
    byte[] policy = requireMetadata(data, TAG_METADATA_POLICY, 2, "policy");
    try {
      return new ManagementKeyMetadata(
          data.containsKey(TAG_METADATA_ALGO)
              ? ManagementKeyType.fromValue(
                  requireMetadata(data, TAG_METADATA_ALGO, 1, "algorithm")[0])
              : ManagementKeyType.TDES,
          isDefault,
          TouchPolicy.fromValue(policy[INDEX_TOUCH_POLICY]));
    } catch (IllegalArgumentException e) {
      throw badMetadata("Unknown value in management key metadata", e);
    }
  }

  /** Get card management key type. */
  public ManagementKeyType getManagementKeyType() {
    return managementKeyType;
  }

  /**
   * Reads metadata about the private key stored in a slot.
   *
   * <p>This functionality requires support for {@link #FEATURE_METADATA}, available on YubiKey 5.3
   * or later.
   *
   * @param slot the slot to read metadata about
   * @return metadata about a slot
   * @throws IOException in case of connection error, or if the response is malformed (caused by a
   *     {@link BadResponseException})
   * @throws ApduException in case of an error response from the YubiKey
   */
  public SlotMetadata getSlotMetadata(Slot slot) throws IOException, ApduException {
    logger.debug("Getting metadata for slot {}", slot);
    require(FEATURE_METADATA);
    Map<Integer, byte[]> data =
        decodeMetadata(protocol.sendAndReceive(new Apdu(0, INS_GET_METADATA, 0, slot.value, null)));
    byte algorithm = requireMetadata(data, TAG_METADATA_ALGO, 1, "algorithm")[0];
    byte[] policy = requireMetadata(data, TAG_METADATA_POLICY, 2, "policy");
    boolean generated =
        requireMetadata(data, TAG_METADATA_ORIGIN, 1, "origin")[0] == ORIGIN_GENERATED;
    byte[] publicKey = requireMetadata(data, TAG_METADATA_PUBLIC_KEY, 1, "public key");
    SlotMetadata metadata;
    try {
      metadata =
          new SlotMetadata(
              KeyType.fromValue(algorithm),
              PinPolicy.fromValue(policy[INDEX_PIN_POLICY]),
              TouchPolicy.fromValue(policy[INDEX_TOUCH_POLICY]),
              generated,
              publicKey);
    } catch (IllegalArgumentException e) {
      throw badMetadata("Unknown value in slot metadata", e);
    }
    try {
      // Checked here, as in yubikit (Rust), so getPublicKeyValues() does not fail later
      parsePublicKeyFromDevice(metadata.getKeyType(), publicKey);
    } catch (IllegalArgumentException e) {
      throw badMetadata("Malformed public key in slot metadata", e);
    }
    return metadata;
  }

  /**
   * Reads the X.509 certificate stored in a slot.
   *
   * @param slot Key reference '9A', '9C', '9D', or '9E'. {@link Slot}.
   * @return certificate instance
   * @throws IOException in case of connection error
   * @throws ApduException in case of an error response from the YubiKey
   * @throws BadResponseException in case of incorrect YubiKey response or if a compressed
   *     certificate failed to decompress
   */
  public X509Certificate getCertificate(Slot slot)
      throws IOException, ApduException, BadResponseException {
    logger.debug("Reading certificate in slot {}", slot);
    byte[] objectData = getObject(slot.objectId);

    Map<Integer, byte[]> certData;
    try {
      certData = Tlvs.decodeMap(objectData);
    } catch (BufferUnderflowException | IllegalArgumentException e) {
      throw new BadResponseException("Malformed certificate data object", e);
    }
    byte[] certInfo = certData.get(TAG_CERT_INFO);
    byte[] cert = certData.get(TAG_CERTIFICATE);
    if (cert == null) {
      throw new BadResponseException("Certificate data object has no certificate");
    }

    boolean isCompressed = certInfo != null && certInfo.length > 0 && certInfo[0] != 0;
    if (isCompressed) {
      try {
        cert = CompressionUtils.decompressCertificate(cert);
      } catch (IOException e) {
        throw new BadResponseException("Failed to decompress certificate", e);
      }
    }

    try {
      return parseCertificate(cert);
    } catch (CertificateException e) {
      throw new BadResponseException("Failed to parse certificate: ", e);
    }
  }

  /**
   * Writes an X.509 certificate to a slot on the YubiKey. This method requires authentication
   * {@link #authenticate}.
   *
   * @param slot Key reference '9A', '9C', '9D', or '9E'. {@link Slot}.
   * @param certificate certificate to write
   * @param compress If true the certificate will be compressed before being stored on the YubiKey
   * @throws IOException in case of connection error
   * @throws ApduException in case of an error response from the YubiKey
   */
  // TODO: remove @SuppressWarnings once GzipUtils is made package-private
  @SuppressWarnings("deprecation")
  public void putCertificate(Slot slot, X509Certificate certificate, boolean compress)
      throws IOException, ApduException {
    byte[] certBytes;
    byte[] certInfo = {compress ? (byte) 0x01 : (byte) 0x00};
    logger.debug("Storing {}certificate in slot {}", compress ? "compressed " : "", slot);
    try {
      certBytes = certificate.getEncoded();
    } catch (CertificateEncodingException e) {
      throw new IllegalArgumentException("Failed to get encoded version of certificate", e);
    }

    if (compress) {
      certBytes = GzipUtils.compress(certBytes);
    }

    Map<Integer, byte[]> requestTlv = new LinkedHashMap<>();
    requestTlv.put(TAG_CERTIFICATE, certBytes);
    requestTlv.put(TAG_CERT_INFO, certInfo);
    requestTlv.put(TAG_LRC, null);
    putObject(slot.objectId, Tlvs.encodeMap(requestTlv));
  }

  /**
   * Writes an uncompressed X.509 certificate to a slot on the YubiKey. This method requires
   * authentication {@link #authenticate}.
   *
   * @param slot Key reference '9A', '9C', '9D', or '9E'. {@link Slot}.
   * @param certificate certificate to write
   * @throws IOException in case of connection error
   * @throws ApduException in case of an error response from the YubiKey
   */
  public void putCertificate(Slot slot, X509Certificate certificate)
      throws IOException, ApduException {
    putCertificate(slot, certificate, false);
  }

  /**
   * Creates an attestation certificate for a private key which was generated on the YubiKey.
   *
   * <p>This functionality requires support for {@link #FEATURE_ATTESTATION}, available on YubiKey
   * 4.3 or later.
   *
   * <p>A high level description of the thinking and how this can be used can be found at <a
   * href="https://developers.yubico.com/PIV/Introduction/PIV_attestation.html">https://developers.yubico.com/PIV/Introduction/PIV_attestation.html</a>
   * Attestation works through a special key slot called "f9" this comes pre-loaded from factory
   * with a key and cert signed by Yubico, but can be overwritten. After a key has been generated in
   * a normal slot it can be attested by this special key
   *
   * <p>This method requires authentication {@link #authenticate} This method requires key to be
   * generated on slot.
   *
   * @param slot Key reference '9A', '9C', '9D', or '9E'. {@link Slot}.
   * @return an attestation certificate for the key in the given slot
   * @throws IOException in case of connection error
   * @throws ApduException in case of an error response from the YubiKey
   * @throws BadResponseException in case of incorrect YubiKey response
   */
  public X509Certificate attestKey(Slot slot)
      throws IOException, ApduException, BadResponseException {
    require(FEATURE_ATTESTATION);
    try {
      byte[] responseData = protocol.sendAndReceive(new Apdu(0, INS_ATTEST, slot.value, 0, null));
      logger.debug("Attested key in slot {}", slot);
      return parseCertificate(responseData);
    } catch (ApduException e) {
      if (SW.INCORRECT_PARAMETERS == e.getSw()) {
        throw new ApduException(
            e.getData(),
            e.getSw(),
            String.format(Locale.ROOT, "Make sure that key is generated on slot %02X", slot.value));
      }
      throw e;
    } catch (CertificateException e) {
      throw new BadResponseException("Failed to parse certificate", e);
    }
  }

  /**
   * Deletes a certificate from the YubiKey. This method requires authentication {@link
   * #authenticate}
   *
   * <p>Note: This does NOT delete any corresponding private key.
   *
   * @param slot Key reference '9A', '9C', '9D', or '9E'. {@link Slot}.
   * @throws IOException in case of connection error
   * @throws ApduException in case of an error response from the YubiKey
   */
  public void deleteCertificate(Slot slot) throws IOException, ApduException {
    logger.debug("Deleting certificate in slot {}", slot);
    putObject(slot.objectId, null);
  }

  /* Parses a PublicKey from data returned from a YubiKey. */
  /**
   * Parses a public key as encoded by the YubiKey.
   *
   * @throws IllegalArgumentException if the encoding is malformed or does not match the key type
   */
  static PublicKeyValues parsePublicKeyFromDevice(KeyType keyType, byte[] encoded) {
    if (keyType.params.algorithm == KeyType.Algorithm.RSA) {
      Map<Integer, byte[]> dataObjects = decodeKeyData(encoded, 0x81, 0x82);
      BigInteger modulus = new BigInteger(1, requireKeyData(dataObjects, 0x81, "RSA modulus"));
      BigInteger exponent = new BigInteger(1, requireKeyData(dataObjects, 0x82, "RSA exponent"));
      if (modulus.bitLength() != keyType.params.bitLength) {
        throw new IllegalArgumentException("RSA modulus size does not match " + keyType);
      }
      return new PublicKeyValues.Rsa(modulus, exponent);
    } else if (keyType.params.algorithm == KeyType.Algorithm.MLDSA) {
      return new PublicKeyValues.MlDsa(
          ((KeyType.MlDsaKeyParams) keyType.params).getParameterValues(),
          requireKeyData(
              decodeKeyData(encoded, TAG_PUBLIC_KEY_MLDSA), TAG_PUBLIC_KEY_MLDSA, "ML-DSA key"));
    } else if (keyType.params.algorithm == KeyType.Algorithm.MLKEM) {
      return new PublicKeyValues.MlKem(
          ((KeyType.MlKemKeyParams) keyType.params).getParameterValues(),
          requireKeyData(
              decodeKeyData(encoded, TAG_PUBLIC_KEY_MLKEM), TAG_PUBLIC_KEY_MLKEM, "ML-KEM key"));
    } else {
      EllipticCurveValues curve = ((KeyType.EcKeyParams) keyType.params).getCurveParams();
      byte[] point = requireKeyData(decodeKeyData(encoded, 0x86), 0x86, "public key");
      int coordinateLength = (curve.getBitLength() + 7) / 8;
      if (keyType == KeyType.ED25519 || keyType == KeyType.X25519) {
        if (point.length != coordinateLength) {
          throw new IllegalArgumentException("Invalid " + keyType + " public key length");
        }
        return new PublicKeyValues.Cv25519(curve, point);
      }
      if (point.length != 1 + 2 * coordinateLength) {
        throw new IllegalArgumentException("Invalid " + keyType + " public key length");
      }
      return PublicKeyValues.Ec.fromEncodedPoint(curve, point);
    }
  }

  private static Map<Integer, byte[]> decodeKeyData(byte[] encoded, int... tags) {
    try {
      return Tlvs.findValues(encoded, MAX_PUBLIC_KEY_TLVS, tags);
    } catch (BadResponseException e) {
      throw new IllegalArgumentException("Malformed public key data", e);
    }
  }

  private static byte[] requireKeyData(Map<Integer, byte[]> dataObjects, int tag, String name) {
    byte[] value = dataObjects.get(tag);
    if (value == null || value.length == 0) {
      throw new IllegalArgumentException("Public key data is missing the " + name);
    }
    return value;
  }

  /**
   * Checks if a given firmware version of YubiKey supports a specific key type with given policies.
   *
   * @param keyType the type of key to check
   * @param pinPolicy the PIN policy to check
   * @param touchPolicy the touch policy to check
   * @param generate true to check if key generation is supported, false to check key import.
   */
  public void checkKeySupport(
      KeyType keyType, PinPolicy pinPolicy, TouchPolicy touchPolicy, boolean generate) {
    if (version.major == 0) {
      return;
    }

    if (keyType == KeyType.RSA1024) {
      require(FEATURE_RSA1024);
    }
    if (keyType == KeyType.ED25519 || keyType == KeyType.X25519) {
      require(FEATURE_CV25519);
    }
    if (keyType.params.algorithm == KeyType.Algorithm.MLDSA) {
      require(FEATURE_MLDSA);
    }
    if (keyType.params.algorithm == KeyType.Algorithm.MLKEM) {
      require(FEATURE_MLKEM);
    }
    if (keyType == KeyType.ECCP384) {
      require(FEATURE_P384);
    }
    if (pinPolicy != PinPolicy.DEFAULT || touchPolicy != TouchPolicy.DEFAULT) {
      require(FEATURE_USAGE_POLICY);
      if (touchPolicy == TouchPolicy.CACHED) {
        require(FEATURE_TOUCH_CACHED);
      }
    }

    // ROCA
    if (keyType.params.algorithm == KeyType.Algorithm.RSA) {
      if (generate) {
        require(FEATURE_RSA_GENERATION);
      }
      if (keyType.params.bitLength == 3072 || keyType.params.bitLength == 4096) {
        require(FEATURE_RSA3072_RSA4096);
      }
    }

    // FIPS
    if (version.isAtLeast(4, 4, 0) && version.isLessThan(4, 5, 0)) {
      if (keyType == KeyType.RSA1024) {
        throw new UnsupportedOperationException("RSA 1024 is not supported on YubiKey FIPS");
      }
      if (pinPolicy == PinPolicy.NEVER) {
        throw new UnsupportedOperationException("PinPolicy.NEVER is not allowed on YubiKey FIPS");
      }
    }
  }

  /**
   * Generates a new key pair within the YubiKey. This method requires verification with pin {@link
   * #verifyPin}} and authentication with management key {@link #authenticate}.
   *
   * <p>RSA key types require {@link #FEATURE_RSA_GENERATION}, available on YubiKeys OTHER THAN
   * 4.2.6-4.3.4. KeyType P348 requires {@link #FEATURE_P384}, available on YubiKey 4 or later.
   * PinPolicy or TouchPolicy other than default require {@link #FEATURE_USAGE_POLICY}, available on
   * YubiKey 4 or later. TouchPolicy.CACHED requires {@link #FEATURE_TOUCH_CACHED}, available on
   * YubiKey 4.3 or later.
   *
   * <p>NOTE: YubiKey FIPS does not allow RSA1024 nor PinProtocol.NEVER.
   *
   * @param slot Key reference '9A', '9C', '9D', or '9E'. {@link Slot}.
   * @param keyType which algorithm is used for key generation {@link KeyType}
   * @param pinPolicy the PIN policy for using the private key
   * @param touchPolicy the touch policy for using the private key
   * @return the public key of the generated key pair
   * @throws IOException in case of connection error
   * @throws ApduException in case of an error response from the YubiKey
   * @throws BadResponseException in case of incorrect YubiKey response
   */
  public PublicKeyValues generateKey(
      Slot slot, KeyType keyType, PinPolicy pinPolicy, TouchPolicy touchPolicy)
      throws IOException, ApduException, BadResponseException {
    checkKeySupport(keyType, pinPolicy, touchPolicy, true);

    Map<Integer, byte[]> tlvs = new LinkedHashMap<>();
    tlvs.put(TAG_GEN_ALGORITHM, new byte[] {keyType.value});
    if (pinPolicy != PinPolicy.DEFAULT) {
      tlvs.put(TAG_PIN_POLICY, new byte[] {(byte) pinPolicy.value});
    }
    if (touchPolicy != TouchPolicy.DEFAULT) {
      tlvs.put(TAG_TOUCH_POLICY, new byte[] {(byte) touchPolicy.value});
    }

    logger.debug("Generating key with pin_policy={}, touch_policy={}", pinPolicy, touchPolicy);
    byte[] response =
        protocol.sendAndReceive(
            new Apdu(
                0,
                INS_GENERATE_ASYMMETRIC,
                0,
                slot.value,
                new Tlv((byte) 0xac, Tlvs.encodeMap(tlvs)).getBytes()));
    logger.info("Private key generated in slot {} of type {}", slot, keyType);
    // Tag '7F49' contains data objects for RSA or ECC
    try {
      return parsePublicKeyFromDevice(keyType, Tlvs.unpackValue(0x7F49, response));
    } catch (BufferUnderflowException | IllegalArgumentException e) {
      throw new BadResponseException("Malformed public key in response", e);
    }
  }

  /**
   * Generates a new key pair within the YubiKey.
   *
   * @param slot Key reference '9A', '9C', '9D', or '9E'. {@link Slot}.
   * @param keyType which algorithm is used for key generation {@link KeyType}
   * @param pinPolicy the PIN policy for using the private key
   * @param touchPolicy the touch policy for using the private key
   * @return the public key of the generated key pair
   * @throws IOException in case of connection error
   * @throws ApduException in case of an error response from the YubiKey
   * @throws BadResponseException in case of incorrect YubiKey response
   * @deprecated Use {@link #generateKey(Slot, KeyType, PinPolicy, TouchPolicy)} instead. Deprecated
   *     in version 3.1.0.
   */
  @Deprecated
  public PublicKeyValues generateKeyValues(
      Slot slot, KeyType keyType, PinPolicy pinPolicy, TouchPolicy touchPolicy)
      throws IOException, ApduException, BadResponseException {
    return generateKey(slot, keyType, pinPolicy, touchPolicy);
  }

  /**
   * Import a private key into a slot. This method requires authentication {@link #authenticate}.
   *
   * <p>KeyType P348 requires {@link #FEATURE_P384}, available on YubiKey 4 or later. PinPolicy or
   * TouchPolicy other than default require {@link #FEATURE_USAGE_POLICY}, available on YubiKey 4 or
   * later.
   *
   * <p>NOTE: YubiKey FIPS does not allow RSA1024 nor PinProtocol.NEVER.
   *
   * @param slot Key reference '9A', '9C', '9D', or '9E'. {@link Slot}.
   * @param key the private key to import
   * @param pinPolicy the PIN policy for using the private key
   * @param touchPolicy the touch policy for using the private key
   * @return the KeyType value of the imported key
   * @throws IOException in case of connection error
   * @throws ApduException in case of an error response from the YubiKey
   */
  public KeyType putKey(
      Slot slot, PrivateKeyValues key, PinPolicy pinPolicy, TouchPolicy touchPolicy)
      throws IOException, ApduException {
    KeyType keyType = KeyType.fromKeyParams(key);
    checkKeySupport(keyType, pinPolicy, touchPolicy, false);

    KeyType.KeyParams params = keyType.params;
    Map<Integer, byte[]> tlvs = new LinkedHashMap<>();

    switch (params.algorithm) {
      case RSA:
        int byteLength = params.bitLength / 8 / 2;
        PrivateKeyValues.Rsa values = (PrivateKeyValues.Rsa) key;
        tlvs.put(0x01, intToLength(values.getPrimeP(), byteLength)); // p
        tlvs.put(0x02, intToLength(values.getPrimeQ(), byteLength)); // q
        tlvs.put(
            0x03,
            intToLength(Objects.requireNonNull(values.getPrimeExponentP()), byteLength)); // dmp1
        tlvs.put(
            0x04,
            intToLength(Objects.requireNonNull(values.getPrimeExponentQ()), byteLength)); // dmq1
        tlvs.put(
            0x05,
            intToLength(Objects.requireNonNull(values.getCrtCoefficient()), byteLength)); // iqmp
        break;
      case EC:
        PrivateKeyValues.Ec ecPrivateKey = (PrivateKeyValues.Ec) key;
        tlvs.put(
            keyType == KeyType.ED25519 ? 0x07 : keyType == KeyType.X25519 ? 0x08 : 0x06,
            ecPrivateKey.getSecret()); // s
        break;
      case MLDSA:
        tlvs.put(0x09, ((PrivateKeyValues.MlDsa) key).getSeed()); // seed
        break;
      case MLKEM:
        tlvs.put(0x0A, ((PrivateKeyValues.MlKem) key).getSeed()); // seed
        break;
    }

    if (pinPolicy != PinPolicy.DEFAULT) {
      tlvs.put(TAG_PIN_POLICY, new byte[] {(byte) pinPolicy.value});
    }
    if (touchPolicy != TouchPolicy.DEFAULT) {
      tlvs.put(TAG_TOUCH_POLICY, new byte[] {(byte) touchPolicy.value});
    }

    logger.debug("Importing key with pin_policy={}, touch_policy={}", pinPolicy, touchPolicy);
    byte[] encodedTlvs = Tlvs.encodeMap(tlvs);
    try {
      protocol.sendAndReceive(new Apdu(0, INS_IMPORT_KEY, keyType.value, slot.value, encodedTlvs));
      logger.info("Private key imported in slot {} of type {}", slot, keyType);
      return keyType;
    } finally {
      for (byte[] value : tlvs.values()) {
        if (value != null) {
          Arrays.fill(value, (byte) 0);
        }
      }
      Arrays.fill(encodedTlvs, (byte) 0);
    }
  }

  /**
   * Move key from one slot to another. The source slot must not be {@link Slot#ATTESTATION} and the
   * destination slot must be empty. This method requires authentication with management key {@link
   * #authenticate}.
   *
   * @param sourceSlot Slot to move the key from
   * @param destinationSlot Slot to move the key to
   * @throws IOException in case of connection error
   * @throws ApduException in case of an error response from the YubiKey
   * @see Slot
   */
  public void moveKey(Slot sourceSlot, Slot destinationSlot) throws IOException, ApduException {
    require(FEATURE_MOVE_KEY);
    if (sourceSlot == Slot.ATTESTATION) {
      throw new IllegalArgumentException("Can't move Attestation key (F9)");
    }
    logger.debug(
        "Move key from {} to {}", sourceSlot.getStringAlias(), destinationSlot.getStringAlias());
    protocol.sendAndReceive(
        new Apdu(0, INS_MOVE_KEY, destinationSlot.value, sourceSlot.value, null));
    logger.info(
        "Moved key from {} to {}", sourceSlot.getStringAlias(), destinationSlot.getStringAlias());
  }

  /**
   * Delete key from slot. This method requires authentication with management key {@link
   * #authenticate}.
   *
   * @param slot Slot to delete key from.
   * @throws IOException in case of connection error
   * @throws ApduException in case of an error response from the YubiKey
   * @see Slot
   */
  public void deleteKey(Slot slot) throws IOException, ApduException {
    require(FEATURE_MOVE_KEY);
    logger.debug("Delete key from {}", slot.getStringAlias());
    protocol.sendAndReceive(new Apdu(0, INS_MOVE_KEY, 0xff, slot.value, null));
    logger.info("Deleted key from {}", slot.getStringAlias());
  }

  /**
   * Read a data object from the YubiKey.
   *
   * @param objectId the ID of the object to read, see {@link ObjectId}.
   * @return the stored data object contents
   * @throws IOException in case of connection error
   * @throws ApduException in case of an error response from the YubiKey
   * @throws BadResponseException in case of incorrect YubiKey response
   */
  public byte[] getObject(int objectId) throws IOException, ApduException, BadResponseException {
    logger.debug("Reading data from object slot {}", Integer.toString(objectId, 16));
    byte[] requestData = new Tlv(TAG_OBJ_ID, ObjectId.getBytes(objectId)).getBytes();
    byte[] responseData =
        protocol.sendAndReceive(new Apdu(0, INS_GET_DATA, 0x3f, 0xff, requestData));
    try {
      return Tlvs.unpackValue(TAG_OBJ_DATA, responseData);
    } catch (BufferUnderflowException | IllegalArgumentException e) {
      throw new BadResponseException("Malformed data object", e);
    }
  }

  /**
   * Write a data object to the YubiKey.
   *
   * @param objectId the ID of the object to write, see {@link ObjectId}.
   * @param objectData the data object contents to write
   * @throws IOException in case of connection error
   * @throws ApduException in case of an error response from the YubiKey
   */
  public void putObject(int objectId, byte @Nullable [] objectData)
      throws IOException, ApduException {
    logger.debug("Writing data to object slot {}", Integer.toString(objectId, 16));
    Map<Integer, byte[]> tlvs = new LinkedHashMap<>();
    tlvs.put(TAG_OBJ_ID, ObjectId.getBytes(objectId));
    tlvs.put(TAG_OBJ_DATA, objectData);
    protocol.sendAndReceive(new Apdu(0, INS_PUT_DATA, 0x3f, 0xff, Tlvs.encodeMap(tlvs)));
  }

  /** Parses x509 certificate object from byte array */
  private X509Certificate parseCertificate(byte[] data) throws CertificateException {
    InputStream stream = new ByteArrayInputStream(data);
    CertificateFactory cf = CertificateFactory.getInstance("X.509");
    return (X509Certificate) cf.generateCertificate(stream);
  }

  private void changeReference(byte instruction, byte p2, char[] value1, char[] value2)
      throws IOException, ApduException, InvalidPinException {
    byte[] pinBytes = pinBytes(value1, value2);
    try {
      protocol.sendAndReceive(new Apdu(0, instruction, 0, p2, pinBytes));
    } catch (ApduException e) {
      int retries = getRetriesFromCode(e.getSw());
      if (retries >= 0) {
        if (p2 == PIN_P2) {
          currentPinAttempts = retries;
        }
        throw new InvalidPinException(retries);
      } else {
        throw e;
      }
    } finally {
      Arrays.fill(pinBytes, (byte) 0);
    }
  }

  private void blockPin() throws IOException, ApduException {
    // Note: that 15 is the highest value that will be returned even if remaining tries is higher.
    logger.debug("Verify PIN with invalid attempts until blocked");
    int counter = getPinAttempts();
    while (counter > 0) {
      try {
        verifyPin(new char[0]);
      } catch (InvalidPinException e) {
        counter = e.getAttemptsRemaining();
      }
    }

    logger.debug("PIN is blocked");
  }

  private void blockPuk() throws IOException, ApduException {
    // A failed unblock pin will return number of PUK tries left and also uses one try.
    logger.debug("Verify PUK with invalid attempts until blocked");
    int counter = 1;
    while (counter > 0) {
      try {
        changeReference(INS_RESET_RETRY, PIN_P2, new char[0], new char[0]);
      } catch (InvalidPinException e) {
        counter = e.getAttemptsRemaining();
      }
    }
    logger.debug("PUK is blocked");
  }

  private static byte[] pinBytes(char[] pin) {
    ByteBuffer byteBuffer = StandardCharsets.UTF_8.encode(CharBuffer.wrap(pin));
    try {
      int byteLen = byteBuffer.limit() - byteBuffer.position();
      if (byteLen > PIN_LEN) {
        throw new IllegalArgumentException("PIN/PUK must be no longer than 8 bytes");
      }
      byte[] alignedPinByte = Arrays.copyOf(byteBuffer.array(), PIN_LEN);
      Arrays.fill(alignedPinByte, byteLen, PIN_LEN, (byte) 0xff);
      return alignedPinByte;
    } finally {
      Arrays.fill(byteBuffer.array(), (byte) 0); // clear sensitive data
    }
  }

  private static byte[] pinBytes(char[] pin1, char[] pin2) {
    byte[] pinBytes1 = pinBytes(pin1);
    byte[] pinBytes2 = pinBytes(pin2);
    try {
      return ByteBuffer.allocate(pinBytes1.length + pinBytes2.length)
          .put(pinBytes1)
          .put(pinBytes2)
          .array();
    } finally {
      Arrays.fill(pinBytes1, (byte) 0); // clear sensitive data
      Arrays.fill(pinBytes2, (byte) 0); // clear sensitive data
    }
  }

  /** Parses number of left attempts from status code */
  private int getRetriesFromCode(int statusCode) {
    if (statusCode == SW.AUTH_METHOD_BLOCKED) {
      return 0;
    }
    if (version.isLessThan(1, 0, 4)) {
      if (statusCode >= 0x6300 && statusCode <= 0x63ff) {
        return statusCode & 0xff;
      }
    } else {
      if (statusCode >= 0x63c0 && statusCode <= 0x63cf) {
        return statusCode & 0xf;
      }
    }
    return -1;
  }
}
