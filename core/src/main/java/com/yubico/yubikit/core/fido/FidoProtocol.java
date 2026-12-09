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
package com.yubico.yubikit.core.fido;

import com.yubico.yubikit.core.Version;
import com.yubico.yubikit.core.application.CommandState;
import com.yubico.yubikit.core.util.RandomUtils;
import com.yubico.yubikit.core.util.StringUtils;
import java.io.Closeable;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.concurrent.TimeUnit;
import org.jspecify.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Support class for communication over a FidoConnection.
 *
 * <p>Instances are not thread-safe. Use an instance from one thread at a time, such as the thread
 * running a {@link com.yubico.yubikit.core.YubiKeyDevice#requestConnection} callback, or serialize
 * access to it externally.
 */
public class FidoProtocol implements Closeable {

  static final byte TYPE_INIT = (byte) 0x80;

  static final byte CTAPHID_PING = TYPE_INIT | 0x01;
  static final byte CTAPHID_MSG = TYPE_INIT | 0x03;
  static final byte CTAPHID_LOCK = TYPE_INIT | 0x04;
  static final byte CTAPHID_INIT = TYPE_INIT | 0x06;
  static final byte CTAPHID_WINK = TYPE_INIT | 0x08;
  static final byte CTAPHID_CBOR = TYPE_INIT | 0x10;
  static final byte CTAPHID_CANCEL = TYPE_INIT | 0x11;

  static final byte CTAPHID_ERROR = TYPE_INIT | 0x3f;
  static final byte CTAPHID_KEEPALIVE = TYPE_INIT | 0x3b;

  /** CTAPHID_ERROR code for an unspecified error, used when the error carries no code. */
  private static final byte ERR_OTHER = 0x7f;

  /** Nonce, channel ID, protocol version, three version bytes and capabilities. */
  private static final int INIT_RESPONSE_LENGTH = 17;

  /**
   * CTAPHID_INIT responses for other nonces to skip, from other applications initializing on the
   * broadcast channel at the same time, before giving up.
   */
  private static final int MAX_FOREIGN_INIT_RESPONSES = 8;

  /**
   * Time to wait after sending CTAPHID_CANCEL for the response to a cancelled command, and between
   * packets of that response.
   */
  static final long CANCEL_TIMEOUT_NANOS = TimeUnit.SECONDS.toNanos(5);

  /**
   * Protocol capabilities
   *
   * @see <a
   *     href="https://fidoalliance.org/specs/fido-v2.3-ps-20260226/fido-client-to-authenticator-protocol-v2.3-ps-20260226.html#usb-hid-init">CTAPHID_INIT</a>
   */
  public static class Capability {
    public static final byte WINK = 0x01;
    public static final byte CBOR = 0x04;
    public static final byte NMSG = 0x08;
  }

  private final CommandState defaultState = new CommandState();

  private final FidoConnection connection;

  private final Version version;
  private final int capabilities;
  private int channelId;

  private static final Logger logger = LoggerFactory.getLogger(FidoProtocol.class);

  /** The length of a message is a 16-bit field. */
  private static final int MAX_MESSAGE_LENGTH = 0xFFFF;

  /**
   * Continuation packets are numbered from 0 in seven bits, which ends a message at 128 of them,
   * 7,609 bytes. An authenticator that sends a longer message wraps the number to 0 after 127, so
   * both directions count modulo 128.
   */
  private static final int SEQUENCE_MASK = 0x7f;

  public FidoProtocol(FidoConnection connection) throws IOException {
    this.connection = connection;

    // init
    byte[] nonce = RandomUtils.getRandomBytes(8);

    channelId = 0xffffffff;
    send(CTAPHID_INIT, nonce);
    byte[] responseNonce = new byte[nonce.length];
    ByteBuffer buffer;
    for (int foreignResponses = 0; ; foreignResponses++) {
      buffer = ByteBuffer.wrap(receive(CTAPHID_INIT, defaultState));
      // Without a whole nonce the response cannot be told apart from our own
      if (buffer.remaining() < nonce.length) {
        throw new IOException("CTAPHID_INIT response is too short");
      }
      buffer.get(responseNonce);
      if (MessageDigest.isEqual(nonce, responseNonce)) {
        break;
      }
      if (foreignResponses == MAX_FOREIGN_INIT_RESPONSES) {
        throw new IOException("No CTAPHID_INIT response with the sent nonce");
      }
      logger.debug("Ignoring CTAPHID_INIT response for another nonce");
    }
    if (buffer.remaining() < INIT_RESPONSE_LENGTH - nonce.length) {
      throw new IOException("CTAPHID_INIT response is too short");
    }

    channelId = buffer.getInt();
    buffer.get(); // U2F HID version
    byte[] versionBytes = new byte[3];
    buffer.get(versionBytes);
    version = Version.fromBytes(versionBytes);
    capabilities = buffer.get();
    logger.debug("FIDO connection set up with channel ID: {}", String.format("0x%08x", channelId));
  }

  public byte[] sendAndReceive(byte cmd, byte[] payload, @Nullable CommandState state)
      throws IOException {
    state = state != null ? state : defaultState;

    if (payload.length > MAX_MESSAGE_LENGTH) {
      throw new IllegalArgumentException(
          String.format(
              "Payload of %d bytes does not fit in a CTAPHID message (maximum %d)",
              payload.length, MAX_MESSAGE_LENGTH));
    }

    send(cmd, payload);
    return receive(cmd, state);
  }

  private void send(byte cmd, byte[] payload) throws IOException {
    ByteBuffer toSend = ByteBuffer.wrap(payload);
    byte[] buffer = new byte[FidoConnection.PACKET_SIZE];
    ByteBuffer packet = ByteBuffer.wrap(buffer);
    int seq = 0;

    // Send request
    packet.putInt(channelId).put(cmd).putShort((short) toSend.remaining());
    do {
      toSend.get(buffer, packet.position(), Math.min(toSend.remaining(), packet.remaining()));
      connection.send(buffer);
      if (logger.isTraceEnabled()) {
        logger.trace("{} bytes sent over fido: {}", buffer.length, StringUtils.bytesToHex(buffer));
      }
      Arrays.fill(buffer, (byte) 0);
      packet.clear();
      packet.putInt(channelId).put((byte) (seq++ & SEQUENCE_MASK));
    } while (toSend.hasRemaining());
  }

  private byte[] receive(byte cmd, CommandState state) throws IOException {
    byte[] buffer = new byte[FidoConnection.PACKET_SIZE];
    ByteBuffer packet = ByteBuffer.wrap(buffer);
    int seq = 0;
    ByteBuffer response = null;
    // After CTAPHID_CANCEL, the time CANCEL was sent or the last response packet arrived
    long cancelProgressAt = 0;
    boolean cancelSent = false;
    // A KEEPALIVE after CTAPHID_CANCEL means the key is still processing; a CANCEL sent very
    // early can be ignored, so send it again
    boolean resendCancel = false;
    do {
      packet.clear();
      if (cancelSent) {
        if (nanoTime() - cancelProgressAt > CANCEL_TIMEOUT_NANOS) {
          throw new IOException(
              "Command cancelled, but the response did not complete after CTAPHID_CANCEL");
        }
        if (resendCancel) {
          sendCancel(buffer, packet);
          resendCancel = false;
        }
      } else if (state.waitForCancel(0)) {
        sendCancel(buffer, packet);
        cancelSent = true;
        cancelProgressAt = nanoTime();
      }

      connection.receive(buffer);
      int responseChannel = packet.getInt();
      if (responseChannel != channelId) {
        // Other applications may use the device on their own channels; their packets are not ours
        logger.debug("Ignoring packet for channel 0x{}", String.format("%08x", responseChannel));
        continue;
      }
      if (logger.isTraceEnabled()) {
        logger.trace("Received over fido: {}", StringUtils.bytesToHex(buffer));
      }
      if (response == null) {
        byte responseCmd = packet.get();
        if (responseCmd == cmd) {
          response = ByteBuffer.allocate(packet.getShort() & 0xFFFF);
        } else if (responseCmd == CTAPHID_KEEPALIVE) {
          // KEEPALIVE and ERROR carry BCNT 1 and one DATA byte, see
          // https://fidoalliance.org/specs/fido-v2.3-ps-20260226/fido-client-to-authenticator-protocol-v2.3-ps-20260226.html#usb-hid-keepalive
          if ((packet.getShort() & 0xFFFF) > 0) {
            state.onKeepAliveStatus(packet.get());
          }
          resendCancel = cancelSent;
          continue;
        } else if (responseCmd == CTAPHID_ERROR) {
          byte error = (packet.getShort() & 0xFFFF) > 0 ? packet.get() : ERR_OTHER;
          throw new IOException(String.format("CTAPHID error: %02x", error));
        } else {
          throw new IOException(
              String.format("Wrong response command. Expecting: %x, Got: %x", cmd, responseCmd));
        }
      } else {
        int responseSeq = packet.get() & 0xFF;
        int expectedSeq = seq++ & SEQUENCE_MASK;
        if (responseSeq != expectedSeq) {
          throw new IOException(
              String.format(
                  "Wrong sequence number. Expecting %d, Got: %d", expectedSeq, responseSeq));
        }
      }
      response.put(buffer, packet.position(), Math.min(packet.remaining(), response.remaining()));
      if (cancelSent) {
        // KEEPALIVE does not get here, so it does not extend the wait
        cancelProgressAt = nanoTime();
      }
    } while (response == null || response.hasRemaining());

    return response.array();
  }

  private void sendCancel(byte[] buffer, ByteBuffer packet) throws IOException {
    logger.debug("sending CTAP cancel...");
    Arrays.fill(buffer, (byte) 0);
    packet.putInt(channelId).put(CTAPHID_CANCEL);
    connection.send(buffer);
    if (logger.isTraceEnabled()) {
      logger.trace("Sent over fido: {}", StringUtils.bytesToHex(buffer));
    }
    packet.clear();
  }

  /** Returns the current time for the cancel timeout, see {@link System#nanoTime()}. */
  long nanoTime() {
    return System.nanoTime();
  }

  public Version getVersion() {
    return version;
  }

  public boolean supports(int capability) {
    return (capabilities & capability) == capability;
  }

  @Override
  public void close() throws IOException {
    connection.close();
    logger.debug("fido connection closed");
  }
}
