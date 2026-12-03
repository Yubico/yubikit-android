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

package com.yubico.yubikit.oath;

import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.jspecify.annotations.Nullable;

/** Internal utility class for dealing with parameters stored in YKOATH credential names. */
class CredentialIdUtils {
  private static final Pattern TOTP_ID_PATTERN = Pattern.compile("^((\\d+)/)?(([^:]+):)?(.+)$");
  private static final Pattern PERIOD_PREFIX_PATTERN = Pattern.compile("^\\d+/");
  private static final int DEFAULT_PERIOD = CredentialData.DEFAULT_TOTP_PERIOD;

  /**
   * Format the YKOATH Credential ID to use for a credential given its parameters.
   *
   * @param issuer an optional issuer name for the credential
   * @param name the name of the credential
   * @param oathType the type of the credential
   * @param period the time period of a TOTP credential (ignored for HOTP)
   * @return A byte string to use with YKOATH.
   */
  static byte[] formatId(@Nullable String issuer, String name, OathType oathType, int period) {
    String longName = "";
    if (issuer != null) {
      longName += String.format(Locale.ROOT, "%s:", issuer);
    }
    longName += name;

    // A remainder that looks like a period prefix needs an explicit period to parse back
    if (oathType == OathType.TOTP
        && (period != DEFAULT_PERIOD || PERIOD_PREFIX_PATTERN.matcher(longName).find())) {
      longName = String.format(Locale.ROOT, "%d/", period) + longName;
    }
    return longName.getBytes(StandardCharsets.UTF_8);
  }

  /**
   * Parse credential parameters from a YKOATH credential name.
   *
   * @param credentialId as retrieved from a YubiKey.
   * @param oathType the type of the credential
   * @return parsed data stored in the credential ID.
   */
  static CredentialIdData parseId(byte[] credentialId, OathType oathType) {
    String data = new String(credentialId, StandardCharsets.UTF_8);

    if (oathType == OathType.TOTP) {
      Matcher m = TOTP_ID_PATTERN.matcher(data);
      if (m.matches()) {
        String periodString = m.group(2);
        if (periodString == null) {
          return new CredentialIdData(m.group(4), m.group(5), DEFAULT_PERIOD);
        }
        try {
          return new CredentialIdData(m.group(4), m.group(5), Integer.parseInt(periodString));
        } catch (NumberFormatException e) {
          // Period out of range, use the id directly as name.
        }
      }
      // Invalid id, use it directly as name.
      return new CredentialIdData(null, data, DEFAULT_PERIOD);
    } else {
      String issuer;
      String name;
      if (data.contains(":")) {
        String[] parts = data.split(":", 2);
        issuer = parts[0];
        name = parts[1];
      } else {
        issuer = null;
        name = data;
      }
      return new CredentialIdData(issuer, name, 0);
    }
  }

  static class CredentialIdData {
    @Nullable final String issuer;
    final String accountName;
    final int period;

    CredentialIdData(@Nullable String issuer, String accountName, int period) {
      this.issuer = issuer;
      this.accountName = accountName;
      this.period = period;
    }
  }
}
