package packetanalyzer.net;

import java.nio.charset.StandardCharsets;

public final class SniExtractor {
    private static final int CONTENT_TYPE_HANDSHAKE = 0x16;
    private static final int HANDSHAKE_CLIENT_HELLO = 0x01;
    private static final int EXTENSION_SNI = 0x0000;
    private static final int SNI_TYPE_HOSTNAME = 0x00;

    private SniExtractor() {
    }

    public static boolean isTlsClientHello(byte[] payload, int offset, int length) {
        if (length < 9) {
            return false;
        }

        if (u8(payload, offset) != CONTENT_TYPE_HANDSHAKE) {
            return false;
        }

        int version = readU16BE(payload, offset + 1);
        if (version < 0x0300 || version > 0x0304) {
            return false;
        }

        int recordLength = readU16BE(payload, offset + 3);
        if (recordLength > length - 5) {
            return false;
        }

        return u8(payload, offset + 5) == HANDSHAKE_CLIENT_HELLO;
    }

    public static String extract(byte[] payload, int offset, int length) {
        if (!isTlsClientHello(payload, offset, length)) {
            return null;
        }

        int cursor = offset + 5;
        cursor += 4;
        cursor += 2;
        cursor += 32;

        if (cursor >= offset + length) {
            return null;
        }

        int sessionIdLength = u8(payload, cursor);
        cursor += 1 + sessionIdLength;

        if (cursor + 2 > offset + length) {
            return null;
        }

        int cipherSuitesLength = readU16BE(payload, cursor);
        cursor += 2 + cipherSuitesLength;

        if (cursor >= offset + length) {
            return null;
        }

        int compressionLength = u8(payload, cursor);
        cursor += 1 + compressionLength;

        if (cursor + 2 > offset + length) {
            return null;
        }

        int extensionsLength = readU16BE(payload, cursor);
        cursor += 2;
        int extensionsEnd = Math.min(cursor + extensionsLength, offset + length);

        while (cursor + 4 <= extensionsEnd) {
            int extensionType = readU16BE(payload, cursor);
            int extensionLength = readU16BE(payload, cursor + 2);
            cursor += 4;

            if (cursor + extensionLength > extensionsEnd) {
                break;
            }

            if (extensionType == EXTENSION_SNI && extensionLength >= 5) {
                int sniListLength = readU16BE(payload, cursor);
                if (sniListLength >= 3) {
                    int sniType = u8(payload, cursor + 2);
                    int sniLength = readU16BE(payload, cursor + 3);
                    if (sniType == SNI_TYPE_HOSTNAME && sniLength <= extensionLength - 5 && cursor + 5 + sniLength <= extensionsEnd) {
                        return new String(payload, cursor + 5, sniLength, StandardCharsets.US_ASCII);
                    }
                }
            }

            cursor += extensionLength;
        }

        return null;
    }

    private static int u8(byte[] data, int index) {
        return data[index] & 0xff;
    }

    private static int readU16BE(byte[] data, int index) {
        return (u8(data, index) << 8) | u8(data, index + 1);
    }
}
