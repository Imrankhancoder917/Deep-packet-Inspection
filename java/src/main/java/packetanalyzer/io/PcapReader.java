package packetanalyzer.io;

import packetanalyzer.model.PcapGlobalHeader;
import packetanalyzer.model.PcapPacketHeader;
import packetanalyzer.model.RawPacket;

import java.io.BufferedInputStream;
import java.io.Closeable;
import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.file.Files;
import java.nio.file.Path;

public final class PcapReader implements Closeable {
    private static final byte[] MAGIC_LE_MICRO = {(byte) 0xd4, (byte) 0xc3, (byte) 0xb2, (byte) 0xa1};
    private static final byte[] MAGIC_BE_MICRO = {(byte) 0xa1, (byte) 0xb2, (byte) 0xc3, (byte) 0xd4};
    private static final byte[] MAGIC_LE_NANO = {(byte) 0x4d, (byte) 0x3c, (byte) 0xb2, (byte) 0xa1};
    private static final byte[] MAGIC_BE_NANO = {(byte) 0xa1, (byte) 0xb2, (byte) 0x3c, (byte) 0x4d};

    private InputStream input;
    private PcapGlobalHeader globalHeader;
    private ByteOrder order = ByteOrder.LITTLE_ENDIAN;

    public boolean open(String fileName) {
        close();

        try {
            input = new BufferedInputStream(Files.newInputStream(Path.of(fileName)));
            byte[] headerBytes = readExact(24);
            if (headerBytes == null) {
                System.err.println("Error: Could not read PCAP global header");
                close();
                return false;
            }

            order = detectOrder(headerBytes);
            ByteBuffer buffer = ByteBuffer.wrap(headerBytes).order(order);

            long magic = Integer.toUnsignedLong(buffer.getInt());
            int versionMajor = Short.toUnsignedInt(buffer.getShort());
            int versionMinor = Short.toUnsignedInt(buffer.getShort());
            long thisZone = buffer.getInt();
            long sigFigs = Integer.toUnsignedLong(buffer.getInt());
            long snapLen = Integer.toUnsignedLong(buffer.getInt());
            long network = Integer.toUnsignedLong(buffer.getInt());

            globalHeader = new PcapGlobalHeader(magic, versionMajor, versionMinor, thisZone, sigFigs, snapLen, network, order == ByteOrder.LITTLE_ENDIAN);

            System.out.println("Opened PCAP file: " + fileName);
            System.out.println("  Version: " + versionMajor + "." + versionMinor);
            System.out.println("  Snaplen: " + snapLen + " bytes");
            System.out.println("  Link type: " + network + (network == 1 ? " (Ethernet)" : ""));
            return true;
        } catch (IOException ex) {
            System.err.println("Error: Could not open file: " + fileName);
            close();
            return false;
        }
    }

    public PcapGlobalHeader globalHeader() {
        return globalHeader;
    }

    public RawPacket readNextPacket() {
        if (input == null) {
            return null;
        }

        try {
            byte[] packetHeaderBytes = readExact(16);
            if (packetHeaderBytes == null) {
                return null;
            }

            ByteBuffer headerBuffer = ByteBuffer.wrap(packetHeaderBytes).order(order);
            long tsSec = Integer.toUnsignedLong(headerBuffer.getInt());
            long tsMicros = Integer.toUnsignedLong(headerBuffer.getInt());
            long inclLen = Integer.toUnsignedLong(headerBuffer.getInt());
            long origLen = Integer.toUnsignedLong(headerBuffer.getInt());

            if (inclLen > globalHeader.snapLen() || inclLen > 65535L) {
                System.err.println("Error: Invalid packet length: " + inclLen);
                return null;
            }

            byte[] data = readExact((int) inclLen);
            if (data == null) {
                System.err.println("Error: Could not read packet data");
                return null;
            }

            return new RawPacket(new PcapPacketHeader(tsSec, tsMicros, inclLen, origLen), data);
        } catch (IOException ex) {
            return null;
        }
    }

    @Override
    public void close() {
        if (input != null) {
            try {
                input.close();
            } catch (IOException ignored) {
            }
        }
        input = null;
        globalHeader = null;
    }

    private byte[] readExact(int length) throws IOException {
        byte[] buffer = input.readNBytes(length);
        if (buffer.length != length) {
            return null;
        }
        return buffer;
    }

    private static ByteOrder detectOrder(byte[] headerBytes) throws IOException {
        if (matches(headerBytes, MAGIC_LE_MICRO) || matches(headerBytes, MAGIC_LE_NANO)) {
            return ByteOrder.LITTLE_ENDIAN;
        }
        if (matches(headerBytes, MAGIC_BE_MICRO) || matches(headerBytes, MAGIC_BE_NANO)) {
            return ByteOrder.BIG_ENDIAN;
        }
        throw new IOException("Invalid PCAP magic number");
    }

    private static boolean matches(byte[] data, byte[] signature) {
        for (int i = 0; i < signature.length; i++) {
            if (data[i] != signature[i]) {
                return false;
            }
        }
        return true;
    }
}
