package packetanalyzer.io;

import packetanalyzer.model.PcapGlobalHeader;
import packetanalyzer.model.RawPacket;

import java.io.BufferedOutputStream;
import java.io.Closeable;
import java.io.IOException;
import java.io.OutputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.file.Files;
import java.nio.file.Path;

public final class PcapWriter implements Closeable {
    private OutputStream output;
    private boolean opened;

    public boolean open(String fileName, PcapGlobalHeader sourceHeader) {
        close();

        try {
            output = new BufferedOutputStream(Files.newOutputStream(Path.of(fileName)));
            writeGlobalHeader(sourceHeader);
            opened = true;
            return true;
        } catch (IOException ex) {
            System.err.println("Error: Could not open output file: " + fileName);
            close();
            return false;
        }
    }

    public boolean writePacket(RawPacket packet) {
        if (!opened) {
            return false;
        }

        try {
            ByteBuffer header = ByteBuffer.allocate(16).order(ByteOrder.LITTLE_ENDIAN);
            header.putInt((int) packet.header().timestampSeconds());
            header.putInt((int) packet.header().timestampMicros());
            header.putInt((int) packet.header().includedLength());
            header.putInt((int) packet.header().originalLength());
            output.write(header.array());
            output.write(packet.data());
            return true;
        } catch (IOException ex) {
            return false;
        }
    }

    @Override
    public void close() {
        if (output != null) {
            try {
                output.flush();
                output.close();
            } catch (IOException ignored) {
            }
        }
        output = null;
        opened = false;
    }

    private void writeGlobalHeader(PcapGlobalHeader sourceHeader) throws IOException {
        ByteBuffer buffer = ByteBuffer.allocate(24).order(ByteOrder.LITTLE_ENDIAN);
        buffer.putInt(0xa1b2c3d4);
        buffer.putShort((short) sourceHeader.versionMajor());
        buffer.putShort((short) sourceHeader.versionMinor());
        buffer.putInt((int) sourceHeader.thisZone());
        buffer.putInt((int) sourceHeader.sigFigs());
        buffer.putInt((int) sourceHeader.snapLen());
        buffer.putInt((int) sourceHeader.network());
        output.write(buffer.array());
    }
}
