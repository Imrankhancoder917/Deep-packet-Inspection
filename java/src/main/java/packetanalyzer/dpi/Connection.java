package packetanalyzer.dpi;

import packetanalyzer.model.AppType;
import packetanalyzer.model.FiveTuple;

public final class Connection {
    public final FiveTuple tuple;
    public ConnectionState state = ConnectionState.NEW;
    public AppType appType = AppType.UNKNOWN;
    public String sni = "";
    public long packetsIn;
    public long packetsOut;
    public long bytesIn;
    public long bytesOut;
    public PacketAction action = PacketAction.FORWARD;
    public boolean synSeen;
    public boolean synAckSeen;
    public boolean finSeen;

    public Connection(FiveTuple tuple) {
        this.tuple = tuple;
    }
}
