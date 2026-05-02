package packetanalyzer.dpi;

import packetanalyzer.model.FiveTuple;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

public final class LoadBalancer implements Runnable {
    public record LBStats(long packetsReceived, long packetsDispatched, List<Long> perFpPackets) {
    }

    private final int lbId;
    private final int fpStartId;
    private final int numFps;
    private final BlockingQueue<PacketJob> inputQueue;
    private final List<BlockingQueue<PacketJob>> fpQueues;
    private final List<Long> perFpCounts;
    private final AtomicBoolean running = new AtomicBoolean(false);

    private long packetsReceived;
    private long packetsDispatched;
    private Thread thread;

    public LoadBalancer(int lbId, int fpStartId, int numFps, int queueSize, List<BlockingQueue<PacketJob>> fpQueues) {
        this.lbId = lbId;
        this.fpStartId = fpStartId;
        this.numFps = numFps;
        this.inputQueue = new LinkedBlockingQueue<>(queueSize);
        this.fpQueues = new ArrayList<>(fpQueues);
        this.perFpCounts = new ArrayList<>(numFps);
        for (int i = 0; i < numFps; i++) {
            perFpCounts.add(0L);
        }
    }

    public BlockingQueue<PacketJob> getInputQueue() {
        return inputQueue;
    }

    public void start() {
        if (running.compareAndSet(false, true)) {
            thread = new Thread(this, "LB-" + lbId);
            thread.start();
            System.out.println("[LB" + lbId + "] Started (serving FP" + fpStartId + "-FP" + (fpStartId + numFps - 1) + ")");
        }
    }

    public void stop() {
        running.set(false);
        if (thread != null) {
            thread.interrupt();
            try {
                thread.join();
            } catch (InterruptedException interruptedException) {
                Thread.currentThread().interrupt();
            }
        }
        System.out.println("[LB" + lbId + "] Stopped");
    }

    @Override
    public void run() {
        while (running.get() || !inputQueue.isEmpty()) {
            try {
                PacketJob job = inputQueue.poll(100, TimeUnit.MILLISECONDS);
                if (job == null) {
                    continue;
                }

                if (job.packetId() < 0) {
                    for (BlockingQueue<PacketJob> queue : fpQueues) {
                        queue.offer(job);
                    }
                    break;
                }

                packetsReceived++;
                int fpIndex = selectFp(job.tuple());
                fpQueues.get(fpIndex).put(job);
                packetsDispatched++;
                perFpCounts.set(fpIndex, perFpCounts.get(fpIndex) + 1);
            } catch (InterruptedException interruptedException) {
                Thread.currentThread().interrupt();
                break;
            }
        }
    }

    public LBStats getStats() {
        return new LBStats(packetsReceived, packetsDispatched, new ArrayList<>(perFpCounts));
    }

    private int selectFp(FiveTuple tuple) {
        return Math.floorMod(tuple.hashCode(), numFps);
    }
}
