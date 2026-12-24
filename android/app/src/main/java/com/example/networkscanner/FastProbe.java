package com.example.networkscanner;
import java.io.*;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicBoolean;
/** Experimental parallel probe coordinator. Does not edit live VPN state. */ public final class FastProbe {
    public interface Trial < T > {
        T run(Group group) throws Exception;
        }
    public static final class Group implements AutoCloseable {
        private final AtomicBoolean closed = new AtomicBoolean();
        private final Set < Closeable > resources = new HashSet < > ();
        public < T extends Closeable > T add(T resource) throws IOException {
            synchronized (this) {
                if (!closed.get()) {
                    resources.add(resource);
                    return resource;
                    }
                }
            resource.close();
            throw new IOException("cancelled");
            }
        public synchronized void remove(Closeable resource) {
            resources.remove(resource);
            }
        public boolean cancelled() {
            return closed.get();
            }
        public void close() {
            List < Closeable > pending;
            synchronized (this) {
                if (!closed.compareAndSet(false, true)) return;
                pending = new ArrayList < > (resources);
                resources.clear();
                }
            for (Closeable c : pending) try {
                c.close();
                } catch (IOException ignored) {
                }
            }
        }
    /** First non-null result wins; caller owns any later installation and verification. */ public static < T > T select(List < Trial < T >> trials, int parallelism, long timeoutMillis) throws InterruptedException {
        if (parallelism < 1 || timeoutMillis < 1) throw new IllegalArgumentException();
        long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(timeoutMillis);
        ExecutorService pool = Executors.newFixedThreadPool(Math.min(parallelism, Math.max(1, trials.size())), r -> {
            Thread t = new Thread(r, "scout-fast-probe"); t.setDaemon(true); return t; });
        CompletionService < T > done = new ExecutorCompletionService < > (pool);
        List < Future < T >> futures = new ArrayList < > ();
        Group group = new Group();
        try {
            for (Trial < T > trial : trials) futures.add(done.submit(() -> {
                try {
                    return trial.run(group); } catch (Exception e) {
                    return null; }
                }));
            for (int i = 0; i < trials.size(); i ++) {
                long left = deadline - System.nanoTime();
                if (left <= 0) return null;
                Future < T > future = done.poll(left, TimeUnit.NANOSECONDS);
                if (future == null) return null;
                try {
                    T result = future.get();
                    if (result != null) return result;
                    } catch (ExecutionException | CancellationException ignored) {
                    }
                }
            return null;
            } finally {
            group.close();
            for (Future < T > f : futures) f.cancel(true);
            pool.shutdownNow();
            }
        }
    }
