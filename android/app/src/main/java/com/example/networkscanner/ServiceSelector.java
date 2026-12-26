package com.example.networkscanner;
import java.util.*;
import java.util.concurrent.*;
/** Laboratory only. Independent winners; candidates never mutate active VPN state. */ public final class ServiceSelector {
    public enum Service {
        YOUTUBE, DISCORD }
    public interface Probe {
        boolean check(Service service, int profile, FastProbe.Group group) throws Exception;
        }
    public static final class Selection {
        public final int youtube, discord;
        public final int completed;
        public final boolean timedOut;
        public final List < Integer > youtubePassed, discordPassed;
        Selection(int y, int d, int c, boolean t) {
            this(y, d, c, t, y < 0 ? Collections.emptyList() : Collections.singletonList(y), d < 0 ? Collections.emptyList() : Collections.singletonList(d));
            }
        Selection(int y, int d, int c, boolean t, List < Integer > ys, List < Integer > ds) {
            youtube = y;
            discord = d;
            completed = c;
            timedOut = t;
            youtubePassed = Collections.unmodifiableList(new ArrayList < > (ys));
            discordPassed = Collections.unmodifiableList(new ArrayList < > (ds));
            }
        }
    static final class Result {
        final Service service;
        final int profile;
        final boolean passed;
        final long elapsed;
        Result(Service s, int p, boolean ok, long n) {
            service = s;
            profile = p;
            passed = ok;
            elapsed = n;
            }
        }
    public static Selection select(int count, int threads, long millis, Probe probe) throws InterruptedException {
        if (count < 1 || count > 64 || threads < 1 || threads > 16 || millis < 1 || millis > 60000) throw new IllegalArgumentException();
        long end = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(millis);
        int yt = - 1, dc = - 1, completed = 0;
        long ytTime = Long.MAX_VALUE, dcTime = Long.MAX_VALUE;
        boolean timed = false;
        ExecutorService exec = Executors.newFixedThreadPool(threads, r -> {
            Thread t = new Thread(r, "scout-service-probe"); t.setDaemon(true); return t; });
        List < Result > passed = new ArrayList < > ();
        CompletionService < Result > done = new ExecutorCompletionService < > (exec);
        ArrayList < Future < Result >> jobs = new ArrayList < > ();
        FastProbe.Group resources = new FastProbe.Group();
        try {
            for (int p = 0; p < count; p ++) for (Service service : Service.values()) {
                final int index = p;
                final Service svc = service;
                jobs.add(done.submit(() -> {
                    long start = System.nanoTime(); try {
                        return new Result(svc, index, probe.check(svc, index, resources), System.nanoTime() - start); } catch (Exception e) {
                        return new Result(svc, index, false, System.nanoTime() - start); }
                    }));
                } while (completed < jobs.size()) {
                long left = end - System.nanoTime();
                if (left <= 0) {
                    timed = true;
                    break;
                    }
                Future < Result > f = done.poll(left, TimeUnit.NANOSECONDS);
                if (f == null) {
                    timed = true;
                    break;
                    }
                completed ++;
                try {
                    Result r = f.get();
                    if (r.passed) {
                        passed.add(r);
                        if (r.service == Service.YOUTUBE && (r.elapsed < ytTime || (r.elapsed == ytTime && r.profile < yt))) {
                            yt = r.profile;
                            ytTime = r.elapsed;
                            } else if (r.service == Service.DISCORD && (r.elapsed < dcTime || (r.elapsed == dcTime && r.profile < dc))) {
                            dc = r.profile;
                            dcTime = r.elapsed;
                            }
                        }
                    } catch (ExecutionException | CancellationException ignored) {
                    }
                // Bad-window abort (96090): eight completions with
                // no pass at all means the network moment is
                // hostile; burning the full budget only delays the
                // fallback selection and startup with it.
                if (passed.isEmpty() && completed >= 8) {
                    timed = true;
                    break;
                    }
                // Good-window early exit (96095): once a candidate
                // passed and a reasonable sample completed, the
                // remaining budget only re-measures slower methods
                // (96094 journal: winner at ~1s, selection still
                // burned the full 20s budget).
                if (!passed.isEmpty() && completed >= 10) {
                    timed = true;
                    break;
                    }
                }
            passed.sort((a, b) -> {
                int x = Long.compare(a.elapsed, b.elapsed); return x != 0 ? x : Integer.compare(a.profile, b.profile); });
            List < Integer > ys = new ArrayList < > (), ds = new ArrayList < > ();
            for (Result r : passed) (r.service == Service.YOUTUBE ? ys : ds).add(r.profile);
            return new Selection(yt, dc, completed, timed, ys, ds);
            } finally {
            resources.close();
            for (Future < ? > job : jobs) job.cancel(true);
            exec.shutdownNow();
            }
        }
    }
