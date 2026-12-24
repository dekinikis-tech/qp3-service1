package com.example.networkscanner;
import java.util.*;
import java.util.concurrent.TimeUnit;
/** Isolated recovery planner. Applies only individually verified candidates. */ final class TelegramRecovery {
    interface Ops {
        void apply(List < TelegramAuto.Choice > choices) throws Exception;
        List < TelegramAuto.Choice > verify(List < TelegramAuto.Choice > choices) throws Exception;
        boolean cancelled();
        long now();
        }
    static boolean same(TelegramAuto.Choice a, TelegramAuto.Choice b) {
        return a.method == b.method && a.ip.equals(b.ip);
        }
    static boolean contains(List < TelegramAuto.Choice > list, TelegramAuto.Choice choice) {
        for (TelegramAuto.Choice x : list) if (same(x, choice)) return true;
        return false;
        }
    static boolean containsAll(List < TelegramAuto.Choice > v, List < TelegramAuto.Choice > required) {
        for (TelegramAuto.Choice c : required) if (!contains(v, c)) return false;
        return true;
        }
    static List < TelegramAuto.Choice > run(List < TelegramAuto.Choice > selected, List < TelegramAuto.Choice > individual, int maxRetries, long deadlineNanos, Ops ops) throws Exception {
        ArrayList < TelegramAuto.Choice > initial = new ArrayList < > (selected);
        if (ops.cancelled()) return Collections.emptyList();
        ArrayList < TelegramAuto.Choice > accepted = new ArrayList < > ();
        List < TelegramAuto.Choice > verified = ops.verify(initial);
        for (TelegramAuto.Choice c : initial) if (contains(verified, c)) accepted.add(c);
        // Remove unverified entries before trying alternatives, preserving working entries.
        if (accepted.size() != initial.size()) ops.apply(new ArrayList < > (accepted));
        int attempts = 0;
        for (TelegramAuto.Choice failed : initial) {
            if (contains(accepted, failed)) continue;
            for (TelegramAuto.Choice alternative : individual) {
                if (ops.cancelled() || attempts >= maxRetries || ops.now() >= deadlineNanos) break;
                if (!alternative.ip.equals(failed.ip) || same(alternative, failed)) continue;
                ArrayList < TelegramAuto.Choice > trial = new ArrayList < > (accepted);
                trial.add(alternative);
                attempts ++;
                boolean success = false;
                try {
                    ops.apply(trial);
                    if (!ops.cancelled()) {
                        List < TelegramAuto.Choice > got = ops.verify(trial);
                        success = containsAll(got, trial);
                        }
                    } finally {
                    if (!success) ops.apply(new ArrayList < > (accepted));
                    }
                if (success) {
                    accepted = trial;
                    break;
                    }
                }
            if (ops.cancelled() || attempts >= maxRetries || ops.now() >= deadlineNanos) break;
            }
        return accepted;
        }
    }
