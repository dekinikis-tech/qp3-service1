package com.example.networkscanner;
import java.util.*;
/** Chooses only methods checked in the combined active chain, independently by service. */ final class FinalChainSelector {
    enum Verdict {
        PASS, FAIL, NOT_TESTED }
    interface Ops {
        void install(int youtube, int discord) throws Exception;
        boolean check(ServiceSelector.Service service) throws Exception;
        boolean cancelled();
        }
    static final class Result {
        final int youtube, discord;
        final Verdict youtubeStatus, discordStatus;
        final int installs;
        Result(int y, int d, Verdict ys, Verdict ds, int n) {
            youtube = y;
            discord = d;
            youtubeStatus = ys;
            discordStatus = ds;
            installs = n;
            }
        }
    /** Re-check both services after every installation: changing one may alter the other. */ static Result select(List < Integer > ys, List < Integer > ds, int limit, Ops op) throws Exception {
        if (limit < 1) throw new IllegalArgumentException();
        List < Integer > y = ys.isEmpty() ? Collections.singletonList(- 1) : ys;
        List < Integer > d = ds.isEmpty() ? Collections.singletonList(- 1) : ds;
        int installs = 0, bestY = - 1, bestD = - 1, bestScore = - 1;
        Verdict by = Verdict.NOT_TESTED, bd = Verdict.NOT_TESTED;
        outer : for (int yi : y) for (int di : d) {
            if (installs >= limit || op.cancelled()) break outer;
            op.install(yi, di);
            installs ++;
            Verdict vy = yi < 0 ? Verdict.NOT_TESTED : (op.check(ServiceSelector.Service.YOUTUBE) ? Verdict.PASS : Verdict.FAIL);
            if (op.cancelled()) break outer;
            Verdict vd = di < 0 ? Verdict.NOT_TESTED : (op.check(ServiceSelector.Service.DISCORD) ? Verdict.PASS : Verdict.FAIL);
            int score = (vy == Verdict.PASS ? 1 : 0) + (vd == Verdict.PASS ? 1 : 0);
            if (score > bestScore) {
                bestScore = score;
                bestY = yi;
                bestD = di;
                by = vy;
                bd = vd;
                }
            if (score == 2) return new Result(yi, di, vy, vd, installs);
            }
        if (op.cancelled()) throw new InterruptedException("cancelled");
        // No installation is performed here. Caller must install this candidate and
        // revalidate after installation; transient failures cannot be called success.
        return new Result(bestY, bestD, by, bd, installs);
        }
    }
