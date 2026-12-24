package com.example.networkscanner;
/** Bounded pre-tunnel retry of Gateway strategy, with rollback on failure. */ final class GatewayRecovery {
    interface Ops {
        void ensureRunning() throws Exception;
        void install(int method) throws Exception;
        boolean verify() throws Exception;
        long now();
        }
    static final class Result {
        final int method;
        final boolean verified;
        final int retries;
        Result(int m, boolean v, int r) {
            method = m;
            verified = v;
            retries = r;
            }
        }
    static Result run(int original, int[] order, long budgetNanos, Ops ops) throws Exception {
        ops.ensureRunning();
        if (ops.verify()) return new Result(original, true, 0);
        long start = ops.now();
        int attempts = 0;
        try {
            for (int method : order) {
                if (method == original) continue;
                ops.ensureRunning();
                if (ops.now() - start >= budgetNanos) break;
                attempts ++;
                ops.install(method);
                ops.ensureRunning();
                if (ops.verify()) return new Result(method, true, attempts);
                }
            } catch (Exception failure) {
            if (attempts > 0) try {
                ops.ensureRunning();
                ops.install(original);
                } catch (Exception rollbackFailure) {
                failure.addSuppressed(rollbackFailure);
                }
            throw failure;
            }
        ops.ensureRunning();
        if (attempts > 0) ops.install(original);
        return new Result(original, false, attempts);
        }
    }
