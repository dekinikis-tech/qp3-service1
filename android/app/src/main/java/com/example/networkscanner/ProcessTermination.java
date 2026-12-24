package com.example.networkscanner;
import java.io.IOException;
import java.util.concurrent.TimeUnit;
/** Stop a child and confirm its exit before reusing its listening ports. */
final class ProcessTermination {
    static void stop(Process p, long timeoutMillis) throws IOException, InterruptedException {
        if (p == null || !p.isAlive()) return;
        long timeout = Math.max(1, timeoutMillis);
        try {
            p.destroy();
            if (p.waitFor(timeout, TimeUnit.MILLISECONDS)) return;
            p.destroyForcibly();
            if (p.waitFor(timeout, TimeUnit.MILLISECONDS)) return;
            // A single destroyForcibly() followed by no wait is not enough: the
            // child may still hold its listening port when the caller moves on.
            p.destroyForcibly();
            if (!p.waitFor(timeout, TimeUnit.MILLISECONDS)) throw new IOException("Процесс не завершился после принудительной остановки");
            } catch (InterruptedException e) {
            p.destroyForcibly();
            long end = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(timeout);
            boolean interrupted = true;
            while (p.isAlive() && System.nanoTime() < end) {
                try {
                    p.waitFor(50, TimeUnit.MILLISECONDS);
                    } catch (InterruptedException ignored) {
                    }
                }
            if (interrupted) Thread.currentThread().interrupt();
            throw e;
            }
        }
    }
