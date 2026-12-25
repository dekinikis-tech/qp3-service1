package com.example.networkscanner;
/** One bounded re-check, with a longer timeout, for probes that stalled at the TLS or HTTP stage. Success still requires two fresh full passes afterwards; earlier local-stage failures are not retried. */ final class LateProbeRetry {
    interface Check {
        boolean run(int timeoutMs) throws Exception;
        }
    interface Listener {
        void lateRetry(String phase);
        }
    static boolean twice(Check check, Listener listener, FastProbe.Group group) throws Exception {
        try {
            return check.run(2800) && check.run(2800);
            } catch (QuickStrategy.ProbeTimeout e) {
            if (group.cancelled() || !("HTTP заголовки".equals(e.phase) || "HTTP тело".equals(e.phase) || "TLS handshake".equals(e.phase))) throw e;
            listener.lateRetry(e.phase);
            // An earlier response is not reused: both probes must succeed after retry.
            return check.run(7000) && check.run(7000);
            }
        }
    }
