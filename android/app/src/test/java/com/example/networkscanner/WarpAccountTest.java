package com.example.networkscanner;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import java.io.File;
import java.nio.file.Files;

import org.junit.Test;

public class WarpAccountTest {
    private static byte[] hex(String s) {
        byte[] out = new byte[s.length() / 2];
        for (int i = 0; i < out.length; i++) {
            out[i] = (byte) Integer.parseInt(s.substring(i * 2, i * 2 + 2), 16);
        }
        return out;
    }

    private static String hex(byte[] b) {
        StringBuilder sb = new StringBuilder();
        for (byte x : b) {
            sb.append(String.format("%02x", x));
        }
        return sb.toString();
    }

    // RFC 7748 section 6.1 test vectors.
    @Test public void x25519AlicePublic() {
        byte[] alice = hex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
        assertEquals("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a",
            hex(WarpAccount.publicKey(alice)));
    }

    @Test public void x25519SharedSecret() {
        byte[] alice = hex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
        byte[] bobPub = hex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
        assertEquals("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742",
            hex(WarpAccount.x25519(alice, bobPub)));
    }

    @Test public void outboundJsonShape() {
        WarpAccount.Account a = new WarpAccount.Account();
        a.secretKey = "AAAA";
        a.v4 = "172.16.0.2";
        a.v6 = "fd01:db8::2";
        a.peerKey = "bmXOCg==";
        a.endpoint = "engage.cloudflareclient.com:2408";
        a.r0 = 17;
        a.r1 = 29;
        a.r2 = 43;
        String j = WarpAccount.buildOutboundJson(a);
        assertTrue(j.contains("\"tag\":\"warp\""));
        assertTrue(j.contains("\"protocol\":\"wireguard\""));
        assertTrue(j.contains("\"secretKey\":\"AAAA\""));
        assertTrue(j.contains("\"172.16.0.2\""));
        assertTrue(j.contains("\"fd01:db8::2\""));
        assertTrue(j.contains("\"noKernelTun\":true"));
        assertTrue(j.contains("\"reserved\":[17,29,43]"));
        assertTrue(j.contains("\"endpoint\":\"engage.cloudflareclient.com:2408\""));
        assertTrue(j.contains("\"publicKey\":\"bmXOCg==\""));
    }

    @Test public void cachedMissingIsNull() throws Exception {
        File dir = Files.createTempDirectory("warp-test").toFile();
        assertNull(WarpAccount.cached(dir));
    }

    // Live API shape (lab-verified 2026-12-29): host already carries the
    // port; v4/v6 carry a ":0" placeholder. 96167 bug appended :2408 again.
    @Test public void endpointFromPartsLiveShape() {
        // IPv4 literal preferred over hostname (Android xray resolver).
        assertEquals("162.159.192.3:2408",
            WarpAccount.endpointFromParts("engage.cloudflareclient.com:2408",
                "162.159.192.3:0", "[2606:4700:d0::a29f:c003]:0", 0, 2408));
        assertEquals("162.159.192.3:500",
            WarpAccount.endpointFromParts("", "162.159.192.3:500", "", 0, 2408));
        assertEquals("162.159.192.3:2408",
            WarpAccount.endpointFromParts("", "162.159.192.3", "", 0, 2408));
        assertEquals("162.159.192.3:2408",
            WarpAccount.endpointFromParts("", "162.159.192.3:0", "", 0, 2408));
        assertEquals("engage.cloudflareclient.com:2408",
            WarpAccount.endpointFromParts("engage.cloudflareclient.com", "", "", 0, 2408));
        assertEquals("engage.cloudflareclient.com:2408",
            WarpAccount.endpointFromParts("", "", "", 0, 2408));
    }

    // Embedded per-build fallback account (assets/warp-fallback.json),
    // generated in CI at build time; same schema as the cache file.
    @Test public void assetFallbackParses() throws Exception {
        String json = "{\"secretKey\":\"AAAA\",\"v4\":\"172.16.0.2\","
            + "\"v6\":\"2606:4700:110::2\",\"peerKey\":\"bmXOCg==\","
            + "\"endpoint\":\"162.159.192.3:2408\",\"r0\":0,\"r1\":0,\"r2\":0}";
        WarpAccount.Account a = WarpAccount.assetFallback(
            new java.io.ByteArrayInputStream(json.getBytes(java.nio.charset.StandardCharsets.UTF_8)));
        assertTrue(a != null);
        assertEquals("162.159.192.3:2408", a.endpoint);
        assertEquals("172.16.0.2", a.v4);
        assertTrue(WarpAccount.buildOutboundJson(a).contains("\"publicKey\":\"bmXOCg==\""));
        assertNull(WarpAccount.assetFallback(new java.io.ByteArrayInputStream(new byte[0])));
        assertNull(WarpAccount.fromJson("{}"));
        assertNull(WarpAccount.fromJson(null));
    }

    // Hostname endpoints leave the tunnel dead on-device (96178 journal);
    // such accounts are treated as absent so a fresh one takes over.
    @Test public void hostnameEndpointRejected() throws Exception {
        String js = "{\"secretKey\":\"AAAA\",\"v4\":\"172.16.0.2\",\"v6\":\"\","
            + "\"peerKey\":\"bmXOCg==\",\"endpoint\":\"engage.cloudflareclient.com:2408\",\"r0\":0,\"r1\":0,\"r2\":0}";
        assertNull(WarpAccount.fromJson(js));
        assertNull(WarpAccount.assetFallback(new java.io.ByteArrayInputStream(
            js.getBytes(java.nio.charset.StandardCharsets.UTF_8))));
        String ip = js.replace("engage.cloudflareclient.com:2408", "162.159.192.3:2408");
        assertTrue(WarpAccount.fromJson(ip) != null);
    }
}
