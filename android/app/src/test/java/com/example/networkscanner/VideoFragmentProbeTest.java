package com.example.networkscanner;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

public class VideoFragmentProbeTest {
    @Test
    public void extractsUrlWithEscapedSeparators() {
        String html = "{\"url\":\"https://rr2---sn-abc.googlevideo.com/videoplayback?expire=1\\u0026itag=18\\u0026sig=x\"}";
        String url = VideoFragmentProbe.extractVideoUrl(html);
        assertTrue(url.startsWith("https://rr2---sn-abc.googlevideo.com/videoplayback?"));
        assertTrue(url.contains("&itag=18"));
        assertFalse(url.contains("\\u0026"));
    }

    @Test
    public void extractsUrlWithEscapedSlashes() {
        String html = "\"https:\\/\\/rr1---sn-xyz.googlevideo.com\\/videoplayback?itag=22&x=1\"";
        String url = VideoFragmentProbe.extractVideoUrl(html);
        assertEquals("https://rr1---sn-xyz.googlevideo.com/videoplayback?itag=22&x=1", url);
    }

    @Test
    public void prefersProgressiveItag18OverEarlierFormats() {
        String html = "\"https://rr1---sn-a.googlevideo.com/videoplayback?itag=22&x=1\""
                + "\"https://rr2---sn-b.googlevideo.com/videoplayback?itag=18&x=2\"";
        String url = VideoFragmentProbe.extractVideoUrl(html);
        assertTrue(url.contains("itag=18"));
    }

    @Test
    public void returnsNullWhenPageHasNoVideoUrl() {
        assertNull(VideoFragmentProbe.extractVideoUrl("<html><body>consent page</body></html>"));
        assertNull(VideoFragmentProbe.extractVideoUrl(null));
        assertNull(VideoFragmentProbe.extractVideoUrl(
                "\"https://example.com/videoplayback?itag=18\""));
    }

    @Test
    public void videoOkRequires206Or200AndAtLeastOneMiB() {
        assertTrue(VideoFragmentProbe.videoOk(206, 1024 * 1024));
        assertTrue(VideoFragmentProbe.videoOk(206, 2 * 1024 * 1024));
        assertTrue(VideoFragmentProbe.videoOk(200, 2 * 1024 * 1024));
        assertTrue(VideoFragmentProbe.videoOk(200, 1024 * 1024));
        assertFalse(VideoFragmentProbe.videoOk(206, 4096));
        assertFalse(VideoFragmentProbe.videoOk(206, 1024 * 1024 - 1));
        assertFalse(VideoFragmentProbe.videoOk(200, 4096));
        assertFalse(VideoFragmentProbe.videoOk(403, 2 * 1024 * 1024));
        assertFalse(VideoFragmentProbe.videoOk(404, 2 * 1024 * 1024));
    }

    @Test
    public void fragmentTimeoutPreservesPartialBytesAndCode() throws Exception {
        // 96113: a stall mid-body must report the bytes that did
        // arrive (and the fragment's own status code), not the old
        // thrown-away result that surfaced as watch-page HTTP 200
        // with 0 bytes in every device journal.
        final int partial = 1100000;
        final java.net.ServerSocket server = new java.net.ServerSocket(0, 1, java.net.InetAddress.getByName("127.0.0.1"));
        Thread thread = new Thread(new Runnable() {
            @Override
            public void run() {
                java.net.Socket s = null;
                try {
                    s = server.accept();
                    java.io.InputStream in = s.getInputStream();
                    java.io.ByteArrayOutputStream acc = new java.io.ByteArrayOutputStream();
                    byte[] chunk = new byte[4096];
                    int n;
                    while ((n = in.read(chunk)) >= 0) {
                        acc.write(chunk, 0, n);
                        if (acc.toString().contains("\r\n\r\n")) break;
                        }
                    java.io.OutputStream out = s.getOutputStream();
                    out.write(("HTTP/1.1 206 Partial Content\r\nContent-Length: 2097152\r\nContent-Type: video/mp4\r\n\r\n").getBytes("ISO-8859-1"));
                    out.write(new byte[partial]);
                    out.flush();
                    // Stall: hold the socket open well past the
                    // client's read timeout.
                    try { Thread.sleep(15000); } catch (InterruptedException ignored) { }
                    } catch (Exception ignored) {
                } finally {
                    if (s != null) {
                        try { s.close(); } catch (Exception ignored) { }
                        }
                    }
                }
            });
        thread.setDaemon(true);
        thread.start();
        int savedTimeout = VideoFragmentProbe.fragmentReadTimeoutMs;
        VideoFragmentProbe.fragmentReadTimeoutMs = 400;
        try {
            VideoFragmentProbe.FragmentResult r = VideoFragmentProbe.fetchFragment(
                    "http://127.0.0.1:" + server.getLocalPort() + "/videoplayback?x=1",
                    java.net.Proxy.NO_PROXY, null, true, "ua", "ref");
            assertEquals(206, r.code);
            assertTrue(r.timedOut);
            assertTrue("partial bytes preserved, got " + r.bytes, r.bytes >= partial);
            assertTrue(VideoFragmentProbe.videoOk(r.code, r.bytes));
            } finally {
            VideoFragmentProbe.fragmentReadTimeoutMs = savedTimeout;
            server.close();
            }
        }
}
