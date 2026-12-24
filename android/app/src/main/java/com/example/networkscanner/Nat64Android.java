package com.example.networkscanner;
import android.net.*;
/** Research only: no probe or VpnService modification. Caller must hold ACCESS_NETWORK_STATE. */ final class Nat64Android {
    static String findPrefix(ConnectivityManager cm, Network expected) {
        if (android.os.Build.VERSION.SDK_INT < 30 || cm == null || expected == null) return null;
        try {
            if (!expected.equals(cm.getActiveNetwork())) return null;
            NetworkCapabilities caps = cm.getNetworkCapabilities(expected);
            if (caps == null || caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) return null;
            LinkProperties lp = cm.getLinkProperties(expected);
            if (lp == null) return null;
            IpPrefix p = lp.getNat64Prefix();
            if (p == null || p.getPrefixLength() != 96) return null;
            String host = p.getAddress().getHostAddress();
            Nat64Direct.prefix(host, p.getPrefixLength());
            if (!expected.equals(cm.getActiveNetwork())) return null;
            return host;
            } catch (SecurityException e) {
            return null;
            } catch (Exception e) {
            return null;
            }
        }
    }
