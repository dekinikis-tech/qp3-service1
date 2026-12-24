package com.example.networkscanner;
/** Separate full-process profiles, not a combination of methods from different profiles. */ final class ScoutProfiles {
    static final String[] NAMES = {
        "TLS-запись", "Разделение SNI", "OOB + TLS", "Disorder", "Каскад Disorder", "Каскад OOB", "Расширенный каскад" };
    static final String[] [] FLAGS = {
        {
            "--tlsrec", "1+s" }, {
            "--split", "1+s" }, {
            "--oob", "1", "--tlsrec", "3+s" }, {
            "--disorder", "1" }, {
            "-d1", "-d3+s", "-s6+s", "-d9+s", "-s12+s", "-d15+s", "-s20+s", "-d25+s", "-s30+s", "-d35+s", "-r1+s", "-S", "-a1", "-As", "-d1", "-d3+s", "-s6+s", "-d9+s", "-s12+s", "-d15+s", "-s20+s", "-d25+s", "-s30+s", "-d35+s", "-S", "-a1" }, {
            "-q1+s", "-s25+s", "-o5+s", "-As" }, {
            "-Ku", "-a1", "-An", "-d1", "-s0+s", "-d3+s", "-s6+s", "-d9+s", "-s12+s", "-d15+s", "-s20+s", "-d25+s", "-s30+s", "-d35+s", "-At,r,s", "-s1", "-q1", "-At,r,s", "-s5", "-o25000+s", "-At,r,s", "-o1", "-d1", "-r1+s", "-t10", "-b1500", "-s0+s", "-d3+s", "-At,r,s", "-f-1", "-r1+s", "-At,r,s", "-s1", "-o1+s", "-s-1" }
        };
    static boolean valid(int index) {
        return index >= 0 && index < FLAGS.length;
        }
    }
