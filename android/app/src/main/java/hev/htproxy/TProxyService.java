package hev.htproxy;
/**
 * JNI binding shipped inside hev-socks5-tunnel.aar.
 *
 * src/hev-jni.c registers its natives to this exact class when the library is
 * loaded (JNI_OnLoad -> FindClass(PKGNAME "/" CLSNAME) + RegisterNatives), with
 * PKGNAME/CLSNAME defaulting to hev/htproxy + TProxyService. Renaming or
 * repackaging this class therefore requires rebuilding the library with other
 * PKGNAME/CLSNAME values (see Application.mk) instead of editing this file.
 */ public final class TProxyService {
    private TProxyService() {
        }
    /** Simple name of the failure that prevented loading the native tunnel
        library, or null when it loaded. Lets callers report a readable
        startup error instead of dying with ExceptionInInitializerError
        (e.g. lib-stripped smoke APK, or a device of another ABI). */
    public static final String LOAD_ERROR;
    static {
        String error;
        try {
            System.loadLibrary("hev-socks5-tunnel");
            error = null;
            } catch (Throwable t) {
            error = t.getClass().getSimpleName();
            }
        LOAD_ERROR = error;
        }
    public static native boolean TProxyStartService(String config_path, int fd);
    public static native boolean TProxyStopService();
    public static native boolean TProxyIsRunning();
    public static native long[] TProxyGetStats();
    }
