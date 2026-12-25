package android.os;

/** Real monotonic timing at the JVM/Android boundary; product code remains unchanged. */
public final class SystemClock {
    private SystemClock() {}
    public static long elapsedRealtime() { return System.nanoTime() / 1_000_000L; }
    public static long uptimeMillis() { return elapsedRealtime(); }
}
