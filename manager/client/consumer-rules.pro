# SuSession keeps the caller-owned Binder referenced for the whole session so the
# Root side's linkToDeath does not fire on a false client death. The field is
# intentionally write-only in source; a minifying consumer must not drop it.
-keepclassmembers class dev.maplesu.client.SuSession {
    private android.os.IBinder owner;
}
