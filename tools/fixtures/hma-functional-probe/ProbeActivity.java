package dev.maplesu.hmafunctionalprobe.r20261219;

import android.app.Activity;
import android.os.Bundle;
import android.os.Process;
import android.os.SystemClock;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.util.Log;
import android.widget.TextView;
import java.io.FileOutputStream;
import java.nio.charset.StandardCharsets;
import org.json.JSONObject;

public final class ProbeActivity extends Activity {
    private static final String TARGET = "dev.maplesu.acceptance.modulevisibility";
    @Override public void onCreate(Bundle saved) {
        super.onCreate(saved);
        JSONObject result = new JSONObject();
        try {
            result.put("fixture", "MapleSU HMA functional probe 20261219");
            result.put("caller", getPackageName());
            result.put("uid", Process.myUid());
            result.put("pid", Process.myPid());
            result.put("elapsedRealtimeMs", SystemClock.elapsedRealtime());
            result.put("target", TARGET);
            PackageManager pm = getPackageManager();
            try {
                result.put("getPackageInfo", pm.getPackageInfo(TARGET, 0).packageName.equals(TARGET));
            } catch (PackageManager.NameNotFoundException missing) {
                result.put("getPackageInfo", false);
                result.put("getPackageInfoReason", missing.getClass().getSimpleName());
            }
            try {
                result.put("getPackageUid", pm.getPackageUid(TARGET, 0));
            } catch (PackageManager.NameNotFoundException missing) {
                result.put("getPackageUid", JSONObject.NULL);
                result.put("getPackageUidReason", missing.getClass().getSimpleName());
            }
            boolean listed = false;
            for (PackageInfo item : pm.getInstalledPackages(0)) {
                if (TARGET.equals(item.packageName)) listed = true;
            }
            result.put("listedTarget", listed);
        } catch (Throwable error) {
            try { result.put("error", error.toString()); } catch (Exception ignored) { }
        }
        String text = result.toString();
        Log.i("MapleHmaProbe", text);
        TextView view = new TextView(this);
        view.setPadding(24, 80, 24, 24);
        view.setTextSize(16);
        view.setText(text);
        setContentView(view);
        try (FileOutputStream file = openFileOutput("result.json", MODE_PRIVATE)) {
            file.write(text.getBytes(StandardCharsets.UTF_8));
        } catch (Exception error) { Log.e("MapleHmaProbe", "Result write failed", error); }
    }
}
