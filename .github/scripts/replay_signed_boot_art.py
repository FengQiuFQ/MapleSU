"""Replay the pinned, R8-compiled production APK's real raw-boot preparation on Android ART."""
import argparse
import gzip
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import zipfile

ROOT = Path(__file__).resolve().parents[2]
APK_SHA = "0939a52ee62852b4d6f364371cfdade1da19cd284b385591c579743932e8178a"
JAVA = r'''package dev.maplesu.fixture;

import android.app.Activity;
import android.app.Instrumentation;
import android.content.Context;
import android.content.ContextWrapper;
import android.content.res.AssetManager;
import android.os.Bundle;
import dalvik.system.DexClassLoader;
import java.io.*;
import java.lang.reflect.*;
import org.json.*;

public final class Replay extends Instrumentation {
    private Bundle arguments;
    @Override public void onCreate(Bundle arguments) { this.arguments = arguments; start(); }
    @Override public void onStart() {
        JSONObject report = new JSONObject();
        Bundle result = new Bundle();
        try {
            String apk = arguments.getString("apk");
            File boot = new File(arguments.getString("boot"));
            Context base = getTargetContext();
            ClassLoader loader = new DexClassLoader(apk, base.getCodeCacheDir().getPath(), null,
                getClass().getClassLoader());
            AssetManager assets = AssetManager.class.getDeclaredConstructor().newInstance();
            Method add = AssetManager.class.getDeclaredMethod("addAssetPath", String.class);
            add.setAccessible(true);
            if (((Integer)add.invoke(assets, apk)) == 0) throw new IOException("APK_ASSET_PATH_FAILED");
            Context context = new ContextWrapper(base) {
                @Override public AssetManager getAssets() { return assets; }
                @Override public Context getApplicationContext() { return this; }
                @Override public File getFilesDir() {
                    File path = new File(base.getFilesDir(), "production-replay"); path.mkdirs(); return path;
                }
            };
            // Fixed by the exact signed APK's own mapping.txt and DEX method descriptors.
            // This invokes the optimized UltraKernelFlow(Context).prepareTarget(...) itself.
            Class<?> flowClass = Class.forName("sv0", true, loader);
            Constructor<?> constructor = flowClass.getDeclaredConstructor(Context.class);
            constructor.setAccessible(true);
            Object flow = constructor.newInstance(context);
            Method prepare = null;
            for (Method method : flowClass.getDeclaredMethods()) {
                Class<?>[] types = method.getParameterTypes();
                if (method.getName().equals("d") && types.length == 5 &&
                    types[0] == File.class && types[1] == String.class) prepare = method;
            }
            if (prepare == null) throw new NoSuchMethodException("PINNED_APK_PREPARE_TARGET");
            prepare.setAccessible(true);
            StringBuilder notices = new StringBuilder();
            Class<?> callback = prepare.getParameterTypes()[4];
            Object listener = Proxy.newProxyInstance(loader, new Class<?>[]{callback}, (proxy, method, args) -> {
                if (method.getName().equals("invoke") && args != null && args.length > 0)
                    notices.append(String.valueOf(args[0])).append("\n");
                return null;
            });
            Object prepared = prepare.invoke(flow, boot, "generated", null, null, listener);
            if (prepared == null) throw new IOException("EMPTY_PRODUCTION_PREPARATION");
            report.put("ok", true);
            report.put("notices", notices.toString());
            report.put("preparationClass", prepared.getClass().getName());
        } catch (Throwable error) {
            while (error instanceof InvocationTargetException && error.getCause() != null) error = error.getCause();
            StringWriter trace = new StringWriter(); error.printStackTrace(new PrintWriter(trace));
            try { report.put("ok", false); report.put("error", error.toString()); report.put("stack", trace.toString()); }
            catch (JSONException ignored) { throw new AssertionError(ignored); }
        }
        try {
            File target = new File(getTargetContext().getFilesDir(), "replay.json");
            try (FileOutputStream output = new FileOutputStream(target)) {
                output.write(report.toString(2).getBytes("UTF-8"));
            }
            result.putString("stream", report.toString(2));
        } catch (Exception error) { throw new AssertionError(error); }
        finish(Activity.RESULT_OK, result);
    }
}
'''


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--apk", type=Path, required=True)
    parser.add_argument("--fixture", type=Path, required=True)
    parser.add_argument("--fixture-id", required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=False)
    if hashlib.sha256(args.apk.read_bytes()).hexdigest() != APK_SHA:
        raise ValueError("REPORTED_APK_IDENTITY_CHANGED")
    identity = json.loads((ROOT / ".github/boot-regression-inputs.json").read_bytes())[args.fixture_id]
    packed = args.fixture.read_bytes()
    if hashlib.sha256(packed).hexdigest() != identity["sha256"]:
        raise ValueError("ART_FIXTURE_CHANGED")
    raw = gzip.decompress(packed)
    if hashlib.sha256(raw).hexdigest() != identity["image"]["sha256"]:
        raise ValueError("ART_BOOT_CHANGED")
    boot = out / "input-boot.img"
    boot.write_bytes(raw)
    android = Path(os.environ["ANDROID_HOME"])
    build_tools = android / "build-tools/37.0.0"
    android_jar = android / "platforms/android-37.0/android.jar"
    source = out / "src/dev/maplesu/fixture/Replay.java"
    source.parent.mkdir(parents=True)
    source.write_text(JAVA, encoding="utf-8")
    manifest = out / "AndroidManifest.xml"
    manifest.write_text('''<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="dev.maplesu.fixture">
    <uses-sdk android:minSdkVersion="26" android:targetSdkVersion="28"/>
    <application android:debuggable="true" android:largeHeap="true"/>
    <instrumentation android:name=".Replay" android:targetPackage="dev.maplesu.fixture"/>
</manifest>''', encoding="utf-8")
    classes, dex = out / "classes", out / "dex"
    classes.mkdir(); dex.mkdir()
    def run(command, name, timeout=180):
        completed = subprocess.run(list(map(str, command)), capture_output=True, timeout=timeout)
        (out / (name + ".log")).write_bytes(completed.stdout + completed.stderr)
        if completed.returncode:
            raise RuntimeError(f"ART_HARNESS_{name.upper()}_FAILED:{completed.returncode}")
        return completed.stdout
    run(["javac", "--release", "17", "-classpath", android_jar, "-d", classes, source], "javac")
    run([build_tools / "d8", "--lib", android_jar, "--min-api", "26", "--output", dex,
         *classes.rglob("*.class")], "d8")
    unsigned = out / "unsigned.apk"
    run([build_tools / "aapt2", "link", "-I", android_jar, "--manifest", manifest, "-o", unsigned], "aapt")
    with zipfile.ZipFile(unsigned, "a") as archive:
        archive.write(dex / "classes.dex", "classes.dex")
    key = out / "fixture.jks"
    run(["keytool", "-genkeypair", "-keystore", key, "-storepass", "fixture123", "-keypass", "fixture123",
         "-alias", "fixture", "-keyalg", "RSA", "-keysize", "2048", "-validity", "2", "-dname", "CN=MapleSU Fixture"], "keytool")
    harness = out / "fixture.apk"
    run([build_tools / "apksigner", "sign", "--ks", key, "--ks-key-alias", "fixture", "--ks-pass", "pass:fixture123",
         "--key-pass", "pass:fixture123", "--out", harness, unsigned], "sign")
    run(["adb", "install", "-r", harness], "install")
    run(["adb", "push", args.apk, "/data/local/tmp/production.apk"], "push-apk")
    run(["adb", "shell", "chmod", "0444", "/data/local/tmp/production.apk"], "read-only-dex")
    run(["adb", "push", boot, "/data/local/tmp/input-boot.img"], "push-boot")
    run(["adb", "shell", "am", "instrument", "-w", "-e", "apk", "/data/local/tmp/production.apk", "-e", "boot",
         "/data/local/tmp/input-boot.img", "dev.maplesu.fixture/.Replay"], "instrument", timeout=300)
    reply = run(["adb", "exec-out", "run-as", "dev.maplesu.fixture", "cat", "files/replay.json"], "readback")
    report = json.loads(reply)
    report.update(apkSha256=APK_SHA, inputSha256=identity["image"]["sha256"],
                  actualSignedDex=True, actualProductionFlow=True, platform="Android ART x86_64 emulator",
                  deviceExecuted=False, targetKernelExecuted=False)
    (out / "RESULT.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2), flush=True)
    boot.unlink()
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
