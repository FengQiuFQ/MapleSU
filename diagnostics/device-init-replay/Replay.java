package dev.maplesu.acceptance.image;

import android.app.Activity;
import android.app.Instrumentation;
import android.content.Context;
import android.content.ContextWrapper;
import android.content.res.AssetManager;
import android.os.Bundle;
import dalvik.system.DexClassLoader;
import java.io.*;
import java.lang.reflect.*;
import java.nio.file.Files;
import java.security.MessageDigest;
import org.json.JSONObject;

/** Runs only the signed APK's file producer and its exact inverse; no SDK or root command. */
public final class Replay extends Instrumentation {
    private Bundle arguments;
    @Override public void onCreate(Bundle value) { arguments = value; start(); }

    private String required(String key) {
        String value = arguments.getString(key);
        if (value == null || value.isEmpty()) throw new IllegalArgumentException(key);
        return value;
    }
    private static String sha(File file) throws Exception {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        try (InputStream input = new FileInputStream(file)) {
            byte[] bytes = new byte[65536];
            for (int count; (count = input.read(bytes)) != -1;) digest.update(bytes, 0, count);
        }
        StringBuilder out = new StringBuilder();
        for (byte value : digest.digest()) out.append(String.format("%02x", value & 255));
        return out.toString();
    }
    private static Field field(Class<?> type, String name) throws Exception {
        for (Class<?> at = type; at != null; at = at.getSuperclass()) {
            try { Field found = at.getDeclaredField(name); found.setAccessible(true); return found; }
            catch (NoSuchFieldException ignored) { }
        }
        throw new NoSuchFieldException(type.getName() + "." + name);
    }
    @Override public void onStart() {
        JSONObject report = new JSONObject();
        Bundle result = new Bundle();
        try {
            File apk = new File(required("apk")), input = new File(required("input"));
            String inputSha = sha(input), apkSha = sha(apk);
            if (!inputSha.equals(required("inputSha")) || !apkSha.equals(required("apkSha")))
                throw new IOException("INPUT_IDENTITY_CHANGED");
            Context base = getTargetContext();
            DexClassLoader loader = new DexClassLoader(apk.getPath(), base.getCodeCacheDir().getPath(), null,
                getClass().getClassLoader());
            AssetManager assets = AssetManager.class.getDeclaredConstructor().newInstance();
            Method add = AssetManager.class.getDeclaredMethod("addAssetPath", String.class);
            add.setAccessible(true);
            if (((Integer)add.invoke(assets, apk.getPath())) == 0) throw new IOException("APK_ASSET_PATH_FAILED");
            File work = new File(base.getFilesDir(), "production-r48");
            if (!work.mkdir()) throw new IOException("ORIGINAL_OPERATION_WORKSPACE_EXISTS");
            Context context = new ContextWrapper(base) {
                @Override public AssetManager getAssets() { return assets; }
                @Override public Context getApplicationContext() { return this; }
                @Override public File getFilesDir() { return work; }
            };
            Class<?> flowClass = Class.forName(required("flowClass"), true, loader);
            Constructor<?> constructor = flowClass.getDeclaredConstructor(Context.class);
            constructor.setAccessible(true);
            Object flow = constructor.newInstance(context);
            Method prepare = null;
            for (Method method : flowClass.getDeclaredMethods()) {
                Class<?>[] types = method.getParameterTypes();
                if (method.getName().equals(required("prepareMethod")) && types.length == 5 &&
                        types[0] == File.class && types[1] == String.class) {
                    if (prepare != null) throw new IOException("AMBIGUOUS_PRODUCTION_PREPARE");
                    prepare = method;
                }
            }
            if (prepare == null) throw new NoSuchMethodException("EXACT_SIGNED_APK_PREPARE");
            prepare.setAccessible(true);
            StringBuilder notices = new StringBuilder();
            Object listener = Proxy.newProxyInstance(loader, new Class<?>[]{prepare.getParameterTypes()[4]},
                (proxy, method, args) -> {
                    if (method.getName().equals("invoke") && args != null && args.length > 0)
                        notices.append(String.valueOf(args[0])).append("\n");
                    return null;
                });
            Class<?> producer = Class.forName(required("producerClass"), true, loader);
            Object deployment = null;
            File currentImage = null;
            String currentSha = null;
            byte[] currentRecord = null;
            Method readNamespace = null;
            if (arguments.containsKey("namespaceImage")) {
                currentImage = new File(required("namespaceImage"));
                currentSha = sha(currentImage);
                if (!currentSha.equals(required("namespaceImageSha"))) throw new IOException("CURRENT_INPUT_CHANGED");
                readNamespace = producer.getDeclaredMethod(required("namespaceReadMethod"), File.class);
                readNamespace.setAccessible(true);
                currentRecord = (byte[])readNamespace.invoke(null, currentImage);
                if (currentRecord == null) throw new IOException("CURRENT_PUBLIC_NAMESPACE_MISSING");
                Class<?> companion = Class.forName(required("namespaceCompanionClass"), true, loader);
                Class<?> namespace = prepare.getParameterTypes()[3];
                Method decode = companion.getDeclaredMethod(required("namespaceDecodeMethod"), byte[].class);
                decode.setAccessible(true);
                Object owner = null;
                if (!Modifier.isStatic(decode.getModifiers())) {
                    for (Field value : namespace.getDeclaredFields()) {
                        if (Modifier.isStatic(value.getModifiers()) && value.getType() == companion) {
                            value.setAccessible(true);
                            if (owner != null) throw new IOException("AMBIGUOUS_NAMESPACE_COMPANION");
                            owner = value.get(null);
                        }
                    }
                    if (owner == null) throw new IOException("PRODUCTION_NAMESPACE_COMPANION_MISSING");
                }
                deployment = decode.invoke(owner, (Object)currentRecord);
                if (!namespace.isInstance(deployment)) throw new IOException("PRODUCTION_NAMESPACE_DECODE_TYPE");
            }
            Object selectedArtifact = null;
            Method resolveArtifact = null;
            if (arguments.containsKey("catalogClass")) {
                Class<?> catalog = Class.forName(required("catalogClass"), true, loader);
                for (Method method : catalog.getDeclaredMethods()) {
                    Class<?>[] types = method.getParameterTypes();
                    if (method.getName().equals(required("catalogResolveMethod")) && types.length == 6 &&
                            types[0] == File.class && types[2] == String.class && types[4] == Integer.class) {
                        if (resolveArtifact != null) throw new IOException("AMBIGUOUS_PRODUCTION_KMI_RESOLVER");
                        resolveArtifact = method;
                    }
                }
                if (resolveArtifact == null) throw new NoSuchMethodException("EXACT_SIGNED_APK_KMI_RESOLVER");
                resolveArtifact.setAccessible(true);
                Object catalogOwner = null;
                if (!Modifier.isStatic(resolveArtifact.getModifiers())) {
                    for (Field value : catalog.getDeclaredFields()) {
                        if (Modifier.isStatic(value.getModifiers()) && value.getType() == catalog) {
                            value.setAccessible(true);
                            if (catalogOwner != null) throw new IOException("AMBIGUOUS_PRODUCTION_KMI_CATALOG");
                            catalogOwner = value.get(null);
                        }
                    }
                    if (catalogOwner == null) throw new IOException("PRODUCTION_KMI_CATALOG_MISSING");
                }
                Object open = Proxy.newProxyInstance(loader,
                    new Class<?>[]{resolveArtifact.getParameterTypes()[1]}, (proxy, method, args) -> {
                        if (method.getName().equals("invoke") && args != null && args.length == 1)
                            return assets.open((String)args[0]);
                        return null;
                    });
                selectedArtifact = resolveArtifact.invoke(catalogOwner, work, open, required("kmi"),
                    required("architecture"), Integer.valueOf(required("pageSize")), null);
                if (selectedArtifact == null || !prepare.getParameterTypes()[2].isInstance(selectedArtifact))
                    throw new IOException("PRODUCTION_KMI_ARTIFACT_MISSING_OR_TYPE");
            }
            Object prepared = prepare.invoke(flow, input, "generated", selectedArtifact, deployment, listener);
            Method consume = flowClass.getDeclaredMethod(required("candidateMethod"), File.class, prepared.getClass());
            consume.setAccessible(true);
            Object candidate = consume.invoke(flow, input, prepared);
            if (candidate == null) throw new IOException("EMPTY_PRODUCTION_CANDIDATE");
            File image = (File)field(candidate.getClass(), required("imageField")).get(candidate);
            String partition = (String)field(candidate.getClass(), required("partitionField")).get(candidate);
            String componentKmi = (String)field(candidate.getClass(), required("componentKmiField")).get(candidate);
            if (!"init_boot".equals(partition) || !required("kmi").equals(componentKmi))
                throw new IOException("UNEXPECTED_PRODUCTION_CANDIDATE:" + partition + ":" + componentKmi);
            if (currentImage != null && (!currentSha.equals(sha(currentImage)) ||
                    !java.util.Arrays.equals(currentRecord, (byte[])readNamespace.invoke(null, image))))
                throw new IOException("CURRENT_NAMESPACE_OR_INPUT_CHANGED");
            Method restore = null;
            for (Method method : producer.getDeclaredMethods()) {
                Class<?>[] types = method.getParameterTypes();
                if (Modifier.isStatic(method.getModifiers()) && method.getName().equals(required("restoreMethod")) &&
                        types.length == 3 && types[0] == File.class && types[1] == File.class) {
                    if (restore != null) throw new IOException("AMBIGUOUS_PRODUCTION_RESTORE");
                    restore = method;
                }
            }
            if (restore == null) throw new NoSuchMethodException("EXACT_SIGNED_APK_RESTORE");
            restore.setAccessible(true);
            File restored = new File(work, "exact-input-restored.img");
            restore.invoke(null, image, restored, null);
            if (!inputSha.equals(sha(input)) || !inputSha.equals(sha(restored)) ||
                    !java.util.Arrays.equals(Files.readAllBytes(input.toPath()), Files.readAllBytes(restored.toPath())))
                throw new IOException("EXACT_RECOVERY_OR_INPUT_CHANGED");
            File exported = new File(base.getFilesDir(), "init_boot-r48.img");
            Files.copy(image.toPath(), exported.toPath());
            report.put("ok", true); report.put("inputSha256", inputSha); report.put("apkSha256", apkSha);
            report.put("candidateSha256", sha(exported)); report.put("candidateBytes", exported.length());
            report.put("candidate", exported.getPath()); report.put("candidatePartition", partition);
            report.put("candidateComponentKmi", componentKmi); report.put("candidateMethod", consume.toGenericString());
            report.put("exactRecovery", true); report.put("inputUnchanged", true);
            report.put("notices", notices.toString()); report.put("prepareMethod", prepare.toGenericString());
            report.put("restoreMethod", restore.toGenericString());
            if (resolveArtifact != null) {
                report.put("catalogResolveMethod", resolveArtifact.toGenericString());
                report.put("targetKmi", required("kmi")); report.put("targetArchitecture", required("architecture"));
                report.put("targetPageSize", Integer.valueOf(required("pageSize")));
                report.put("targetIdentitySource", required("targetIdentitySource"));
            }
            report.put("deviceKernel", android.system.Os.uname().release);
            report.put("partitionWritten", false); report.put("sdkCalled", false);
            report.put("currentNamespaceRetained", currentImage != null);
            if (currentImage != null) report.put("currentImageSha256", currentSha);
        } catch (Throwable error) {
            while (error instanceof InvocationTargetException && error.getCause() != null) error = error.getCause();
            StringWriter trace = new StringWriter(); error.printStackTrace(new PrintWriter(trace));
            try { report.put("ok", false); report.put("error", error.toString()); report.put("stack", trace.toString()); }
            catch (Exception ignored) { throw new AssertionError(ignored); }
        }
        try (OutputStream output = new FileOutputStream(new File(getTargetContext().getFilesDir(), "r48-replay.json"))) {
            output.write(report.toString(2).getBytes("UTF-8"));
        } catch (Exception error) { throw new RuntimeException(error); }
        result.putString("report", report.toString()); finish(Activity.RESULT_OK, result);
    }
}
