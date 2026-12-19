# JNI freeze list

Classes and members that native code binds to by **name**. No `RegisterNatives`
and no generated `jni_hooks.h` exist in this tree, so renaming a class, method
or field is an immediate `UnsatisfiedLinkError` or a silent `GetFieldID` null.
Do not change these during a Java-to-Kotlin conversion.

## Direct `FindClass` lookups

| Class | Native site | Must preserve |
| --- | --- | --- |
| `com.maplesu.core.Natives$Profile` | `third_party/kernelsu/upstream/manager/app/src/main/cpp/jni.cc` (`getAppProfile`, `setAppProfile`) | Binary name, no-arg `<init>()V`, 17 real JVM fields with exact names/descriptors: `name`, `currentUid`, `allowSu`, `rootUseDefault`, `rootTemplate`, `uid`, `gid`, `groups`, `capabilities`, `context`, `namespace`, `flags`, `nonRootUseDefault`, `umountModules`, `currentReadCode`, `currentReadErrno` (last two `@JvmField`). `groups`/`capabilities` must stay mutable `java.util.List`. `namespace` stores the `Namespace` ordinal, so enum order is ABI. `flags` is `Long`, `allowSu` is `Boolean`. |

## Exported `Java_...` symbol surface

| Class | Must preserve |
| --- | --- |
| `dev.maplesu.manager.ksu.KsuNatives` | FQN, public unmangled methods, no `@JvmName`, no default parameters, exact descriptors (26 methods incl. `getAppProfile`/`setAppProfile`). |
| `dev.maplesu.manager.runtime.NativeSu` | FQN and six native methods (`run`, `startStreaming`, `commitStreaming`, `abortStreaming`, `reapStreaming`, `killStreaming`). |
| `dev.maplesu.manager.runtime.NativeSuControl` | `apply(JJ[B)I`; the method must not become `internal`. |
| `dev.maplesu.manager.runtime.SessionProcessLauncher` | Seven natives; `internal` on the object is fine, on methods is not (name mangling). |
| `dev.maplesu.manager.runtime.NativeSuBootstrap` | Class and `sendTerminal(II)V`; also hardcoded in `runtime/src/su_protocol.h` and parsed by a Python test. **Keep Java.** |
| `dev.maplesu.manager.installer.BlockPartitionControl` | FQN and `readOnly(II)I`. |
| `dev.maplesu.manager.runtime.ultra.bridge.NativeBridge` | 51 `public static native` members; the Ultra SDK ABI boundary. **Convert only with a JNI registration rewrite.** |
| `com.maplesu.core.magica.AppZygotePreload` | Native export `forkDontCareAndExecKsud` exists but Java declares no native method; decide keep or remove. |

## Rules for a conversion

- `static` to `companion object` needs `@JvmStatic`; fields need `@JvmField`.
- Top-level functions replacing a Java utility class need `@file:JvmName`.
- Package-private Java has no Kotlin equivalent; `internal` mangles the JVM name.
- Kotlin interfaces with constants move them to `Companion`; Java callers then need `Class.Companion.CONST`.
- Check with `javap -p -s` before and after.
