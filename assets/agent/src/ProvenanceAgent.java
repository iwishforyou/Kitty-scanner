import java.lang.instrument.ClassFileTransformer;
import java.lang.instrument.Instrumentation;
import java.security.CodeSource;
import java.security.MessageDigest;
import java.security.ProtectionDomain;
import java.io.File;
import java.io.FileOutputStream;
import java.io.OutputStreamWriter;
import java.io.PrintWriter;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

public class ProvenanceAgent {
    private static final java.lang.reflect.Method IS_HIDDEN = findIsHidden();

    private static java.lang.reflect.Method findIsHidden() {
        try { return Class.class.getMethod("isHidden"); } catch (Throwable t) { return null; }
    }

    public static void agentmain(String options, Instrumentation inst) {
        String[] parts = options == null ? new String[0] : options.split("\u0001", -1);
        String outputPath = parts.length > 0 ? parts[0] : "";
        String stackPath = parts.length > 1 ? parts[1] : "";
        String bytecodePath = parts.length > 2 ? parts[2] : "";
        long millis = 0L;
        if (parts.length > 3) {
            try { millis = Long.parseLong(parts[3]); } catch (Throwable ignored) {}
        }
        writeClasses(outputPath, inst);
        if (millis > 0L && !stackPath.isEmpty()) {
            startSampler(inst, stackPath, bytecodePath, millis);
        }
    }

    private static void writeClasses(String outputPath, Instrumentation inst) {
        try (PrintWriter out = new PrintWriter(new OutputStreamWriter(
                new FileOutputStream(outputPath, false), StandardCharsets.UTF_8), true)) {
            for (Class<?> c : inst.getAllLoadedClasses()) {
                String name;
                try { name = c.getName(); } catch (Throwable t) { continue; }

                Class<?> resolved = c;
                try {
                    while (resolved.isArray()) {
                        Class<?> component = resolved.getComponentType();
                        if (component == null) break;
                        resolved = component;
                    }
                } catch (Throwable t) { resolved = c; }

                ClassLoader loader = resolved.getClassLoader();
                String loaderName = loader == null ? "BOOTSTRAP" : loader.getClass().getName();

                String codeSource = "NONE";
                try {
                    ProtectionDomain domain = resolved.getProtectionDomain();
                    if (domain != null) {
                        CodeSource source = domain.getCodeSource();
                        if (source != null && source.getLocation() != null) {
                            URI uri = source.getLocation().toURI();
                            if ("file".equalsIgnoreCase(uri.getScheme())) {
                                File file = new File(uri);
                                codeSource = file.getAbsolutePath();
                            } else {
                                codeSource = uri.toString();
                            }
                        }
                    }
                } catch (Throwable t) { codeSource = "ERROR"; }

                boolean hidden = false, synthetic = false, anonymous = false, proxy = false;
                try { hidden = IS_HIDDEN != null && Boolean.TRUE.equals(IS_HIDDEN.invoke(resolved)); } catch (Throwable t) {}
                try { synthetic = resolved.isSynthetic(); } catch (Throwable t) {}
                try { anonymous = resolved.isAnonymousClass(); } catch (Throwable t) {}
                try { proxy = java.lang.reflect.Proxy.isProxyClass(resolved); } catch (Throwable t) {}

                out.println(name + "\t" + loaderName + "\t" + codeSource + "\t"
                        + hidden + "\t" + synthetic + "\t" + anonymous + "\t" + proxy);
            }
        } catch (Exception ignored) {
        }
    }

    private static void startSampler(final Instrumentation inst, final String stackPath,
            final String bytecodePath, final long millis) {
        final BytecodeRecorder recorder = new BytecodeRecorder();
        if (!bytecodePath.isEmpty()) {
            try { inst.addTransformer(recorder, true); } catch (Throwable ignored) {}
        }
        Thread sampler = new Thread(new Runnable() {
            public void run() {
                try {
                    long end = System.currentTimeMillis() + millis;
                    PrintWriter out = new PrintWriter(new OutputStreamWriter(
                            new FileOutputStream(stackPath, false), StandardCharsets.UTF_8), true);
                    try {
                        while (System.currentTimeMillis() < end) {
                            Map<Thread, StackTraceElement[]> traces = Thread.getAllStackTraces();
                            for (Map.Entry<Thread, StackTraceElement[]> entry : traces.entrySet()) {
                                Thread thread = entry.getKey();
                                if (thread == Thread.currentThread() || !interesting(thread)) {
                                    continue;
                                }
                                StackTraceElement[] frames = entry.getValue();
                                if (frames == null || frames.length == 0) {
                                    continue;
                                }
                                out.println("S\t" + clean(thread.getName()) + "\t" + frames.length);
                                int limit = Math.min(frames.length, 48);
                                for (int i = 0; i < limit; i++) {
                                    StackTraceElement frame = frames[i];
                                    out.println("F\t" + clean(frame.getClassName())
                                            + "\t" + clean(frame.getMethodName())
                                            + "\t" + clean(frame.getFileName())
                                            + "\t" + frame.getLineNumber());
                                }
                            }
                            out.flush();
                            Thread.sleep(100L);
                        }
                    } finally {
                        out.close();
                    }
                } catch (Throwable ignored) {
                }
                if (!bytecodePath.isEmpty()) {
                    try {
                        Map<String, String> records = recorder.snapshot();
                        List<String> names = new ArrayList<String>(records.keySet());
                        Collections.sort(names);
                        PrintWriter out = new PrintWriter(new OutputStreamWriter(
                                new FileOutputStream(bytecodePath, false), StandardCharsets.UTF_8), true);
                        try {
                            for (String name : names) {
                                out.println("B\t" + name + "\t" + records.get(name));
                            }
                        } finally {
                            out.close();
                        }
                    } catch (Throwable ignored) {
                    }
                }
                try { inst.removeTransformer(recorder); } catch (Throwable ignored) {}
                try { new File(stackPath + ".done").createNewFile(); } catch (Throwable ignored) {}
            }
        }, "KittyScanner-StackSampler");
        sampler.setDaemon(true);
        sampler.start();
    }

    private static boolean interesting(Thread thread) {
        try {
            if (!thread.isAlive()) {
                return false;
            }
            String name = thread.getName().toLowerCase();
            return !(name.contains("kittyscanner")
                    || name.contains("attach listener")
                    || name.contains("signal dispatcher")
                    || name.contains("reference handler")
                    || name.contains("finalizer")
                    || name.contains("common-cleaner")
                    || name.contains("notification thread")
                    || name.contains("destroyjavavm")
                    || name.contains("process reaper"));
        } catch (Throwable t) {
            return false;
        }
    }

    private static String clean(String value) {
        if (value == null) {
            return "";
        }
        return value.replace('\t', ' ').replace('\n', ' ').replace('\r', ' ');
    }

    private static final class BytecodeRecorder implements ClassFileTransformer {
        private final Map<String, String> records = new ConcurrentHashMap<String, String>();

        public byte[] transform(ClassLoader loader, String className, Class<?> classBeingRedefined,
                ProtectionDomain protectionDomain, byte[] classfileBuffer) {
            try {
                if (className == null || classfileBuffer == null) {
                    return null;
                }
                String name = className.replace('/', '.');
                if (name.startsWith("java.") || name.startsWith("javax.")
                        || name.startsWith("jdk.") || name.startsWith("sun.")
                        || name.startsWith("com.sun.") || name.startsWith("ProvenanceAgent")
                        || name.startsWith("AttachLauncher")) {
                    return null;
                }
                MessageDigest digest = MessageDigest.getInstance("SHA-256");
                records.put(name, hex(digest.digest(classfileBuffer)) + "\t" + classfileBuffer.length);
            } catch (Throwable ignored) {
            }
            return null;
        }

        Map<String, String> snapshot() {
            return new ConcurrentHashMap<String, String>(records);
        }
    }

    private static String hex(byte[] bytes) {
        StringBuilder builder = new StringBuilder(bytes.length * 2);
        for (byte value : bytes) {
            builder.append(Character.forDigit((value >> 4) & 0xF, 16));
            builder.append(Character.forDigit(value & 0xF, 16));
        }
        return builder.toString();
    }
}
