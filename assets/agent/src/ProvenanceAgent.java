import java.lang.instrument.Instrumentation;
import java.security.CodeSource;
import java.security.ProtectionDomain;
import java.io.File;
import java.io.FileOutputStream;
import java.io.OutputStreamWriter;
import java.io.PrintWriter;
import java.net.URI;
import java.nio.charset.StandardCharsets;

public class ProvenanceAgent {
    private static final java.lang.reflect.Method IS_HIDDEN = findIsHidden();

    private static java.lang.reflect.Method findIsHidden() {
        try { return Class.class.getMethod("isHidden"); } catch (Throwable t) { return null; }
    }

    public static void agentmain(String outputPath, Instrumentation inst) {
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
}
