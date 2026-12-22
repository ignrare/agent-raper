import java.lang.instrument.ClassFileTransformer;
import java.lang.instrument.Instrumentation;
import java.security.ProtectionDomain;
import java.nio.file.Files;
import java.nio.file.Paths;

public final class FixtureAgent implements ClassFileTransformer {
    public static void premain(String args, Instrumentation instrumentation) throws Exception {
        start("startup", instrumentation);
    }

    public static void agentmain(String args, Instrumentation instrumentation) throws Exception {
        start("dynamic", instrumentation);
    }

    private static void start(String mode, Instrumentation instrumentation) throws Exception {
        instrumentation.addTransformer(new FixtureAgent());
        if ("dynamic".equals(mode)) {
            instrumentation.retransformClasses(FixtureAgent.class);
        }
        Files.createFile(Paths.get(mode));
    }

    public byte[] transform(ClassLoader loader, String name, Class<?> type,
                            ProtectionDomain domain, byte[] bytes) {
        return null;
    }
}
