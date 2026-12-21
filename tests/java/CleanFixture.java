import java.nio.file.Files;
import java.nio.file.Paths;
import java.nio.charset.StandardCharsets;

public final class CleanFixture {
    public static void main(String[] args) throws Exception {
        Files.write(Paths.get("version"), System.getProperty("java.specification.version").getBytes(StandardCharsets.US_ASCII));
        Files.write(Paths.get("ready"), "clean-jvm-test".getBytes(StandardCharsets.US_ASCII));
        for (int attempt = 0; attempt < 1200; attempt++) {
            if (Files.exists(Paths.get("stop"))) {
                return;
            }
            Thread.sleep(50);
        }
        throw new IllegalStateException("Fixture timed out");
    }
}
