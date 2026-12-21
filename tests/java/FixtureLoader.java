import com.sun.tools.attach.VirtualMachine;
import com.sun.tools.attach.VirtualMachineDescriptor;
import java.nio.file.Paths;

public final class FixtureLoader {
    public static void main(String[] args) throws Exception {
        for (VirtualMachineDescriptor vm : VirtualMachine.list()) {
            if (vm.id().equals(args[0]) && vm.displayName().equals("CleanFixture " + args[1])) {
                VirtualMachine fixture = VirtualMachine.attach(vm);
                try {
                    fixture.loadAgent(Paths.get("fixture.jar").toAbsolutePath().toString());
                } finally {
                    fixture.detach();
                }
                return;
            }
        }
        throw new IllegalStateException("Controlled test JVM not found");
    }
}
