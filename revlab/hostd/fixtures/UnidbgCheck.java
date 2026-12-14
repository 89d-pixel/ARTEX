import com.github.unidbg.AndroidEmulator;
import com.github.unidbg.linux.android.AndroidEmulatorBuilder;

// Runtime smoke check only. Never load an application, library or user bytecode.
class UnidbgCheck {
    public static void main(String[] args) throws Exception {
        if (args.length != 0) throw new IllegalArgumentException();
        try (AndroidEmulator machine = AndroidEmulatorBuilder.for64Bit().build()) {
            if (!machine.is64Bit() || machine.getBackend() == null || machine.getMemory() == null) {
                throw new IllegalStateException("incomplete emulation backend");
            }
        }
        System.out.println("revlab-unidbg-arm64-closed-v1");
    }
}
