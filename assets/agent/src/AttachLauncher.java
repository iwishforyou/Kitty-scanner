import com.sun.tools.attach.VirtualMachine;

public class AttachLauncher {
    public static void main(String[] args) throws Exception {
        if (args.length < 6) {
            System.err.println("usage: AttachLauncher <pid> <agent-jar> <classes> <stacks> <bytecode> <millis>");
            System.exit(2);
        }
        VirtualMachine vm = VirtualMachine.attach(args[0]);
        try {
            String options = args[2] + "\u0001" + args[3] + "\u0001" + args[4] + "\u0001" + args[5];
            vm.loadAgent(args[1], options);
        } finally {
            vm.detach();
        }
    }
}
