// R185: independent, offline Ghidra candidate exporter. No executable patches.
// @category TrinityCore
import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.program.model.address.Address;
import ghidra.program.model.block.BasicBlockModel;
import ghidra.program.model.block.CodeBlock;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.pcode.JumpTable;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.Locale;
import java.util.Set;
import java.util.TreeSet;

public class R185GhidraCases extends GhidraScript {
    private static final String ORIGINAL =
        "706ddd955877fec3befb6e0e026503638ee3843f6995d54f537956a37b75f132";

    private String rva(Address a) {
        return String.format(Locale.ROOT, "\"0x%X\"", a.subtract(currentProgram.getImageBase()));
    }

    private boolean hasComputedJump(Function function) {
        InstructionIterator iter = currentProgram.getListing().getInstructions(function.getBody(), true);
        while (iter.hasNext()) {
            Instruction insn = iter.next();
            if (insn.getFlowType().isJump() && insn.getFlowType().isComputed())
                return true;
        }
        return false;
    }

    private Set<Address> callsInCase(Address target, BasicBlockModel blocks, MemoryBlock text) throws Exception {
        Set<Address> out = new TreeSet<>();
        CodeBlock block = blocks.getFirstCodeBlockContaining(target, monitor);
        if (block == null)
            return out;
        InstructionIterator iter = currentProgram.getListing().getInstructions(block, true);
        while (iter.hasNext()) {
            monitor.checkCancelled();
            Instruction insn = iter.next();
            if (insn.getAddress().compareTo(target) < 0 ||
                    !insn.getFlowType().isCall() || insn.getFlowType().isComputed())
                continue;
            for (Address dest : insn.getFlows()) {
                if (text.contains(dest) && currentProgram.getFunctionManager().getFunctionAt(dest) != null)
                    out.add(dest);
            }
        }
        return out;
    }

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length != 5)
            throw new IllegalArgumentException("Usage: output.json original|fixture sha256 maxFunctions maxSeconds");
        boolean fixture = args[1].equals("fixture");
        if (!fixture && !args[1].equals("original"))
            throw new IllegalArgumentException("Explicit mode required");
        String required = fixture ? args[2].toLowerCase(Locale.ROOT) : ORIGINAL;
        if (!required.matches("[a-f0-9]{64}") || (!fixture && !args[2].equals(ORIGINAL)))
            throw new IllegalArgumentException("Invalid input provenance");
        String observed = currentProgram.getExecutableSHA256();
        if (observed == null || !required.equalsIgnoreCase(observed))
            throw new IllegalArgumentException("Imported file hash mismatch");
        if (!currentProgram.getLanguageID().toString().startsWith("x86:LE:64:") ||
                currentProgram.getExecutableFormat() == null ||
                !currentProgram.getExecutableFormat().contains("Portable Executable"))
            throw new IllegalArgumentException("Expected Win-x64 PE");
        MemoryBlock text = currentProgram.getMemory().getBlock(".text");
        if (text == null || !text.isExecute())
            throw new IllegalArgumentException("Missing executable .text");
        int limit = Integer.parseInt(args[3]);
        int seconds = Integer.parseInt(args[4]);
        if (limit < 1 || limit > 10000 || seconds < 1 || seconds > 3600)
            throw new IllegalArgumentException("Invalid explicit analysis bounds");
        Path output = Path.of(args[0]);
        if (Files.exists(output))
            throw new IllegalArgumentException("Refusing evidence overwrite");

        long deadline = System.nanoTime() + seconds * 1000000000L;
        int inspected = 0, attempted = 0, completed = 0, low = 0, unlinked = 0;
        ArrayList<String> rows = new ArrayList<>();
        Set<String> seen = new HashSet<>();
        BasicBlockModel blocks = new BasicBlockModel(currentProgram);
        DecompInterface dec = new DecompInterface();
        try {
            dec.toggleCCode(false);
            dec.toggleSyntaxTree(true);
            dec.toggleJumpLoads(true);
            if (!dec.openProgram(currentProgram))
                throw new IllegalStateException("Ghidra decompiler initialization failed");
            FunctionIterator functions = currentProgram.getFunctionManager().getFunctions(true);
            while (functions.hasNext() && attempted < limit && System.nanoTime() < deadline) {
                monitor.checkCancelled();
                Function f = functions.next();
                if (!text.contains(f.getEntryPoint()))
                    continue;
                inspected++;
                if (!hasComputedJump(f))
                    continue;
                attempted++;
                int remaining = (int)Math.max(1L, (deadline - System.nanoTime()) / 1000000000L);
                DecompileResults result = dec.decompileFunction(f, Math.min(20, remaining), monitor);
                if (!result.decompileCompleted() || result.getHighFunction() == null)
                    continue;
                completed++;
                for (JumpTable table : result.getHighFunction().getJumpTables()) {
                    Address sw = table.getSwitchAddress();
                    Address[] targets = table.getCases();
                    Integer[] labels = table.getLabelValues();
                    if (sw == null || !text.contains(sw) || targets.length != labels.length)
                        continue;
                    for (int i = 0; i < labels.length; i++) {
                        monitor.checkCancelled();
                        if (labels[i] == null || targets[i] == null || !text.contains(targets[i]))
                            continue;
                        long label = Integer.toUnsignedLong(labels[i]);
                        // Retain full literal values only; never reconstruct a historical family.
                        if (label < 0x10000 || label > 0xFFFFFF) {
                            low++;
                            continue;
                        }
                        String identity = rva(sw) + ":" + label + ":" + rva(targets[i]);
                        if (!seen.add(identity))
                            continue;
                        Set<Address> calls = callsInCase(targets[i], blocks, text);
                        if (calls.isEmpty())
                            unlinked++;
                        ArrayList<String> callRvas = new ArrayList<>();
                        for (Address call : calls)
                            callRvas.add(rva(call));
                        rows.add(String.format(Locale.ROOT,
                            "{\"case_value\":\"0x%06X\",\"switch_rva\":%s,\"target_rva\":%s," +
                            "\"dispatcher_rva\":%s,\"direct_call_target_rvas\":[%s]," +
                            "\"numeric_opcode_verified\":false}",
                            label, rva(sw), rva(targets[i]), rva(f.getEntryPoint()), String.join(",", callRvas)));
                    }
                }
            }
        } finally {
            dec.dispose();
        }
        String report = String.format(Locale.ROOT,
            "{\"schema\":\"tc-retail-71240-ghidra-direct-case-v1\",\"fixture\":%s," +
            "\"input_sha256\":\"%s\",\"functions_inspected\":%d,\"decompile_attempts\":%d," +
            "\"decompile_completed\":%d,\"low_or_out_of_range_labels\":%d,\"unlinked_cases\":%d," +
            "\"case_count\":%d,\"numeric_opcode_handler_semantics_verified\":false," +
            "\"build_auth_key_verified\":false,\"cases\":[%s]}%n",
            fixture, observed.toLowerCase(Locale.ROOT), inspected, attempted, completed, low, unlinked,
            rows.size(), String.join(",", rows));
        Files.writeString(output, report, StandardCharsets.UTF_8, StandardOpenOption.CREATE_NEW);
        println("R185_GHIDRA_CANDIDATES=" + rows.size() + " COMPLETED_DECOMPILES=" + completed);
    }
}
