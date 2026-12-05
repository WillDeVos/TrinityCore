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
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.LinkedHashMap;
import java.util.Map;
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

    // Exact x64 compiler form verified against the actual clang-built fixture:
    // add ecx, imm32; cmp ecx, imm8; ja default; lea rax,[rip+disp32];
    // movsxd rcx,[rax+rcx*4]; add rcx,rax; jmp rcx.
    // The full label is -imm32 + index, derived from original instructions.
    // Not a general switch heuristic; no inferred historical family offsets.
    private Map<Long, Address> guardedRelativeSwitch(Function f, Address sw, MemoryBlock text) {
        Map<Long, Address> out = new LinkedHashMap<>();
        try {
            Address start = sw.subtract(25);
            byte[] code = new byte[27];
            if (!text.contains(start) || !text.contains(start.add(26)) ||
                    currentProgram.getMemory().getBytes(start, code) != code.length)
                return out;
            int[] offsets = {0, 6, 9, 11, 18, 22, 25};
            int[] sizes = {6, 3, 2, 7, 4, 3, 2};
            for (int i = 0; i < offsets.length; i++) {
                Address a = start.add(offsets[i]);
                Instruction insn = currentProgram.getListing().getInstructionAt(a);
                if (insn == null || insn.getLength() != sizes[i] || !f.getBody().contains(a))
                    return out;
            }
            int[] positions = {0,1,6,7,9,11,12,13,18,19,20,21,22,23,24,25,26};
            int[] expected = {0x81,0xc1,0x83,0xf9,0x77,0x48,0x8d,0x05,0x48,0x63,0x0c,0x88,0x48,0x01,0xc1,0xff,0xe1};
            for (int i = 0; i < positions.length; i++)
                if (Byte.toUnsignedInt(code[positions[i]]) != expected[i])
                    return out;
            int bound = Byte.toUnsignedInt(code[8]);
            // cmp ecx, imm8 is sign extended, so only nonnegative imm8 is valid.
            if (bound > 127)
                return out;
            ByteBuffer bb = ByteBuffer.wrap(code).order(ByteOrder.LITTLE_ENDIAN);
            long base = (-Integer.toUnsignedLong(bb.getInt(2))) & 0xFFFFFFFFL;
            if (base < 0x10000 || base + bound > 0xFFFFFF)
                return out;
            Address def = start.add(11 + (long)code[10]);
            Address table = start.add(18L + bb.getInt(14));
            if (!text.contains(def) || !f.getBody().contains(def) ||
                    currentProgram.getListing().getInstructionAt(def) == null)
                return out;
            MemoryBlock tableBlock = currentProgram.getMemory().getBlock(table);
            if (tableBlock == null || !tableBlock.isInitialized() || tableBlock.isExecute() ||
                    !tableBlock.contains(table.add(4L * (bound + 1) - 1)))
                return out;
            for (int i = 0; i <= bound; i++) {
                byte[] entry = new byte[4];
                if (currentProgram.getMemory().getBytes(table.add(i * 4L), entry) != 4)
                    return new LinkedHashMap<>();
                int displacement = ByteBuffer.wrap(entry).order(ByteOrder.LITTLE_ENDIAN).getInt();
                Address target = table.add((long)displacement);
                if (!text.contains(target) || !f.getBody().contains(target) ||
                        target.equals(def) || currentProgram.getListing().getInstructionAt(target) == null)
                    return new LinkedHashMap<>();
                out.put(base + i, target);
            }
            return out;
        } catch (Exception ex) {
            // Unsupported or inaccessible instruction/table: no candidate.
            return new LinkedHashMap<>();
        }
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
        int inspected = 0, attempted = 0, completed = 0, low = 0, unlinked = 0, machineCases = 0, jumpTables = 0;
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
                    jumpTables++;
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
                            "\"case_source\":\"ghidra_decompiler_full_label\",\"numeric_opcode_verified\":false}",
                            label, rva(sw), rva(targets[i]), rva(f.getEntryPoint()), String.join(",", callRvas)));
                    }
                }
                // A decompiler may expose normalized table indices or no full labels.
                // Independently decode the exact supported instruction/relative table
                // form rather than promoting those indices to guessed wire opcodes.
                InstructionIterator instructions = currentProgram.getListing().getInstructions(f.getBody(), true);
                while (instructions.hasNext()) {
                    monitor.checkCancelled();
                    Instruction insn = instructions.next();
                    if (!insn.getFlowType().isJump() || !insn.getFlowType().isComputed())
                        continue;
                    Address sw = insn.getAddress();
                    for (Map.Entry<Long, Address> row : guardedRelativeSwitch(f, sw, text).entrySet()) {
                        long label = row.getKey();
                        Address target = row.getValue();
                        String identity = rva(sw) + ":" + label + ":" + rva(target);
                        if (!seen.add(identity))
                            continue;
                        Set<Address> calls = callsInCase(target, blocks, text);
                        if (calls.isEmpty())
                            unlinked++;
                        ArrayList<String> callRvas = new ArrayList<>();
                        for (Address call : calls)
                            callRvas.add(rva(call));
                        rows.add(String.format(Locale.ROOT,
                            "{\"case_value\":\"0x%06X\",\"switch_rva\":%s,\"target_rva\":%s," +
                            "\"dispatcher_rva\":%s,\"direct_call_target_rvas\":[%s]," +
                            "\"case_source\":\"x64_guarded_relative_table_instruction_decode\"," +
                            "\"numeric_opcode_verified\":false}",
                            label, rva(sw), rva(target), rva(f.getEntryPoint()), String.join(",", callRvas)));
                        machineCases++;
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
            "\"ghidra_jump_tables\":%d,\"machine_decoded_cases\":%d," +
            "\"case_count\":%d,\"numeric_opcode_handler_semantics_verified\":false," +
            "\"build_auth_key_verified\":false,\"cases\":[%s]}%n",
            fixture, observed.toLowerCase(Locale.ROOT), inspected, attempted, completed, low, unlinked,
            jumpTables, machineCases, rows.size(), String.join(",", rows));
        Files.writeString(output, report, StandardCharsets.UTF_8, StandardOpenOption.CREATE_NEW);
        println("R186_GHIDRA_CANDIDATES=" + rows.size() + " COMPLETED_DECOMPILES=" + completed +
                " GHIDRA_JUMP_TABLES=" + jumpTables + " LOW_LABELS=" + low + " MACHINE_CASES=" + machineCases);
    }
}
