// Check that an MN10300 ELF file opened with Ghidra's ELF loader got this module's language, and that its entry point
// was disassembled and decompiles. Run after importing validation/make_test_elf.py's output with auto-analysis.
// args: [out.txt]. Prints "ELF: n pass, m fail"; throws if any check fails, so headless runs exit non-zero.
// @category MN103
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import java.io.File;
import java.util.ArrayList;
import java.util.List;

public class ElfOpinionTest extends GhidraScript {
    private final List<String> out = new ArrayList<>();
    private int pass, fail;

    private void check(String what, boolean ok, String detail) {
        if (ok) pass++; else fail++;
        out.add((ok ? "PASS " : "FAIL ") + what + (detail.isEmpty() ? "" : "  (" + detail + ")"));
    }

    @Override
    public void run() throws Exception {
        String lang = currentProgram.getLanguageID().getIdAsString();
        check("language", lang.equals("MN103:LE:32:AM33-2"), lang);
        String cspec = currentProgram.getCompilerSpec().getCompilerSpecID().getIdAsString();
        check("compiler spec", cspec.equals("default"), cspec);
        Address entry = toAddr(0x1000);
        Instruction insn = getInstructionAt(entry);
        check("entry disassembled", insn != null && insn.getMnemonicString().equals("mov"),
            insn == null ? "no instruction" : insn.toString());
        Function f = getFunctionAt(entry);
        if (f == null) f = createFunction(entry, "entry");
        DecompInterface d = new DecompInterface();
        d.openProgram(currentProgram);
        DecompileResults r = d.decompileFunction(f, 60, monitor);
        String c = r.decompileCompleted() ? r.getDecompiledFunction().getC() : "";
        check("decompiles to return 5", c.contains("return 5;"), r.decompileCompleted() ? "" : r.getErrorMessage());
        d.dispose();
        out.add("ELF: " + pass + " pass, " + fail + " fail");
        for (String s : out) println(s);
        String[] a = getScriptArgs();
        if (a.length > 0) java.nio.file.Files.write(new File(a[0]).toPath(), out);
        if (fail > 0) throw new RuntimeException(fail + " ELF check(s) failed");
    }
}
