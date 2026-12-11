// Small wrapper around Ghidra's PcodeEmulator for the MN103 test scripts (MN103CaseTests, MN103EmuTests).
// Replaces EmulatorHelper, which Ghidra 12.1 deprecated for removal. Works on Ghidra 11.4.2 and 12.x.
// One emulator per test case: empty memory, registers zero, default context.
// Not a script itself (no run method); Ghidra compiles it with the scripts in this folder.
import ghidra.pcode.emu.PcodeEmulator;
import ghidra.pcode.emu.PcodeThread;
import ghidra.pcode.exec.PcodeArithmetic;
import ghidra.pcode.exec.PcodeExecutorStatePiece.Reason;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.lang.Language;
import ghidra.program.model.lang.Register;
import java.math.BigInteger;

public class MN103Emu {
    private final Language lang;
    private final PcodeEmulator emu;
    private final PcodeThread<byte[]> thread;
    private final PcodeArithmetic<byte[]> arith;

    public MN103Emu(Language lang) {
        this.lang = lang;
        this.emu = new PcodeEmulator(lang);
        this.thread = emu.newThread();
        this.arith = emu.getArithmetic();
        thread.overrideContextWithDefault();
    }

    private Register reg(String name) {
        Register r = lang.getRegister(name);
        if (r == null) throw new IllegalArgumentException("no register " + name);
        return r;
    }

    public void writeRegister(String name, BigInteger value) {
        Register r = reg(name);
        thread.getState().setVar(r, arith.fromConst(value, r.getMinimumByteSize()));
    }

    public BigInteger readRegister(String name) {
        Register r = reg(name);
        return arith.toBigInteger(thread.getState().getVar(r, Reason.INSPECT), PcodeArithmetic.Purpose.INSPECT);
    }

    /** Bytes in memory order. */
    public void writeMemory(AddressSpace space, long offset, byte[] bytes) {
        emu.getSharedState().setVar(space, offset, bytes.length, true, bytes);
    }

    public byte[] readMemory(AddressSpace space, long offset, int len) {
        return emu.getSharedState().getVar(space, offset, len, true, Reason.INSPECT);
    }

    public void setPC(long offset) {
        thread.overrideCounter(lang.getDefaultSpace().getAddress(offset));
    }

    /** Runs one instruction; returns null on success, else the error text. */
    public String step() {
        try {
            thread.stepInstruction();
            return null;
        } catch (Exception e) {
            return e.toString();
        }
    }
}
