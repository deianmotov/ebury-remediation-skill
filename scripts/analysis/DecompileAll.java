// DecompileAll.java -- Ghidra headless post-script: decompiles every function of the imported program to
// OUT_DIR/<name>.c and writes exports, imports and defined strings to OUT_DIR/<name>.symbols.txt. Static analysis only.
// RUN ONLY ON THE ISOLATED EVIDENCE HOST (no outbound traffic), never on a fleet host. Ghidra reads the sample's bytes;
// nothing is executed or loaded. (Ghidra needs the JDK its release names - 12.2 needed JDK 25 in the field run: see
// references/traps.md.)
//   analyzeHeadless /srv/analysis/proj tmp -import /srv/samples/SAMPLE -scriptPath <skill>/scripts/analysis \
//       -postScript DecompileAll.java /srv/analysis/out -deleteProject
// The output directory is the script's first argument (required); an existing <name>.c is never overwritten.
//@category Export
import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.*;
import java.io.*;

public class DecompileAll extends GhidraScript {
  @Override
  public void run() throws Exception {
    String[] args = getScriptArgs();
    if (args.length < 1 || args[0].trim().isEmpty()) {
      printerr("DecompileAll: usage: -postScript DecompileAll.java OUT_DIR");
      return;
    }
    File outDir = new File(args[0]);
    if (!outDir.isDirectory() && !outDir.mkdirs()) {
      printerr("DecompileAll: cannot create " + outDir);
      return;
    }
    String name = currentProgram.getName().replaceAll("[^A-Za-z0-9._-]", "_");
    File cFile = new File(outDir, name + ".c");
    File sFile = new File(outDir, name + ".symbols.txt");
    if (cFile.exists() || sFile.exists()) {
      printerr("DecompileAll: " + cFile + " or " + sFile + " already exists (not overwritten)");
      return;
    }
    DecompInterface ifc = new DecompInterface();
    ifc.setOptions(new DecompileOptions());
    ifc.toggleCCode(true);
    ifc.toggleSyntaxTree(true);
    ifc.setSimplificationStyle("decompile");
    ifc.openProgram(currentProgram);
    int n = 0, fail = 0;
    try (PrintWriter c = new PrintWriter(new FileWriter(cFile))) {
      c.println("// " + name + "  sha256=" + currentProgram.getExecutableSHA256());
      FunctionIterator it = currentProgram.getFunctionManager().getFunctions(true);
      while (it.hasNext() && !monitor.isCancelled()) {
        Function f = it.next();
        if (f.isThunk() || f.isExternal()) continue;
        boolean exported = f.getSymbol() != null && f.getSymbol().isExternalEntryPoint();
        c.println("\n// ===== " + f.getName() + " @ " + f.getEntryPoint() + (exported ? "  [EXPORTED]" : ""));
        DecompileResults r = ifc.decompileFunction(f, 180, monitor);
        if (r != null && r.decompileCompleted() && r.getDecompiledFunction() != null) {
          c.println(r.getDecompiledFunction().getC()); n++;
        } else {
          c.println("// decompile failed: " + (r == null ? "null" : r.getErrorMessage())); fail++;
        }
      }
    } finally {
      ifc.dispose();
    }
    try (PrintWriter s = new PrintWriter(new FileWriter(sFile))) {
      SymbolTable st = currentProgram.getSymbolTable();
      s.println("== EXPORTED entry points");
      SymbolIterator all = st.getAllSymbols(true);
      while (all.hasNext()) { Symbol sym = all.next(); if (sym.isExternalEntryPoint()) s.println(sym.getAddress() + " " + sym.getName()); }
      s.println("== IMPORTS (external symbols)");
      SymbolIterator ex = st.getExternalSymbols();
      while (ex.hasNext()) { Symbol sym = ex.next(); s.println(sym.getName() + "  [" + sym.getParentNamespace().getName() + "]"); }
      s.println("== DEFINED STRINGS");
      DataIterator di = currentProgram.getListing().getDefinedData(true);
      while (di.hasNext()) {
        Data d = di.next();
        if (!d.hasStringValue()) continue;
        Object v = d.getValue();
        s.println(d.getAddress() + " " + (v == null ? "" : v.toString().replace("\n", "\\n")));
      }
    }
    println("DecompileAll " + name + ": decompiled " + n + " functions, failed " + fail + " -> " + outDir);
  }
}
