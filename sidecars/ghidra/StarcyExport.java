// Ghidra headless post-analysis script emitting deterministic JSON for Starcy.
// Compatible with Ghidra 11.x and 12.x (`analyzeHeadless -scriptPath <dir> -postScript StarcyExport.java <out.json>`).

import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolIterator;
import java.io.FileWriter;
import java.io.PrintWriter;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;

public class StarcyExport extends GhidraScript {
    private static final Set<String> EXEC_NAMES = Set.of(
        "system", "popen", "execve", "execl", "execlp", "execvp", "execv", "fork", "dlopen"
    );

    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 1 || currentProgram == null) {
            println("StarcyExport: missing output JSON path or program");
            return;
        }
        String outPath = args[0];
        String binaryName = currentProgram.getName();
        String arch = currentProgram.getLanguageID().getIdAsString();

        Set<String> jniExports = new TreeSet<>();
        Set<String> execCalls = new TreeSet<>();
        Set<String> cryptoCalls = new TreeSet<>();
        List<String> suspiciousJson = new ArrayList<>();

        SymbolIterator syms = currentProgram.getSymbolTable().getAllSymbols(true);
        while (syms.hasNext() && !monitor.isCancelled()) {
            Symbol s = syms.next();
            String name = s.getName();
            if (name == null) continue;
            if (name.startsWith("Java_") || name.equals("JNI_OnLoad") || name.equals("JNI_OnUnload")) {
                jniExports.add(name);
            }
            String lower = name.toLowerCase();
            if (EXEC_NAMES.contains(lower)) {
                execCalls.add(name);
            }
            if (lower.contains("aes_") || lower.contains("evp_") || lower.contains("des_")
                || lower.contains("rc4") || lower.contains("md5") || lower.contains("sha1")) {
                cryptoCalls.add(name);
            }
        }

        FunctionIterator funcs = currentProgram.getFunctionManager().getFunctions(true);
        int inspected = 0;
        while (funcs.hasNext() && inspected < 2000 && !monitor.isCancelled()) {
            Function fn = funcs.next();
            inspected++;
            String name = fn.getName();
            if (name == null) continue;
            String lower = name.toLowerCase();
            if (EXEC_NAMES.contains(lower)) {
                suspiciousJson.add(
                    String.format(
                        "{\"name\":\"%s\",\"address\":\"0x%s\",\"suspicious\":true,\"reason\":\"references execution API\",\"calls\":[]}",
                        esc(name),
                        fn.getEntryPoint().toString()
                    )
                );
            }
        }

        try (PrintWriter pw = new PrintWriter(new FileWriter(outPath))) {
            pw.println("{");
            pw.println("  \"binary\": \"" + esc(binaryName) + "\",");
            pw.println("  \"arch\": \"" + esc(arch) + "\",");
            pw.println("  \"jni_exports\": " + toJsonArray(jniExports) + ",");
            pw.println("  \"crypto_calls\": " + toJsonArray(cryptoCalls) + ",");
            pw.println("  \"exec_calls\": " + toJsonArray(execCalls) + ",");
            pw.println("  \"functions\": [" + String.join(",", suspiciousJson) + "]");
            pw.println("}");
        }
    }

    private static String toJsonArray(Set<String> items) {
        List<String> quoted = new ArrayList<>(items.size());
        for (String item : items) {
            quoted.add("\"" + esc(item) + "\"");
        }
        return "[" + String.join(",", quoted) + "]";
    }

    private static String esc(String s) {
        return s.replace("\\", "\\\\")
                .replace("\"", "\\\"")
                .replace("\n", "\\n")
                .replace("\r", "\\r");
    }
}
