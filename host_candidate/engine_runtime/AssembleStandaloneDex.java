import brut.androlib.mod.SmaliMod;
import org.jf.dexlib2.Opcodes;
import org.jf.dexlib2.writer.builder.DexBuilder;
import org.jf.dexlib2.writer.io.FileDataStore;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.List;
import java.util.stream.Collectors;
import java.util.stream.Stream;

/** Apktool 2.7.0 assembles a directory Set in filesystem order. Keep its
 * actual assembler and API 26 opcodes, but give it a stable class order. */
class AssembleStandaloneDex {
    public static void main(String[] args) throws Exception {
        Path root = Paths.get(args[0]);
        List<Path> sources;
        try (Stream<Path> files = Files.walk(root)) {
            sources = files.filter(path -> path.toString().endsWith(".smali"))
                    .sorted().collect(Collectors.toList());
        }
        if (sources.isEmpty()) throw new IllegalArgumentException("NEXT_SMALI_INPUT");
        DexBuilder dex = new DexBuilder(Opcodes.forApi(26));
        for (Path source : sources) {
            if (!SmaliMod.assembleSmaliFile(source.toFile(), dex, 26, false, false))
                throw new IllegalStateException("NEXT_SMALI_ASSEMBLY");
        }
        FileDataStore output = new FileDataStore(Paths.get(args[1]).toFile());
        try { dex.writeTo(output); } finally { output.close(); }
    }
}
