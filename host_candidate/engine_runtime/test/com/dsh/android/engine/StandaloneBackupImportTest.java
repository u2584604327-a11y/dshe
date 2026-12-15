package com.dsh.android.engine;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.Collections;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import java.util.zip.ZipOutputStream;

public final class StandaloneBackupImportTest {
    private static final String OWNER=String.join("",Collections.nCopies(64,"9"));
    private static String node, codec;
    private static final String HEADER="{\"type\":\"session\",\"version\":4,\"id\":\"one\",\"createdAt\":1,\"isSeeded\":false,\"delegationDepth\":0}\n";
    private static final String[] SOURCE={"home/.dsh/sessions/_no-cwd/one/session.v4.jsonl","workspace/folder/file.txt",
            "home/.dsh/.credentials.yaml","workspace/.env","workspace/cookies.txt","workspace/id.pem"};

    private static void need(boolean condition,String code){if(!condition)throw new AssertionError(code);}
    @FunctionalInterface interface Operation {void run()throws IOException;}
    private static void rejects(String code,Operation operation)throws IOException{
        try{operation.run();}catch(IOException failure){need(code.equals(failure.getMessage()),"import_error_"+code);return;}
        throw new AssertionError("import_accepted_"+code);
    }
    private static void write(ZipOutputStream stream,String name,String value)throws IOException{
        stream.putNextEntry(new ZipEntry(name));stream.write(value.getBytes(StandardCharsets.UTF_8));stream.closeEntry();
    }
    private static void archive(Path path,String... names)throws IOException{
        try(ZipOutputStream zip=new ZipOutputStream(Files.newOutputStream(path))){
            write(zip,"DSH-BACKUP.txt","DSH Android 用户数据备份\n\n包含项:\n");
            for(int index=0;index<names.length;index++)write(zip,names[index],names[index].equals(SOURCE[0])?HEADER:index<2?"retained-"+index:"excluded-"+index);
        }
    }
    private static StandaloneBackupImport.Prepared prepare(Path source,DurableSessionSnapshot owner)throws IOException{
        try(ZipFile zip=new ZipFile(source.toFile())){return StandaloneBackupImport.preview(zip,owner,()->new ProcessBuilder(node,"--permission","--allow-fs-read="+codec,codec).start());}
    }
    public static void main(String[] args)throws Exception{
        node=args[0]; codec=args[1];
        Path root=ProfileSnapshotWireTest.root();
        Path second=ProfileSnapshotWireTest.root();
        Path source=Files.createTempFile("next-user-export-",".zip");
        try(DurableSessionSnapshot store=new DurableSessionSnapshot(root,OWNER);
            DurableSessionSnapshot foreign=new DurableSessionSnapshot(second,OWNER)){
            archive(source,"workspace/../bad");
            rejects("NEXT_IMPORT_PATH",()->prepare(source,store));
            archive(source,"workspace/test.txt","workspace/TEST.txt");
            rejects("NEXT_IMPORT_DUPLICATE_OR_ENTRY_LIMIT",()->prepare(source,store));
            archive(source,"workspace/nested","workspace/nested/file.txt");
            rejects("NEXT_IMPORT_DESTINATION_CONFLICT",()->prepare(source,store));
            archive(source,"home/.dsh/sessions/one/log.jsonl");
            rejects("NEXT_IMPORT_SESSION_REJECTED",()->prepare(source,store));
            archive(source,"home/.dsh/sessions/_no-cwd/one/session.v4.jsonl.zstd");
            rejects("NEXT_IMPORT_SESSION_REJECTED",()->prepare(source,store));
            need(store.read().version==0,"bad_history_never_commits");
            archive(source,SOURCE);
            try(StandaloneBackupImport.Prepared preview=prepare(source,store)){
                need(preview.sessions==1&&preview.workspace==1&&preview.excluded==4,"safe_preview_scope");
                need(store.read().version==0,"preview_never_publishes");
                rejects("NEXT_IMPORT_CONFIRMATION_SCOPE",()->preview.commit(foreign));
                need(preview.commit(store)==1,"confirmed_atomic_import");
                rejects("NEXT_IMPORT_CONFIRMATION_SCOPE",()->preview.commit(store));
            }
            byte[] bytes=store.read().bytes;
            try{
                String encoded=new String(bytes,StandardCharsets.UTF_8);
                need(encoded.contains("/dsh-home/sessions/_no-cwd/one/session.v4.jsonl.zstd")&&encoded.contains("/dsh-workspace/folder/file.txt")&&
                        !encoded.contains("excluded-")&&!encoded.contains(".credentials.yaml"),"retained_snapshot_paths");
            }finally{Arrays.fill(bytes,(byte)0);}
            rejects("NEXT_IMPORT_DESTINATION_NOT_EMPTY",()->prepare(source,store));
            try(StandaloneBackupImport.Prepared preview=prepare(source,foreign)){
                foreign.bindLaunch(new Object());
                rejects("NEXT_IMPORT_DESTINATION_ACTIVE",()->preview.commit(foreign));
                need(foreign.read().version==0,"active_store_preserved");
            }
        } finally{Files.deleteIfExists(source);ProfileSnapshotWireTest.clean(root);ProfileSnapshotWireTest.clean(second);}
        System.out.println("STANDALONE_BACKUP_PREVIEW_SCOPED_ATOMIC_IMPORT_AND_REJECTION=PASS_HOST");
    }
}
