package com.dsh.android.engine;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.zip.*;
import static com.dsh.android.engine.OriginalMainHttpChecks.*;

/** A v138 export through preview, actual recorded Node output and original session/page. */
public final class ImportedHistoryControl {
    static void entry(ZipOutputStream zip,String name,byte[] data)throws IOException{
        zip.putNextEntry(new ZipEntry(name));
        zip.write(data);
        zip.closeEntry();
    }
    static byte[] bytes(String text){return text.getBytes(StandardCharsets.UTF_8);}
    public static void main(String[] args)throws Exception{
        Path root=ProfileSnapshotWireTest.root(),archive=Files.createTempFile("next-history-", ".zip");
        try{
            // The original v4 encoder produced this header and event. The zstd
            // export has independent native frames for header and durable events.
            byte[] compressed=java.util.Base64.getDecoder().decode("KLUv/QRYRQMAogcYGnBL23AMtdVD2CKgkWZK9boX1OB/4bP0cxcHgIfgnKy6QUm0JvF0tF2TQZzx+B8U2fxjlCpWLkiiGPAZl2MbnLeAX/N1bE65VsmD7ErFuM+IbIRbX9isJFK9+nzVWDsCAQAqlCYjkPh4KLUv/QRYLQQAokkdHYA1bQOEWcJkb3QTMqKh4XYSDQZVZIZQIeaoYocBgtYO7clmylIkq5pPokjqdO5x0PHeA9rMgO+knVT5NZMOwBleyyKKfw9Q+7txMDrenDN8dprfTdK18vhV0JKIRfhHwCs6/bseyaxosMrI8bqS/hl4AeWzBACqUfiBqDtkq4XAZpNEbuU=");
            try(ZipOutputStream zip=new ZipOutputStream(Files.newOutputStream(archive))){
                entry(zip,"DSH-BACKUP.txt",bytes("DSH Android 用户数据备份\n"));
                entry(zip,"home/.dsh/sessions/--dsh-workspace--/export-control/session.v4.jsonl.zstd",compressed);
                entry(zip,"workspace/exported.txt",bytes("migration-workspace-canary"));
                entry(zip,"home/.dsh/.credentials.yaml",bytes("exclude-this-control"));
            }
            try(DurableSessionSnapshot store=new DurableSessionSnapshot(root,ProfileSnapshotWireTest.OWNER);
                ZipFile zip=new ZipFile(archive.toFile());
                StandaloneBackupImport.Prepared preview=StandaloneBackupImport.preview(zip,store,
                    ()->new ProcessBuilder(args[0],"--permission","--allow-fs-read="+args[7],args[7]).start())){
                if(preview.sessions!=1||preview.workspace!=1||preview.excluded!=1||
                        store.read().version!=0||preview.commit(store)!=1)throw new AssertionError("migration preview");
            }
            OriginalClientPlugin browser=OriginalMainHostControlTest.readPlugin(OriginalClientPlugin.Kind.BROWSER,args[5]);
            OriginalClientPlugin mobile=OriginalMainHostControlTest.readPlugin(OriginalClientPlugin.Kind.MOBILE,args[6]);
            try(OriginalMainHostControlTest.Activation a=new OriginalMainHostControlTest.Activation(args,root,
                    OriginalMainHostControlTest.launch(0,false,mobile,browser),2)){
                a.login();
                String request="{\"type\":\"client-request\",\"rpcId\":\"imported\",\"method\":\"session/page\","
                    +"\"payload\":{\"args\":{\"request\":{\"address\":{\"kind\":\"session\",\"sessionId\":\"export-control\"},"
                    +"\"throughSeq\":0,\"maxMessages\":8}}}}";
                Reply page=request(a.port,"/api/session/page",a.cookie,request);
                if(page.status!=200||!new String(page.body,StandardCharsets.UTF_8).contains("migration-history-canary"))
                    throw new AssertionError("original restored session page");
            }
            System.out.println("NEXT_IMPORTED_V138_ZSTD_HISTORY_PAGE_AND_WORKSPACE_FILE=PASS_HOST");
        }finally{Files.deleteIfExists(archive);ProfileSnapshotWireTest.clean(root);}
    }
}
