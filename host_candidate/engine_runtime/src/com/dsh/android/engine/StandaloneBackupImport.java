package com.dsh.android.engine;

import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.text.Normalizer;
import java.util.Arrays;
import java.util.Enumeration;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.zip.CRC32;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

/** Preflight a v138 user export. Hold only a proposed virtual snapshot until
 * the UI confirms import into this exact, currently empty owner store. */
final class StandaloneBackupImport {
    private static final String MANIFEST = "DSH-BACKUP.txt";
    private static final String SESSION_ROOT = "home/.dsh/sessions/";
    private static final String WORKSPACE_ROOT = "workspace/";
    private static final int FILE_LIMIT = 8 * 1024 * 1024;
    private static final int MAX_HEADER = 32 * 1024;

    static final class Prepared implements AutoCloseable {
        private final DurableSessionSnapshot owner;
        private byte[] payload;
        final int sessions, workspace, excluded;
        final long bytes;

        private Prepared(DurableSessionSnapshot owner, byte[] payload, int sessions,
                int workspace, int excluded, long bytes) {
            this.owner=owner;this.payload=payload;this.sessions=sessions;this.workspace=workspace;
            this.excluded=excluded;this.bytes=bytes;
        }

        synchronized long commit(DurableSessionSnapshot confirmedOwner) throws IOException {
            if (payload==null||confirmedOwner!=owner) throw new IOException("NEXT_IMPORT_CONFIRMATION_SCOPE");
            try { return owner.commitInitialImport(payload); }
            finally { close(); }
        }

        @Override public synchronized void close() {
            if(payload!=null){Arrays.fill(payload,(byte)0);payload=null;}
        }
    }

    static Prepared preview(ZipFile export, DurableSessionSnapshot owner, BackupSessionCodec.Factory factory) throws IOException {
        DurableSessionSnapshot.State initial=owner.read();
        Arrays.fill(initial.bytes,(byte)0);
        if(initial.version!=0)throw new IOException("NEXT_IMPORT_DESTINATION_NOT_EMPTY");
        Map<String,byte[]> snapshot=new LinkedHashMap<>();
        Set<String> archivePaths=new HashSet<>(), snapshotPaths=new HashSet<>();
        directory(snapshot,snapshotPaths,"/dsh-home");
        directory(snapshot,snapshotPaths,"/dsh-workspace");
        int sessions=0,workspace=0,excluded=0;
        long bytes=0;
        boolean hasManifest=false;
        try (BackupSessionCodec codec=new BackupSessionCodec(factory)) {
            Enumeration<? extends ZipEntry> entries=export.entries();
            while(entries.hasMoreElements()){
                ZipEntry entry=entries.nextElement();
                String name=entry.getName();
                if(entry.isDirectory())name=name.substring(0,name.length()-1);
                checkPath(name);
                if(!archivePaths.add(fold(name))||archivePaths.size()>SessionSnapshotCodec.MAX_ENTRIES)
                    throw new IOException("NEXT_IMPORT_DUPLICATE_OR_ENTRY_LIMIT");
                if(name.equals(MANIFEST)&&!entry.isDirectory()){
                    byte[] header=read(export,entry,MAX_HEADER);
                    try{
                        String text=new String(header,StandardCharsets.UTF_8);
                        if(!text.startsWith("DSH Android 用户数据备份\n")&&!text.startsWith("DSH Android 用户数据备份\r\n"))
                            throw new IOException("NEXT_IMPORT_EXPORT_FORMAT");
                    }finally{Arrays.fill(header,(byte)0);}
                    hasManifest=true;
                    continue;
                }
                boolean session=name.startsWith(SESSION_ROOT);
                boolean inWorkspace=name.startsWith(WORKSPACE_ROOT);
                String relative=session?name.substring(SESSION_ROOT.length()):inWorkspace?name.substring(WORKSPACE_ROOT.length()):"";
                if(entry.isDirectory()||relative.isEmpty()||reserved(relative)||
                        (session&&!relative.endsWith(".jsonl")&&!relative.endsWith(".jsonl.zstd"))){excluded++;continue;}
                String destination=(session?"/dsh-home/sessions/":"/dsh-workspace/")+relative;
                if(session&&!relative.endsWith(".zstd"))destination+=".zstd";
                directory(snapshot,snapshotPaths,destination.substring(0,destination.lastIndexOf('/')));
                if(!snapshotPaths.add(fold(destination))||snapshot.size()>=SessionSnapshotCodec.MAX_ENTRIES)
                    throw new IOException("NEXT_IMPORT_DESTINATION_CONFLICT");
                byte[] data=read(export,entry,(int)Math.min(FILE_LIMIT,SessionSnapshotCodec.MAX_DATA-bytes));
                if(session){
                    byte[] source=data;
                    try{data=codec.normalize(relative,source,(int)Math.min(FILE_LIMIT,SessionSnapshotCodec.MAX_DATA-bytes));}
                    finally{Arrays.fill(source,(byte)0);}
                }
                snapshot.put(destination,data);
                bytes+=data.length;
                if(session)sessions++;else workspace++;
            }
            codec.finish();
            if(!hasManifest||sessions+workspace==0)throw new IOException("NEXT_IMPORT_EMPTY_OR_FORMAT");
            ByteArrayOutputStream encoded=new ByteArrayOutputStream();
            try(DataOutputStream output=new DataOutputStream(encoded)){
                output.writeBytes("DSHFS001");output.writeInt(snapshot.size());
                for(Map.Entry<String,byte[]> file:snapshot.entrySet()){
                    byte[] name=file.getKey().getBytes(StandardCharsets.UTF_8),data=file.getValue();
                    output.writeShort(name.length);output.write(name);
                    output.writeByte(data==null?1:0);output.writeShort(data==null?0700:0600);
                    output.writeLong(0);output.writeInt(data==null?0:data.length);
                    if(data!=null)output.write(data);
                }
            }
            byte[] payload=encoded.toByteArray();
            try{SessionSnapshotCodec.validate(payload);}
            catch(IOException invalid){Arrays.fill(payload,(byte)0);throw invalid;}
            return new Prepared(owner,payload,sessions,workspace,excluded,bytes);
        }finally{for(byte[] data:snapshot.values())if(data!=null)Arrays.fill(data,(byte)0);}
    }

    private static byte[] read(ZipFile file, ZipEntry entry, int maximum) throws IOException {
        if(entry.getSize()<0||entry.getSize()>maximum)throw new IOException("NEXT_IMPORT_SIZE");
        byte[] contents=new byte[(int)entry.getSize()];
        try(InputStream input=file.getInputStream(entry)){
            int offset=0;
            while(offset<contents.length){
                int count=input.read(contents,offset,contents.length-offset);
                if(count<1)throw new IOException("NEXT_IMPORT_TRUNCATED");
                offset+=count;
            }
            CRC32 crc=new CRC32();crc.update(contents);
            if(input.read()!=-1||crc.getValue()!=entry.getCrc())throw new IOException("NEXT_IMPORT_CRC");
            return contents;
        }catch(IOException|RuntimeException error){Arrays.fill(contents,(byte)0);throw error;}
    }

    private static void directory(Map<String,byte[]> files, Set<String> paths, String path)throws IOException {
        if(files.containsKey(path)){
            if(files.get(path)!=null)throw new IOException("NEXT_IMPORT_DESTINATION_CONFLICT");
            return;
        }
        int slash=path.lastIndexOf('/');
        if(slash>0)directory(files,paths,path.substring(0,slash));
        if(!paths.add(fold(path))||files.size()>=SessionSnapshotCodec.MAX_ENTRIES)
            throw new IOException("NEXT_IMPORT_DESTINATION_CONFLICT");
        files.put(path,null);
    }

    private static String fold(String path){return Normalizer.normalize(path,Normalizer.Form.NFC).toLowerCase(Locale.ROOT);}

    private static void checkPath(String name)throws IOException {
        if(name.getBytes(StandardCharsets.UTF_8).length>4000||name.indexOf('\\')>=0||name.indexOf(':')>=0||
                name.chars().anyMatch(c->c<32||c==127))throw new IOException("NEXT_IMPORT_PATH");
        String[] components=name.split("/",-1);
        if(components.length>60)throw new IOException("NEXT_IMPORT_PATH");
        for(String component:components)if(component.isEmpty()||component.equals(".")||component.equals("..")||
                component.getBytes(StandardCharsets.UTF_8).length>255)throw new IOException("NEXT_IMPORT_PATH");
    }

    private static boolean reserved(String relative){
        for(String part:fold(relative).split("/"))if(part.startsWith(".")||
                part.matches("(credentials?|cookies?|passwords?|tokens?|secrets?)([._-].*)?")||
                part.matches(".*\\.(pem|p12|pfx|jks|key|keystore)"))return true;
        return false;
    }
}
