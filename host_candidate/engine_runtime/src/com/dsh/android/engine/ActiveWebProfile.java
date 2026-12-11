package com.dsh.android.engine;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.*;

/** Point-in-time inputs read by v138 prepareProfile("web") and its home patch.
 * Neither sessions nor the Android user's workspace and credential files leave
 * the live store. Unsupported local dependencies cannot become a default probe. */
final class ActiveWebProfile implements AutoCloseable {
    private static final String HOME="/dsh-home", WEB=HOME+"/profiles/web";
    private static final String[] FILES={ WEB+"/package.json", WEB+"/cordis.patch.yml", HOME+"/cordis.patch.yml" };
    private static final int LIMIT=256*1024;
    private final byte[][] contents=new byte[FILES.length][];
    private boolean closed;

    static ActiveWebProfile read(DurableSessionSnapshot.State state) throws IOException {
        ActiveWebProfile profile=new ActiveWebProfile();
        try {
            SessionSnapshotCodec.validate(state.bytes);
            DataInputStream in=new DataInputStream(new ByteArrayInputStream(state.bytes));
            in.readLong();
            int count=in.readInt();
            for(int i=0;i<count;i++){
                String path=string(in,in.readUnsignedShort());
                int type=in.readUnsignedByte();
                in.readUnsignedShort();
                in.readLong();
                int size=in.readInt(), slot=Arrays.asList(FILES).indexOf(path);
                if(slot<0&&path.startsWith(WEB+"/")&&!path.equals(WEB+"/cordis.yml"))
                    throw new IOException("NEXT_PROFILE_UNSUPPORTED_DEPENDENCY");
                if(type==2){
                    String target=string(in,size);
                    if(slot>=0||Arrays.asList(FILES).contains(target))throw new IOException("NEXT_PROFILE_LINK");
                }else if(slot>=0){
                    if(type!=0||size>LIMIT)throw new IOException("NEXT_PROFILE_FILE");
                    byte[] data=new byte[size];
                    profile.contents[slot]=data;
                    in.readFully(data);
                }else{
                    if(in.skipBytes(size)!=size)throw new EOFException();
                }
            }
            if(profile.contents[0]==null)throw new IOException("NEXT_ACTIVE_PROFILE_MISSING");
            return profile;
        }catch(IOException|RuntimeException failure){profile.close();throw failure;}
        finally{Arrays.fill(state.bytes,(byte)0);}
    }

    private static String string(DataInputStream input,int size)throws IOException{
        byte[] bytes=new byte[size];input.readFully(bytes);return new String(bytes,StandardCharsets.UTF_8);
    }

    void writeConfigInputs(OutputStream target)throws IOException{
        if(closed)throw new IOException("NEXT_PROFILE_REVOKED");
        DataOutputStream out=new DataOutputStream(target);
        out.writeBytes("DSHACT01");
        for(byte[] data:contents){out.writeInt(data==null?-1:data.length);if(data!=null)out.write(data);}
    }

    DurableSessionSnapshot temporaryStore()throws IOException{
        if(closed)throw new IOException("NEXT_PROFILE_REVOKED");
        int count=4;
        for(byte[] data:contents)if(data!=null)count++;
        ByteArrayOutputStream encoded=new ByteArrayOutputStream();
        DataOutputStream out=new DataOutputStream(encoded);
        out.writeBytes("DSHFS001");out.writeInt(count);
        for(String dir:new String[]{HOME,HOME+"/profiles",WEB,"/dsh-workspace"})entry(out,dir,null);
        for(int i=0;i<FILES.length;i++)if(contents[i]!=null)entry(out,FILES[i],contents[i]);
        byte[] payload=encoded.toByteArray();
        DurableSessionSnapshot store=DurableSessionSnapshot.temporaryGuest();
        try{store.commitInitialImport(payload);return store;}
        catch(IOException|RuntimeException failure){store.close();throw failure;}
        finally{Arrays.fill(payload,(byte)0);}
    }
    private static void entry(DataOutputStream out,String name,byte[] data)throws IOException{
        byte[] path=name.getBytes(StandardCharsets.UTF_8);
        out.writeShort(path.length);out.write(path);out.writeByte(data==null?1:0);
        out.writeShort(data==null?0700:0600);out.writeLong(0);out.writeInt(data==null?0:data.length);
        if(data!=null)out.write(data);
    }
    @Override public void close(){closed=true;for(byte[] data:contents)if(data!=null)Arrays.fill(data,(byte)0);}
}
