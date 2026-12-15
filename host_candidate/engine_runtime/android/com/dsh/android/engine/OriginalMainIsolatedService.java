package com.dsh.android.engine;
import android.app.Service;import android.content.Intent;import android.os.*;
import com.dsh.android.p48.P48FixedIsolatedChild;
import com.dsh.android.p50.P50OriginalNodeFixedChild;
import com.dsh.android.p68.P68AndroidBinderIntake.WorkerPipes;
import java.io.IOException;

/** One fixed web-main lease in a private isolated process. */
public final class OriginalMainIsolatedService extends Service {
  static final int WEB_MAIN_HTTP_ACK = 491;
  static final int FRESH_CONFIG = 1, ACTIVE_CONFIG = 2, BACKUP_PREVIEW = 3;
  private boolean used,stopping,config;private int hostUid;private String session;private long epoch,requestSeq;
  private Messenger host;
  private P50OriginalNodeFixedChild child;
  private final Messenger inbox=new Messenger(new Handler(Looper.getMainLooper()){
    @Override public void handleMessage(Message message){
      boolean testPackage="com.dsh.p51.networkprobe".equals(getPackageName());
      if(message.sendingUid!=hostUid||!android.os.Process.isIsolated()
          ||(!testPackage&&!P50OriginalNodeFixedChild.releaseIdentityProvisioned(getPackageName())))return;
      Bundle data=message.getData();
      if(message.what==P48FixedIsolatedChild.START){
        if(used)return;
        used=true;
        WorkerPipes pipes=null;
        try{
          String claimed=data.getString("session");long issued=data.getLong("issued_ms"),now=SystemClock.elapsedRealtime();
          long generation=data.getLong("epoch");
          int mode=data.getInt("mode");
          if(claimed==null||!claimed.matches("[0-9a-f]{64}")||generation<=0||issued<=0||
              now<issued||now-issued>12000||data.getLong("request_seq")!=1||message.replyTo==null)
            throw new SecurityException("HTTP_TEST_ONE_USE_LEASE");
          if(data.containsKey("mode")&&((mode!=FRESH_CONFIG&&mode!=ACTIVE_CONFIG&&mode!=BACKUP_PREVIEW)||!P50OriginalNodeFixedChild.workspaceIdentityProvisioned(getPackageName())))
            throw new SecurityException("WORKER_MODE_REQUIRED");
          config=mode==FRESH_CONFIG||mode==ACTIVE_CONFIG||mode==BACKUP_PREVIEW;
          pipes=WorkerPipes.receive(data.getBundle("process_pipes"),message.sendingUid,hostUid);
          session=claimed;epoch=generation;requestSeq=1;
          host=message.replyTo;
          child=mode==BACKUP_PREVIEW
              ?P50OriginalNodeFixedChild.nextBackupPreview(OriginalMainIsolatedService.this,host,session,pipes)
              :mode==ACTIVE_CONFIG
              ?P50OriginalNodeFixedChild.nextActiveDiagnostic(OriginalMainIsolatedService.this,host,session,pipes)
              :config
              ?P50OriginalNodeFixedChild.nextFreshDiagnostic(OriginalMainIsolatedService.this,host,session,pipes)
              :testPackage
              ?P50OriginalNodeFixedChild.originalWebMainTest(OriginalMainIsolatedService.this,host,session,pipes)
              :P50OriginalNodeFixedChild.originalWebMain(OriginalMainIsolatedService.this,host,session,pipes);
          child.start();
        }catch(IOException|RuntimeException denied){if(pipes!=null)pipes.close();stopChild();}
        return;
      }
      if(!used||session==null||!session.equals(data.getString("session"))||epoch!=data.getLong("epoch")||
          data.getLong("request_seq")!=requestSeq+1)return;
      if(message.what==P50OriginalNodeFixedChild.WEB_MAIN_HTTP_VERIFIED){
        if(config||stopping||child==null)return;
        requestSeq++;
        if(child.confirmWebMainHttpVerified()){
          Bundle receipt=new Bundle();
          receipt.putString("session",session);
          receipt.putLong("epoch",epoch);
          receipt.putLong("request_seq",requestSeq);
          if(P50OriginalNodeFixedChild.workspaceIdentityProvisioned(getPackageName())){
            byte[] environment=child.liveNextEnvironment();
            if(environment==null){stopChild();return;}
            receipt.putByteArray("launch_env_sha256",environment);
          }
          Message ack=Message.obtain(null,WEB_MAIN_HTTP_ACK);
          ack.setData(receipt);
          try{host.send(ack);}catch(RemoteException lost){stopChild();}
        }
        return;
      }
      if(message.what!=P48FixedIsolatedChild.STOP&&message.what!=P48FixedIsolatedChild.KILL)return;
      requestSeq++;
      stopping=true;
      if(child!=null)child.stop(message.what==P48FixedIsolatedChild.KILL);
    }
  });
  @Override public void onCreate(){super.onCreate();hostUid=getApplicationInfo().uid;}
  @Override public IBinder onBind(Intent intent){return inbox.getBinder();}
  private void stopChild(){stopping=true;if(child!=null)child.stop(true);}
  @Override public boolean onUnbind(Intent intent){stopChild();return false;}
  @Override public void onDestroy(){stopChild();super.onDestroy();}
}
