package com.dsh.android.engine;
import android.app.Application;
import android.content.*;import android.os.*;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.ServiceInfo;
import android.system.ErrnoException;
import android.system.OsConstants;
import com.dsh.android.p48.P48FixedIsolatedChild;
import com.dsh.android.p50.P50OriginalNodeFixedChild;
import com.dsh.android.p50.P50OriginalEngineConfig;
import com.dsh.android.p68.P68AndroidBinderIntake;
import com.dsh.android.p68.P184ChildStartReceipt;
import com.dsh.p37.P37RemoteProcess;
import java.io.*;import java.security.*;import java.util.*;import java.util.concurrent.*;import java.util.concurrent.atomic.*;import java.util.function.LongConsumer;

/** One app-owned isolated binding. A connection alone never grants a Node launch. */
final class OriginalMainSession implements AutoCloseable {
  enum LaunchPhase { RESERVATION, RESOURCE_TRANSFER, LOOPBACK_TRANSPORT }
  static final class ResourceFailure extends IOException {
    private ResourceFailure(String code){super(code);}
  }
  private final Context context;private final ComponentName component;
  private final Object receiver;
  private final LongConsumer progress;private final Handler main=new Handler(Looper.getMainLooper());
  private final AtomicBoolean closed=new AtomicBoolean();
  private final AtomicBoolean bindRequested=new AtomicBoolean(),childClaimed=new AtomicBoolean();
  private final CompletableFuture<Void> connected=new CompletableFuture<>();
  private final CompletableFuture<P37RemoteProcess> started=new CompletableFuture<>();
  private final CompletableFuture<Void> httpAcknowledged=new CompletableFuture<>();
  private final CountDownLatch terminalObserved=new CountDownLatch(1);
  final String session;final long epoch=SystemClock.elapsedRealtimeNanos();
  private long requestSequence=1,pendingHttpSequence;
  private boolean bound,linked,handedOut,startTransferred;
  private volatile Messenger worker;
  private volatile P68AndroidBinderIntake.HostPipes pipes;
  private P68AndroidBinderIntake intake;
  private volatile P37RemoteProcess process;
  private HttpProcessTransport launchTransport;
  private OriginalAndroidWebLaunch launchOwner;
  private boolean environmentRevoked;
  private OriginalMainSession diagnosticChild;
  private boolean subordinate,backupPreview;
  private volatile P50OriginalEngineConfig configOwner;
  private P184ChildStartReceipt configReceipt;
  private OriginalAndroidWebLaunch accountModelOwner;
  private OriginalAccountModelEgress accountModelEgress;
  private boolean transportOpened,handoffOffered;
  private volatile String failure="NONE";
  private volatile long resourceWireBytes;
  private volatile String earlyChildFailure="NONE";
  private volatile String workerStdinTermination="UNREPORTED";
  private volatile String observedChildExit="UNREPORTED";
  private volatile LaunchPhase launchPhase=LaunchPhase.RESERVATION;
  private final IBinder.DeathRecipient died=()->main.post(()->reject("BINDER_DEATH"));
  private final Messenger inbox=new Messenger(new Handler(Looper.getMainLooper()){
    @Override public void handleMessage(Message message){
      if(closed.get()||intake==null)return;
      try{
        if(message.what==OriginalMainIsolatedService.WEB_MAIN_HTTP_ACK){
          acceptHttpAcknowledgment(message);
          return;
        }
        P68AndroidBinderIntake.Result result=intake.accept(message);
        if(result==P68AndroidBinderIntake.Result.REJECTED){reject("WORKER_PROTOCOL");return;}
        if(result==P68AndroidBinderIntake.Result.FAIL){
          if(message.arg1==6&&message.arg2>=0&&message.arg2<=255)
            observedChildExit=Integer.toString(message.arg2);
          reject("SUPERVISOR_"+com.dsh.android.p50.P50OriginalNodeFixedChild.failureStageName(message.arg1));
          return;
        }
        if(result==P68AndroidBinderIntake.Result.EXIT){
          revokeEnvironment();
          P37RemoteProcess exact=process;
          if(exact!=null&&exact.terminalReason()==P37RemoteProcess.TerminalReason.REMOTE_EXIT){
            observedChildExit=Integer.toString(exact.exitValue());
            workerStdinTermination=P68AndroidBinderIntake.WorkerPipes.stdinTerminationName(message.arg1);
          }
          terminalObserved.countDown();
          httpAcknowledged.completeExceptionally(new IOException("MAIN_OWNER_CHILD_EXITED"));
          return;
        }
        if(result!=P68AndroidBinderIntake.Result.CHILD_STARTED)return;
        if(handedOut){reject("CHILD_REPLAY");return;}handedOut=true;
        P37RemoteProcess received=(P37RemoteProcess)intake.processAfterAuthenticatedChildStart();
        P184ChildStartReceipt receipt=intake.takeVerifiedChildStartReceipt();
        if(received==null||receipt==null||
            (configOwner==null&&!receipt.consume(received,session,epoch))){reject("CHILD_RECEIPT");return;}
        if(configOwner!=null)configReceipt=receipt;
        process=received;if(closed.get()||!started.complete(received))received.destroyForcibly();
      }catch(RuntimeException bad){reject("BINDER_FRAME");}
    }
  });
  private final ServiceConnection connection=new ServiceConnection(){
    @Override public void onServiceConnected(ComponentName name,IBinder binder){
      if(closed.get())return;
      if(!component.equals(name)||worker!=null){reject("SERVICE_COMPONENT");return;}
      worker=new Messenger(binder);
      try{
        binder.linkToDeath(died,0);linked=true;
        connected.complete(null);
        startIfClaimed();
      }catch(RemoteException|RuntimeException bad){reject("SERVICE_LINK");}
    }
    @Override public void onServiceDisconnected(ComponentName name){reject("SERVICE_DISCONNECTED");}
    @Override public void onBindingDied(ComponentName name){reject("BINDING_DIED");}
    @Override public void onNullBinding(ComponentName name){reject("NULL_BINDING");}
  };
  OriginalMainSession(Context host,Object receiver,LongConsumer progress)throws IOException{
    context=verifyHost(host);
    this.receiver=receiver;
    requireReceiver();
    component=new ComponentName(context,OriginalMainIsolatedService.class);
    this.progress=progress;byte[] random=new byte[32];new SecureRandom().nextBytes(random);
    StringBuilder id=new StringBuilder();for(byte b:random)id.append(String.format(Locale.ROOT,"%02x",b&255));session=id.toString();Arrays.fill(random,(byte)0);
  }
  static Context verifyHost(Context host)throws IOException{
    if(host==null||Build.VERSION.SDK_INT<35||android.os.Process.isIsolated())
      throw new IOException("MAIN_OWNER_APP_REQUIRED");
    Context app=host.getApplicationContext();
    if(!(app instanceof Application)||app.isDeviceProtectedStorage()
        ||!app.getPackageName().equals(Application.getProcessName())
        ||app.checkSelfPermission(android.Manifest.permission.INTERNET)!=PackageManager.PERMISSION_GRANTED)
      throw new IOException("MAIN_OWNER_APP_REQUIRED");
    UserManager users=app.getSystemService(UserManager.class);
    if(users==null||!users.isUserUnlocked())throw new IOException("MAIN_OWNER_USER_LOCKED");
    PackageInfo installed=OriginalRuntimeSource.installedBase(app);
    String packageName=app.getPackageName();
    if(P50OriginalNodeFixedChild.releaseIdentityProvisioned(packageName)
        &&(!"com.dsh.android.DshApplication".equals(app.getClass().getName())
            ||installed.getLongVersionCode()!=139))
      throw new IOException("MAIN_OWNER_ORIGINAL_VERSION");
    try{
      ComponentName target=new ComponentName(app,OriginalMainIsolatedService.class);
      ServiceInfo service=app.getPackageManager().getServiceInfo(target,0);
      int disallowed=ServiceInfo.FLAG_EXTERNAL_SERVICE|ServiceInfo.FLAG_ALLOW_SHARED_ISOLATED_PROCESS;
      if(service==null||!service.enabled||service.exported||service.directBootAware
          ||(service.flags&ServiceInfo.FLAG_ISOLATED_PROCESS)==0||(service.flags&disallowed)!=0
          ||!packageName.equals(service.packageName)||!target.getClassName().equals(service.name)
          ||!(packageName+":main_isolated").equals(service.processName)
          ||service.applicationInfo==null||service.applicationInfo.uid!=installed.applicationInfo.uid
          ||!installed.applicationInfo.sourceDir.equals(service.applicationInfo.sourceDir))
        throw new IOException("MAIN_OWNER_PRIVATE_ISOLATED_COMPONENT");
    }catch(PackageManager.NameNotFoundException missing){
      throw new IOException("MAIN_OWNER_PRIVATE_ISOLATED_COMPONENT");
    }
    return app;
  }
  private void requireReceiver()throws IOException{
    try{
      Class<?> engine=Class.forName("com.dsh.android.EngineManager",false,context.getClassLoader());
      if(receiver==null||receiver.getClass()!=engine)
        throw new IOException("MAIN_OWNER_ENGINE_RECEIVER");
      if(P50OriginalNodeFixedChild.releaseIdentityProvisioned(context.getPackageName())){
        Object current=engine.getDeclaredMethod("access$getInstance$cp").invoke(null);
        Object owner=engine.getDeclaredMethod("access$getContext$p",engine).invoke(null,receiver);
        if(current!=receiver||owner!=context)throw new IOException("MAIN_OWNER_ENGINE_RECEIVER");
      }
    }catch(ReflectiveOperationException|RuntimeException|LinkageError denied){
      throw new IOException("MAIN_OWNER_ENGINE_RECEIVER");
    }
  }
  void bind(){
    if(!bindRequested.compareAndSet(false,true))throw new IllegalStateException("MAIN_BIND_ALREADY_REQUESTED");
    main.post(()->{
      if(closed.get())return;
      try{
        // A new instance name forces a distinct lease/isolated process for each
        // generation; old Binder callbacks remain bound to this exact object.
        bound=context.bindIsolatedService(new Intent().setComponent(component),Context.BIND_AUTO_CREATE,
            "main_"+session,task->main.post(task),connection);
        if(!bound)reject("BIND_REJECTED");
      }catch(RuntimeException denied){reject("BIND_EXCEPTION");}
    });
  }
  void awaitUnclaimedBinding()throws IOException,InterruptedException{
    if(Looper.myLooper()==Looper.getMainLooper()||!bindRequested.get())
      throw new IOException("MAIN_OWNER_BIND_REQUIRED");
    try{connected.get(15,TimeUnit.SECONDS);}
    catch(ExecutionException|TimeoutException denied){close();throw new IOException("MAIN_OWNER_BIND_UNAVAILABLE");}
    synchronized(this){
      if(closed.get()||childClaimed.get()||startTransferred||pipes!=null||started.isDone())
        throw new IOException("MAIN_OWNER_BIND_HAS_CHILD");
    }
  }
  private synchronized void startIfClaimed(){
    if(closed.get()||!linked||startTransferred||(launchOwner==null&&configOwner==null&&!backupPreview))return;
    startTransferred=true;
    try{
      requireReceiver();
      if(configOwner!=null){
        if(!configOwner.permitsNext(session,epoch))throw new IOException("NEXT_CONFIG_LEASE_REQUIRED");
      }else if(!backupPreview)launchOwner.requireClaim(context);
      pipes=P68AndroidBinderIntake.HostPipes.create();
      intake=new P68AndroidBinderIntake(session,new P37RemoteProcess.RemoteControl(){
        public void requestGracefulStop(){control(P48FixedIsolatedChild.STOP);}
        public void requestForceStop(){control(P48FixedIsolatedChild.KILL);}
      },pipes,epoch);
      Bundle data=new Bundle();data.putString("session",session);data.putLong("epoch",epoch);data.putLong("request_seq",1);
      if(backupPreview)data.putInt("mode",OriginalMainIsolatedService.BACKUP_PREVIEW);
      else if(configOwner!=null)data.putInt("mode",subordinate?OriginalMainIsolatedService.ACTIVE_CONFIG:OriginalMainIsolatedService.FRESH_CONFIG);
      data.putLong("issued_ms",SystemClock.elapsedRealtime());data.putBundle("process_pipes",pipes.workerBundle());
      Message request=Message.obtain(null,P48FixedIsolatedChild.START);request.setData(data);request.replyTo=inbox;
      worker.send(request);
    }catch(IOException|RemoteException|RuntimeException bad){reject("START_TRANSFER");}
    finally{if(pipes!=null){if(!pipes.closeWorkerCopies())reject("PIPE_OWNERSHIP");if(closed.get())pipes.close();}}
  }
  P37RemoteProcess awaitChild(OriginalAndroidWebLaunch owner)throws Exception{
    if(Looper.myLooper()==Looper.getMainLooper())throw new IllegalStateException("MAIN_TEST_BACKGROUND_REQUIRED");
    synchronized(this){
      if(!bindRequested.get()||closed.get()||owner==null||owner.engine!=receiver||subordinate!=owner.probeOnly()
          ||(accountModelOwner!=null&&accountModelOwner!=owner)
          ||!childClaimed.compareAndSet(false,true))
        throw new IOException("MAIN_CHILD_CLAIM_DENIED");
      owner.claimFor(context);
      launchOwner=owner;
      main.post(this::startIfClaimed);
    }
    return awaitProcess();
  }
  P37RemoteProcess awaitBackupPreview()throws IOException{
    synchronized(this){
      if(Looper.myLooper()==Looper.getMainLooper()||!NextLocalEngine.PACKAGE.equals(context.getPackageName())||
          !bindRequested.get()||closed.get()||subordinate||accountModelOwner!=null||
          !childClaimed.compareAndSet(false,true))throw new IOException("NEXT_BACKUP_CHILD_REQUIRED");
      backupPreview=true;
      main.post(this::startIfClaimed);
    }
    return awaitProcess();
  }
  P37RemoteProcess awaitConfiguration(P50OriginalEngineConfig owner)throws IOException{
    if(Looper.myLooper()==Looper.getMainLooper())throw new IllegalStateException("NEXT_CONFIG_BACKGROUND_REQUIRED");
    synchronized(this){
      if(!NextLocalEngine.PACKAGE.equals(context.getPackageName())||!bindRequested.get()||closed.get()||
          owner==null||!owner.permitsNext(session,epoch)||accountModelOwner!=null||
          !childClaimed.compareAndSet(false,true))throw new IOException("NEXT_CONFIG_LEASE_REQUIRED");
      configOwner=owner;
      main.post(this::startIfClaimed);
    }
    return awaitProcess();
  }
  Object readConfiguration(P50OriginalEngineConfig owner,P37RemoteProcess exact)throws Exception{
    P184ChildStartReceipt receipt;
    synchronized(this){
      if(closed.get()||configOwner!=owner||exact!=process||configReceipt==null)
        throw new IOException("NEXT_CONFIG_RECEIPT_REQUIRED");
      receipt=configReceipt;
      configReceipt=null;
    }
    return owner.invoke(exact,receipt);
  }
  private P37RemoteProcess awaitProcess()throws IOException{
    try{
      P37RemoteProcess child=started.get(15,TimeUnit.SECONDS);
      if(closed.get())throw new IOException("MAIN_TEST_SESSION_CLOSED");
      return child;
    }catch(InterruptedException interrupted){Thread.currentThread().interrupt();close();throw new InterruptedIOException("MAIN_TEST_CHILD_INTERRUPTED");}
    catch(ExecutionException|TimeoutException bad){close();throw new IOException("MAIN_TEST_CHILD_"+failure);}
  }
  String failure(){return failure;}
  LaunchPhase launchPhase(){return launchPhase;}
  long resourceWireBytes(){return resourceWireBytes;}
  String earlyChildFailure(){return earlyChildFailure;}
  String observedChildExit(){return observedChildExit;}
  String workerStdinTermination(){return workerStdinTermination;}
  String childState(){P37RemoteProcess child=process;return child==null?"NONE":child.terminalReason().name();}
  synchronized String transportFailure(){return launchTransport==null?"NONE/NONE":launchTransport.failure();}
  synchronized HttpProcessTransport ownedTransport(){return launchTransport;}
  HttpProcessTransport openLaunchTransport(P37RemoteProcess exact,OriginalAndroidWebLaunch launch)throws IOException{
    synchronized(this){
      if(!ownsReservation(launch,exact))
        throw new IOException("MAIN_LAUNCH_AUTHENTICATED_CHILD_REQUIRED");
      launch.requireClaim(context);
      transportOpened=true;
    }
    launchPhase=LaunchPhase.RESOURCE_TRANSFER;
    try{transferResources(exact);}
    catch(ResourceFailure denied){
      if("MAIN_OWNER_RESOURCE_PIPE_CLOSED".equals(denied.getMessage()))observeEarlyChildFailure(exact);
      throw denied;
    }
    if(closed.get()||!ownsChild(exact))throw new IOException("MAIN_TEST_SESSION_CLOSED");
    launchPhase=LaunchPhase.LOOPBACK_TRANSPORT;
    OriginalAccountModelEgress grant;
    synchronized(this){
      if(accountModelEgress!=null&&accountModelOwner!=launch)
        throw new IOException("MODEL_ORIGINAL_LAUNCH_REQUIRED");
      grant=accountModelEgress;
    }
    HttpProcessTransport transport=HttpProcessTransport.forOriginalWebLaunch(exact,session,epoch,launch.plan,
        grant,launch.nextAccount!=null);
    try{
      synchronized(this){
        if(closed.get())throw new IOException("MAIN_TEST_SESSION_CLOSED");
        if(grant!=null&&!grant.isFor(launch.plan,epoch))throw new IOException("MODEL_ORIGINAL_LAUNCH_REQUIRED");
        launchTransport=transport;
      }
      return transport;
    }catch(IOException|RuntimeException denied){transport.close();throw denied;}
  }
  private void observeEarlyChildFailure(P37RemoteProcess exact){
    if(closed.get())return;
    long deadline=System.nanoTime()+TimeUnit.SECONDS.toNanos(2);
    // The transport was never admitted. Releasing stdout allows the worker to
    // drain it, and the reader below consumes only bounded diagnostic stderr.
    try{exact.getInputStream().close();}catch(IOException ignored){}
    Thread reader=new Thread(()->earlyChildFailure=OriginalMainStartup.earlyChildFailure(exact.getErrorStream()),
        "dsh-main-rejected-stderr");
    reader.setDaemon(true);
    reader.start();
    try{
      terminalObserved.await(Math.max(0,deadline-System.nanoTime()),TimeUnit.NANOSECONDS);
      long remaining=deadline-System.nanoTime();
      if(remaining>0)reader.join(Math.max(1,TimeUnit.NANOSECONDS.toMillis(remaining)));
    }catch(InterruptedException interrupted){Thread.currentThread().interrupt();}
  }
  private void transferResources(P37RemoteProcess exact)throws IOException{
    OutputStream pipe=new FilterOutputStream(exact.getOutputStream()){
      private long next=32L*1024*1024;
      @Override public void write(int value)throws IOException{
        try{out.write(value);}catch(IOException failure){throw pipeFailure(failure);}
        advanced(1);
      }
      @Override public void write(byte[] bytes,int offset,int length)throws IOException{
        try{out.write(bytes,offset,length);}catch(IOException failure){throw pipeFailure(failure);}
        advanced(length);
      }
      @Override public void flush()throws IOException{
        try{out.flush();}catch(IOException failure){throw pipeFailure(failure);}
      }
      private void advanced(int count){
        resourceWireBytes+=count;
        if(progress!=null&&resourceWireBytes>=next){
          next=resourceWireBytes+32L*1024*1024;
          progress.accept(resourceWireBytes);
        }
      }
    };
    try(OriginalRuntimeSource source=OriginalRuntimeSource.open(context)){
      // P50 flushes the final frame after checking the seal. Leave the pipe
      // open for the HTTP preface.
      source.streamEngine(new BufferedOutputStream(pipe,65536));
    }catch(OriginalRuntimeSource.Denied denied){throw new ResourceFailure(denied.getMessage());}
    catch(ResourceFailure fixed){throw fixed;}
    catch(IOException failure){throw new ResourceFailure("MAIN_OWNER_RESOURCE_READ_OR_SEAL");}
  }
  private static ResourceFailure pipeFailure(IOException failure){
    Throwable cause=failure;
    for(int depth=0;cause!=null&&depth<8;depth++,cause=cause.getCause()){
      if(cause instanceof ErrnoException){
        int errno=((ErrnoException)cause).errno;
        if(errno==OsConstants.EPIPE)return new ResourceFailure("MAIN_OWNER_RESOURCE_PIPE_CLOSED");
        if(errno==OsConstants.EBADF)return new ResourceFailure("MAIN_OWNER_RESOURCE_PIPE_FD");
      }
    }
    return new ResourceFailure("MAIN_OWNER_RESOURCE_PIPE_IO");
  }
  private boolean ownsChild(P37RemoteProcess exact){
    return childClaimed.get()&&exact!=null&&process==exact&&exact.isAlive();
  }
  synchronized boolean ownsReservation(OriginalAndroidWebLaunch owner,P37RemoteProcess exact){
    return !closed.get()&&handoffOffered&&launchOwner==owner&&!transportOpened&&ownsChild(exact);
  }
  synchronized boolean ownsLaunch(OriginalAndroidWebLaunch owner,HttpProcessTransport transport){
    return !closed.get()&&launchOwner==owner&&launchTransport==transport&&ownsChild(process);
  }
  /** A trusted original-host account provider can authorize one exact launch
   * before Binder CLAIM. The returned handle only needs to be closed on revocation. */
  java.io.Closeable authorizeAccountModel(OriginalAndroidWebLaunch owner,
      OriginalAccountModelEgress.Credential credential)throws IOException {
    if(subordinate||!P50OriginalNodeFixedChild.releaseIdentityProvisioned(context.getPackageName())||owner==null||owner.probeOnly()
        ||(owner.nextWorkspace&&(owner.nextAccount==null||owner.nextAccount!=credential))
        ||owner.engine!=receiver||!owner.unclaimedBy(context))
      throw new IOException("MODEL_ORIGINAL_LAUNCH_REQUIRED");
    requireReceiver();
    OriginalAccountModelEgress egress=new OriginalAccountModelEgress(owner.plan,epoch,credential);
    try{
      synchronized(this){
        if(closed.get()||childClaimed.get()||accountModelOwner!=null||!owner.unclaimedBy(context))
          throw new IOException("MODEL_ORIGINAL_LAUNCH_REQUIRED");
        accountModelOwner=owner;
        accountModelEgress=egress;
      }
      return ()->{
        egress.close();
        HttpProcessTransport active;
        synchronized(this){active=accountModelEgress==egress?launchTransport:null;}
        if(active!=null)active.revokeAccountModelGrant(egress);
      };
    }catch(IOException|RuntimeException denied){egress.close();throw denied;}
  }
  void revokeAccountModel(){
    OriginalAccountModelEgress grant;
    HttpProcessTransport transport;
    synchronized(this){grant=accountModelEgress;transport=launchTransport;}
    if(grant!=null){
      grant.close();
      if(transport!=null)transport.revokeAccountModelGrant(grant);
    }
  }
  synchronized boolean reserveHandoff(OriginalAndroidWebLaunch owner,P37RemoteProcess exact){
    if(owner.probeOnly())return false;
    return reserveTransport(owner,exact);
  }
  synchronized void reserveProbe(OriginalAndroidWebLaunch owner,P37RemoteProcess exact)throws IOException{
    if(!subordinate||!owner.probeOnly()||accountModelOwner!=null||!reserveTransport(owner,exact))throw new IOException("NEXT_PROBE_CHILD");
  }
  private boolean reserveTransport(OriginalAndroidWebLaunch owner,P37RemoteProcess exact){
    if(closed.get()||handoffOffered||!ownsChild(exact)||launchOwner!=owner)return false;
    handoffOffered=true;
    return true;
  }
  private synchronized void acceptHttpAcknowledgment(Message message) {
    if(closed.get()||pendingHttpSequence==0||!ownsChild(process)
        ||message.sendingUid!=intake.isolatedUid()
        ||!process.matchesBoundIdentity(message.sendingUid,session))return;
    Bundle receipt=message.getData();
    boolean next=launchOwner!=null&&launchOwner.nextWorkspace;
    if(receipt.size()!=(next?4:3)||!session.equals(receipt.getString("session"))
        ||epoch!=receipt.getLong("epoch")
        ||pendingHttpSequence!=receipt.getLong("request_seq"))return;
    if(next){
      if(environmentRevoked)return;
      try{launchOwner.bindEnvironment(receipt.getByteArray("launch_env_sha256"));}
      catch(IOException denied){httpAcknowledged.completeExceptionally(denied);return;}
    }
    pendingHttpSequence=0;
    httpAcknowledged.complete(null);
  }
  void confirmHttpVerified(OriginalAndroidWebLaunch owner,HttpProcessTransport transport)
      throws IOException,InterruptedException {
    synchronized(this){
      if(owner.probeOnly()||!ownsLaunch(owner,transport)||!transport.hasCurrentReadyProof()||worker==null
          ||pendingHttpSequence!=0||httpAcknowledged.isDone())
        throw new IOException("MAIN_OWNER_READY_CONTROL_DENIED");
      pendingHttpSequence=requestSequence+1;
      try{sendControl(P50OriginalNodeFixedChild.WEB_MAIN_HTTP_VERIFIED);}
      catch(RemoteException lost){throw new IOException("MAIN_OWNER_READY_CONTROL_LOST");}
    }
    try{httpAcknowledged.get(5,TimeUnit.SECONDS);}
    catch(ExecutionException|TimeoutException denied){throw new IOException("MAIN_OWNER_READY_ACK_UNAVAILABLE");}
  }
  synchronized void attachDiagnostic(OriginalAndroidWebLaunch owner,OriginalMainSession secondary)throws IOException{
    requireDiagnosticOwner(owner);
    if(diagnosticChild!=null||secondary==this||secondary.context!=context||secondary.receiver!=receiver)
      throw new IOException("NEXT_DIAGNOSTIC_BUSY");
    secondary.subordinate=true;
    diagnosticChild=secondary;
  }
  synchronized void checkDiagnostic(OriginalAndroidWebLaunch owner,OriginalMainSession secondary)throws IOException{
    if(diagnosticChild!=secondary)throw new IOException("NEXT_DIAGNOSTIC_REVOKED");
    requireDiagnosticOwner(owner);
  }
  private void requireDiagnosticOwner(OriginalAndroidWebLaunch owner)throws IOException{
    if(environmentRevoked||owner==null||!owner.nextWorkspace||owner.probeOnly()||launchTransport==null
        ||!ownsLaunch(owner,launchTransport)||!launchTransport.hasCurrentReadyProof())throw new IOException("NEXT_DIAGNOSTIC_REVOKED");
    owner.requireActive();
    if(owner.nextAccount!=null)owner.nextAccount.currentToken();
  }
  synchronized void detachDiagnostic(OriginalMainSession secondary){
    if(diagnosticChild==secondary)diagnosticChild=null;
  }
  synchronized void revokeEnvironment(){
    environmentRevoked=true;
    if(launchTransport!=null)launchTransport.revokeProvider();
    if(diagnosticChild!=null){OriginalMainSession child=diagnosticChild;diagnosticChild=null;child.close();}
    if(launchOwner!=null)launchOwner.revokeEnvironment();
  }
  private synchronized void control(int kind){
    revokeEnvironment();
    if(worker==null)return;
    pendingHttpSequence=0;
    httpAcknowledged.completeExceptionally(new IOException("MAIN_OWNER_CHILD_STOPPED"));
    try{sendControl(kind);}catch(RemoteException ignored){}
  }
  synchronized void sendRejectedStopControlsForTest()throws IOException{
    if(!OriginalRuntimeSource.TEST_PACKAGE.equals(context.getPackageName())
        ||closed.get()||worker==null||requestSequence!=1||!ownsChild(process))
      throw new IOException("MAIN_TEST_NEGATIVE_CONTROLS_UNAVAILABLE");
    String wrongSession=(session.charAt(0)=='0'?"1":"0")+session.substring(1);
    try{
      sendControl(P48FixedIsolatedChild.STOP,wrongSession,epoch,2);
      sendControl(P48FixedIsolatedChild.STOP,session,epoch-1,2);
      sendControl(P48FixedIsolatedChild.STOP,session,epoch,1);
    }catch(RemoteException lost){throw new IOException("MAIN_TEST_NEGATIVE_CONTROL_TRANSPORT");}
  }
  private void sendControl(int kind)throws RemoteException{
    sendControl(kind,session,epoch,++requestSequence);
  }
  private void sendControl(int kind,String session,long epoch,long sequence)throws RemoteException{
    Bundle data=new Bundle();data.putString("session",session);data.putLong("epoch",epoch);data.putLong("request_seq",sequence);
    Message request=Message.obtain(null,kind);request.setData(data);worker.send(request);
  }
  private void reject(String fixed){if(!closed.get())failure=fixed;started.completeExceptionally(new IOException("MAIN_TEST_SESSION_DENIED"));close();}
  @Override public void close(){
    HttpProcessTransport active;
    OriginalAccountModelEgress account;
    synchronized(this){
      if(!closed.compareAndSet(false,true))return;
      active=launchTransport;
      account=accountModelEgress;
      accountModelEgress=null;
      accountModelOwner=null;
      revokeEnvironment();
    }
    if(active!=null)active.revokeReady();
    if(account!=null)account.close();
    terminalObserved.countDown();
    connected.completeExceptionally(new IOException("MAIN_TEST_SESSION_CLOSED"));
    httpAcknowledged.completeExceptionally(new IOException("MAIN_TEST_SESSION_CLOSED"));
    started.completeExceptionally(new IOException("MAIN_TEST_SESSION_CLOSED"));
    if(process!=null&&process.isAlive())process.destroyForcibly();
    if(pipes!=null)pipes.close();
    if(active!=null){
      if(Looper.myLooper()==Looper.getMainLooper()){
        Thread release=new Thread(active::close,"dsh-owned-launch-revoke");
        release.setDaemon(true);release.start();
      }else active.close();
    }
    main.post(()->{
      if(intake!=null)intake.disconnected();
      if(linked&&worker!=null){worker.getBinder().unlinkToDeath(died,0);linked=false;}
      if(bound){try{context.unbindService(connection);}catch(IllegalArgumentException ignored){}bound=false;}
    });
  }
}
