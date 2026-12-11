package com.dsh.android.engine;

import com.dsh.android.p50.P50OriginalNodeFixedChild;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.security.KeyStore;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;
import javax.net.ssl.TrustManagerFactory;

/** Real TLS connections to a disposable local service; no model or live account. */
public final class OriginalAccountModelEgressTest {
    private static final Object OWNER = new Object();
    private static final long GENERATION = 19;
    private static final byte[] EMPTY = new byte[0];
    private static final String FIXTURE_TOKEN = "tls-fixture-ownership";
    private static int checks;

    @FunctionalInterface interface Action { void run() throws Exception; }
    @FunctionalInterface interface Handler { void handle(SSLSocket server) throws Exception; }

    private static void yes(boolean pass, String message) {
        checks++;
        if (!pass) throw new AssertionError(message);
    }

    private static void denied(String code, Action action) throws Exception {
        try { action.run(); }
        catch (IOException expected) { yes(code.equals(expected.getMessage()), "unexpected_denial_" + code); return; }
        throw new AssertionError("accepted_" + code);
    }

    private static void write(Socket socket, String string) throws IOException {
        OutputStream stream = socket.getOutputStream();
        stream.write(string.getBytes(StandardCharsets.US_ASCII));
        stream.flush();
    }

    private static String take(InputStream input, int length) throws IOException {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        for (int i = 0; i < length; i++) {
            int value = input.read();
            if (value < 0) throw new IOException("fixture_body_truncated");
            bytes.write(value);
        }
        return bytes.toString("US-ASCII");
    }

    private static String request(Socket socket) throws Exception {
        ByteArrayOutputStream received = new ByteArrayOutputStream();
        InputStream input = socket.getInputStream();
        int tail = 0;
        while (received.size() < 2048) {
            int b = input.read();
            if (b < 0) throw new IOException("fixture_request_truncated");
            received.write(b);
            tail = tail << 8 | b;
            if (tail == 0x0d0a0d0a) break;
        }
        return received.toString("US-ASCII");
    }

    private static void withTls(SSLContext tls, ExecutorService tasks, Handler server,
            java.util.function.Function<OriginalAccountModelEgress.Connector, Action> client) throws Exception {
        withTls(tls, tls.getSocketFactory(), tasks, server, client);
    }

    private static void withTls(SSLContext tls, SSLSocketFactory clientTrust, ExecutorService tasks, Handler server,
            java.util.function.Function<OriginalAccountModelEgress.Connector, Action> client) throws Exception {
        try (SSLServerSocket listen = (SSLServerSocket) tls.getServerSocketFactory()
                .createServerSocket(0, 1, InetAddress.getLoopbackAddress())) {
            listen.setSoTimeout(2500);
            Future<?> done = tasks.submit(() -> {
                try (SSLSocket peer = (SSLSocket) listen.accept()) {
                    peer.setSoTimeout(4000);
                    server.handle(peer);
                }
                return null;
            });
            client.apply(exchange -> {
                Socket raw = new Socket();
                exchange.ownConnection(raw);
                raw.connect(new InetSocketAddress(InetAddress.getLoopbackAddress(), listen.getLocalPort()), 2000);
                return OriginalAccountModelEgress.authenticateTls(exchange, raw, clientTrust);
            }).run();
            done.get(5, TimeUnit.SECONDS);
        }
    }

    private static OriginalAccountModelEgress.Exchange begin(OriginalAccountModelEgress egress,
            OriginalAccountModelEgress.Operation operation, byte[] body) throws IOException {
        return egress.begin(OWNER, GENERATION, operation, body);
    }

    private static void providerControls(SSLContext tls,ExecutorService tasks) throws Exception {
        String base="https://provider.example/gateway";
        for(String invalid:new String[]{"http://provider.example","https://127.0.0.1",
                "https://user@provider.example/api","https://provider.example/a/../b","https://provider.example/v1?q=key"})
            denied("MODEL_PROVIDER_SCOPE",()->new NextModelEndpoint(invalid,NextModelEndpoint.Protocol.OPENAI_COMPLETIONS));
        for(NextModelEndpoint.Protocol protocol:NextModelEndpoint.Protocol.values()){
            NextModelEndpoint endpoint=new NextModelEndpoint(base,protocol);
            boolean anthropic=protocol==NextModelEndpoint.Protocol.ANTHROPIC_MESSAGES;
            for(boolean catalog:new boolean[]{true,false}){
                OriginalAccountModelEgress.Operation route=catalog?OriginalAccountModelEgress.Operation.PROVIDER_MODELS:
                        OriginalAccountModelEgress.Operation.PROVIDER_GENERATE;
                String target=catalog?endpoint.catalog:endpoint.generate;
                String post=catalog?"":"{}";
                byte[] packet=("https://provider.example"+target+"\0"+post).getBytes(StandardCharsets.US_ASCII);
                withTls(tls,tasks,socket->{
                    String headers=request(socket);
                    yes(headers.startsWith((catalog?"GET ":"POST ")+target+" HTTP/1.1\r\nHost: provider.example\r\n"),
                            "configured_endpoint_path");
                    yes(headers.contains((anthropic?"x-api-key: ":"Authorization: Bearer ")+"provider-fixture\r\n")&&
                            !headers.contains("x-dsh-auth-token")&&headers.contains("anthropic-beta: inline-tools-2026-09-15")==(!catalog&&anthropic),
                            "provider_headers_separate");
                    if(!catalog) yes(take(socket.getInputStream(),2).equals(post),"provider_body");
                    write(socket,"HTTP/1.1 200 OK\r\nContent-Type: "+(catalog?"application/json":"text/event-stream")+
                            "\r\nContent-Length: 2\r\n\r\nok");
                }, connector->()->{
                    try(OriginalAccountModelEgress grant=new OriginalAccountModelEgress(OWNER,GENERATION,
                            ()->"provider-fixture",endpoint,connector)){
                        denied("MODEL_PROVIDER_SCOPE",()->begin(grant,OriginalAccountModelEgress.Operation.PROFILE,EMPTY));
                        denied("MODEL_PROVIDER_SCOPE",()->begin(grant,route,
                                ("https://other.example"+target+"\0"+post).getBytes(StandardCharsets.US_ASCII)));
                        try(OriginalAccountModelEgress.Exchange exchange=grant.begin(OWNER,GENERATION,route,
                                !catalog&&anthropic?32:0,packet)){
                            yes("ok".equals(take(exchange.start().body,2)),"provider_tls_response");
                        }
                    }
                });
            }
        }
        try(java.net.ServerSocket listener=new java.net.ServerSocket(0,1,InetAddress.getLoopbackAddress())){
            Future<?> proxy=tasks.submit(()->{
                try(Socket peer=listener.accept()){
                    yes(request(peer).equals("CONNECT 1.1.1.1:443 HTTP/1.1\r\nHost: 1.1.1.1:443\r\n\r\n"),
                            "proxy_sees_only_checked_numeric_authority");
                    write(peer,"HTTP/1.1 200 Connection established\r\n\r\n");
                }
                return null;
            });
            try(Socket raw=new Socket(InetAddress.getLoopbackAddress(),listener.getLocalPort())){
                denied("MODEL_PUBLIC_ENDPOINT_REQUIRED",()->OriginalAccountModelEgress.tunnel(raw,InetAddress.getLoopbackAddress(),443));
                OriginalAccountModelEgress.tunnel(raw,InetAddress.getByName("1.1.1.1"),443);
            }
            proxy.get(4,TimeUnit.SECONDS);
        }
    }

    private static void expiredUploads() throws Exception {
        java.util.List<Integer> retired = new java.util.ArrayList<>();
        try (AccountModelWire wire = new AccountModelWire((op, flags, body) -> {
            throw new AssertionError("expired_upload_reached_egress");
        }, (type, id, body) -> {
            if (type == AccountModelWire.ERROR) retired.add(id);
        }, op -> true)) {
            wire.accept(AccountModelWire.BEGIN, 1, new byte[]{1, 0, 0, 0, 2, 0});
            wire.accept(AccountModelWire.BEGIN, 2, new byte[]{2, 0, 0, 0, 0, 0});
            wire.expireUpload(System.nanoTime() + TimeUnit.SECONDS.toNanos(30));
            yes(retired.equals(java.util.Arrays.asList(1, 2)), "both_pending_routes_expire");
            wire.accept(AccountModelWire.COMMIT, 2, EMPTY);
            wire.accept(AccountModelWire.UPLOAD, 1, new byte[]{1, 2});
            wire.accept(AccountModelWire.COMMIT, 1, EMPTY);
            denied("MODEL_WIRE_PROTOCOL", () -> wire.accept(AccountModelWire.COMMIT, 2, EMPTY));
            denied("MODEL_WIRE_PROTOCOL", () -> wire.accept(AccountModelWire.COMMIT, 1, EMPTY));
        }
    }

    private static void wireControl(SSLContext tls, ExecutorService tasks, String node, String source) throws Exception {
        try (SSLServerSocket listener=(SSLServerSocket)tls.getServerSocketFactory()
                .createServerSocket(0,2,InetAddress.getLoopbackAddress())) {
            listener.setSoTimeout(4000);
            CountDownLatch profileComplete = new CountDownLatch(1);
            Future<?> upstream = tasks.submit(() -> {
                for (int index=0;index<2;index++) try (SSLSocket peer=(SSLSocket)listener.accept()) {
                    peer.setSoTimeout(4000);
                    String headers=request(peer);
                    if(!headers.startsWith("POST /anthropic/v1/messages HTTP/1.1\r\n")||
                        !headers.contains("x-dsh-auth-token: "+FIXTURE_TOKEN+"\r\n")||
                        !"{}".equals(take(peer.getInputStream(),2)))throw new IOException("wire_upstream_scope");
                    if(headers.contains("anthropic-beta: mid-conversation-tool-changes-2026-07-01\r\n")!=(index==0)||
                       headers.contains("x-deepseek-harness-compact: 1\r\n")!=(index==0))
                        throw new IOException("wire_upstream_fixed_options");
                    write(peer,"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n");
                    if(index==0){
                        write(peer,"b\r\ndata: one\n\n\r\n");
                        if(!profileComplete.await(3,TimeUnit.SECONDS))throw new IOException("wire_profile_blocked_by_stream");
                        write(peer,"b\r\ndata: two\n\n\r\n0\r\n\r\n");
                    }else{
                        write(peer,"d\r\ndata: first\n\n\r\n");
                        if(peer.getInputStream().read()!=-1)throw new IOException("wire_cancel_socket_remains_open");
                    }
                }
                return null;
            });
            Process child = new ProcessBuilder(node,"--permission","--allow-fs-read="+source,source)
                    .redirectError(ProcessBuilder.Redirect.INHERIT).start();
            AtomicInteger admission = new AtomicInteger();
            OriginalAccountModelEgress.Credential account = new OriginalAccountModelEgress.Credential() {
                @Override public String currentToken() { return FIXTURE_TOKEN; }
                @Override public byte[] profileEnvelope() {
                    return "{\"account\":\"disposable-profile\"}".getBytes(StandardCharsets.US_ASCII);
                }
            };
            try (DataInputStream input=new DataInputStream(child.getInputStream());
                 DataOutputStream output=new DataOutputStream(child.getOutputStream());
                 OriginalAccountModelEgress egress=new OriginalAccountModelEgress(OWNER,GENERATION,account,
                     exchange->{
                         Socket raw=new Socket();exchange.ownConnection(raw);
                         raw.connect(new InetSocketAddress(InetAddress.getLoopbackAddress(),listener.getLocalPort()),2000);
                         return OriginalAccountModelEgress.authenticateTls(exchange,raw,tls.getSocketFactory());
                     });
                 AccountModelWire wire=new AccountModelWire((op,flags,body)->egress.begin(OWNER,GENERATION,op,flags,body),(type,id,bytes)->{
                     output.writeByte(type);output.writeInt(id);output.writeInt(bytes.length);output.write(bytes);output.flush();
                     if(type==AccountModelWire.END&&id==3)profileComplete.countDown();
                 },op->admission.incrementAndGet()>1)) {
                Future<?> piping=tasks.submit(()->{
                    for(;;){
                        final int type;
                        try{type=input.readUnsignedByte();}catch(EOFException ended){return null;}
                        int id=input.readInt(),length=input.readInt();
                        if(length<0||length>HttpProcessTransport.CHUNK)throw new IOException("wire_test_frame_bound");
                        byte[] payload=new byte[length];input.readFully(payload);wire.accept(type,id,payload);
                    }
                });
                yes(child.waitFor(12,TimeUnit.SECONDS)&&child.exitValue()==0,"node_wire_control_exit");
                piping.get(3,TimeUnit.SECONDS);upstream.get(3,TimeUnit.SECONDS);
                yes(admission.get()==4,"wire_denial_two_streams_and_concurrent_profile");
            } finally { if(child.isAlive())child.destroyForcibly(); }
        }
        System.out.println("ORIGINAL_ACCOUNT_MODEL_NODE_PIPE_CONCURRENT_PROFILE_STREAM_CANCEL_AND_DENIAL=PASS_HOST");
    }

    public static void main(String[] args) throws Exception {
        String originalSigner="90072b7de43e96999be92d99869ce5e5b7639b5f2449417b99a1790831b60ff8";
        yes(P50OriginalNodeFixedChild.releaseSignerMatches("com.dsh.android",originalSigner),"original_signer_retained");
        yes(!P50OriginalNodeFixedChild.releaseSignerMatches("com.dsh.android.next",originalSigner),"next_never_accepts_original_signer");
        yes(!P50OriginalNodeFixedChild.releaseSignerMatches("com.dsh.p51.networkprobe",originalSigner),"test_never_grants_release_identity");
        char[] password = "disposable-egress-fixture".toCharArray();
        KeyStore keys = KeyStore.getInstance("PKCS12");
        try (InputStream file = Files.newInputStream(Paths.get(args[0]))) { keys.load(file, password); }
        KeyManagerFactory keyManager = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        keyManager.init(keys, password);
        TrustManagerFactory trust = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        trust.init(keys);
        SSLContext tls = SSLContext.getInstance("TLS");
        tls.init(keyManager.getKeyManagers(), trust.getTrustManagers(), null);
        java.util.Arrays.fill(password, '\0');

        AtomicReference<String> credential = new AtomicReference<>(FIXTURE_TOKEN);
        AtomicInteger dialed = new AtomicInteger();
        OriginalAccountModelEgress.Connector blockedDialer = exchange -> {
            dialed.incrementAndGet();
            throw new IOException("sensitive-backend-detail-must-be-suppressed");
        };
        for (String address : new String[]{"localhost", "0.0.0.0", "127.0.0.10", "100.64.0.8", "169.254.169.254",
                "10.0.1.1", "172.16.1.2", "192.168.0.1", "192.0.2.9", "::1", "::ffff:127.0.0.1", "64:ff9b::1",
                "fc00::1", "fe80::1", "2001:db8::1", "2002::1"}) {
            yes(!OriginalAccountModelEgress.publicAddress(InetAddress.getByName(address)), "address_scope");
        }
        yes(OriginalAccountModelEgress.publicAddress(InetAddress.getByName("1.1.1.1")), "public_ipv4");
        yes(OriginalAccountModelEgress.publicAddress(InetAddress.getByName("2606:4700::1111")), "public_ipv6");
        try (OriginalAccountModelEgress egress = new OriginalAccountModelEgress(OWNER, GENERATION, credential::get, blockedDialer)) {
            denied("MODEL_SCOPE_REVOKED_OR_FOREIGN", () -> egress.begin(new Object(), GENERATION, OriginalAccountModelEgress.Operation.CATALOG, EMPTY));
            denied("MODEL_SCOPE_REVOKED_OR_FOREIGN", () -> egress.begin(OWNER, GENERATION - 1, OriginalAccountModelEgress.Operation.CATALOG, EMPTY));
            denied("MODEL_REQUEST_BOUND", () -> begin(egress, OriginalAccountModelEgress.Operation.CATALOG, new byte[1]));
            denied("MODEL_REQUEST_BOUND", () -> egress.begin(OWNER, GENERATION,
                    OriginalAccountModelEgress.Operation.PROFILE, OriginalAccountModelEgress.TOOL_CHANGES, EMPTY));
            denied("MODEL_REQUEST_BOUND", () -> egress.begin(OWNER, GENERATION,
                    OriginalAccountModelEgress.Operation.MESSAGES, 4, new byte[]{1}));
            denied("MODEL_REQUEST_BOUND", () -> begin(egress, OriginalAccountModelEgress.Operation.MESSAGES, new byte[8*1024*1024+1]));
            credential.set("new-generation-credential");
            denied("MODEL_ACCOUNT_GRANT_CHANGED", () -> begin(egress, OriginalAccountModelEgress.Operation.CATALOG, EMPTY).start());
            credential.set("bad\r\ninjected: value");
            denied("MODEL_ACCOUNT_GRANT_REQUIRED", () -> begin(egress, OriginalAccountModelEgress.Operation.CATALOG, EMPTY).start());
            yes(dialed.get() == 0, "no_network_before_authorization");
            credential.set(FIXTURE_TOKEN);
            denied("MODEL_TRANSPORT", () -> begin(egress, OriginalAccountModelEgress.Operation.CATALOG, EMPTY).start());
            try (OriginalAccountModelEgress.Exchange one = begin(egress, OriginalAccountModelEgress.Operation.CATALOG, EMPTY);
                    OriginalAccountModelEgress.Exchange two = begin(egress, OriginalAccountModelEgress.Operation.PROFILE, EMPTY);
                    OriginalAccountModelEgress.Exchange three = begin(egress, OriginalAccountModelEgress.Operation.MESSAGES, new byte[]{1})) {
                denied("MODEL_RATE_LIMIT", () -> begin(egress, OriginalAccountModelEgress.Operation.CATALOG, EMPTY));
            }
            for (int i = 0; i < 18; i++) begin(egress, OriginalAccountModelEgress.Operation.CATALOG, EMPTY).close();
            denied("MODEL_RATE_LIMIT", () -> begin(egress, OriginalAccountModelEgress.Operation.CATALOG, EMPTY));
        }

        ExecutorService tasks = Executors.newCachedThreadPool();
        try {
            providerControls(tls,tasks);
            AtomicInteger revoked = new AtomicInteger();
            OriginalAccountModelEgress.Credential authorized = new OriginalAccountModelEgress.Credential() {
                @Override public String currentToken() throws IOException {
                    if (revoked.get() != 0) throw new IOException("MODEL_ACCOUNT_GRANT_CHANGED");
                    return FIXTURE_TOKEN;
                }
                @Override public byte[] profileEnvelope() { return "{}".getBytes(StandardCharsets.US_ASCII); }
                @Override public void rejected() { revoked.incrementAndGet(); }
                @Override public void signOut() { revoked.incrementAndGet(); }
            };
            try (OriginalAccountModelEgress egress = new OriginalAccountModelEgress(OWNER, GENERATION, authorized, blockedDialer);
                 OriginalAccountModelEgress.Exchange profile = begin(egress, OriginalAccountModelEgress.Operation.PROFILE, EMPTY)) {
                egress.signOut(new Object(), GENERATION);
                egress.signOut(OWNER, GENERATION-1);
                yes(revoked.get()==0,"foreign_owner_and_old_epoch_cannot_revoke");
                yes("{}".equals(take(profile.start().body, 2)),"profile_uses_host_projection");
                egress.signOut(OWNER, GENERATION);
                denied("MODEL_ACCOUNT_GRANT_CHANGED", () -> begin(egress, OriginalAccountModelEgress.Operation.CATALOG, EMPTY).start());
                yes(revoked.get()==1,"exact_owner_sign_out_revokes_model");
            }
            revoked.set(0);
            withTls(tls, tasks, peer -> {
                request(peer);
                write(peer, "HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n");
            }, connector -> () -> {
                try (OriginalAccountModelEgress egress = new OriginalAccountModelEgress(OWNER, GENERATION, authorized, connector)) {
                    denied("MODEL_ACCOUNT_EXPIRED", () -> begin(egress, OriginalAccountModelEgress.Operation.CATALOG, EMPTY).start());
                    yes(revoked.get()==1,"provider_401_revokes_the_bound_credential");
                }
            });
            CountDownLatch allowSecond = new CountDownLatch(1);
            String first = "data: first\n\n", second = "data: second\n\n";
            withTls(tls, tasks, peer -> {
                String headers = request(peer);
                if (!headers.startsWith("POST /anthropic/v1/messages HTTP/1.1\r\n")
                        || !headers.contains("Host: api.deepseek.com\r\n")
                        || !headers.contains("x-dsh-auth-token: " + FIXTURE_TOKEN + "\r\n")
                        || !headers.contains("anthropic-version: 2023-06-01\r\n")
                        || !"{}".equals(take(peer.getInputStream(), 2))) throw new IOException("fixture_message_request");
                write(peer, "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream; charset=utf-8\r\nTransfer-Encoding: chunked\r\n\r\n"
                        + Integer.toHexString(first.length()) + "\r\n" + first + "\r\n");
                if (!allowSecond.await(3, TimeUnit.SECONDS)) throw new IOException("fixture_stream_buffered");
                write(peer, Integer.toHexString(second.length()) + "\r\n" + second + "\r\n0\r\n\r\n");
            }, connector -> () -> {
                try (OriginalAccountModelEgress egress = new OriginalAccountModelEgress(OWNER, GENERATION, credential::get, connector);
                        OriginalAccountModelEgress.Exchange exchange = begin(egress, OriginalAccountModelEgress.Operation.MESSAGES,
                                "{}".getBytes(StandardCharsets.US_ASCII))) {
                    OriginalAccountModelEgress.Response response = exchange.start();
                    yes(response.status == 200 && response.body == exchange, "real_tls_messages");
                    yes(first.equals(take(response.body, first.length())), "first_segment_arrives_before_second");
                    allowSecond.countDown();
                    yes(second.equals(take(response.body, second.length())) && response.body.read() == -1, "second_segment_and_clean_end");
                    denied("MODEL_EXCHANGE_USED_OR_CANCELLED", exchange::start);
                }
            });

            withTls(tls, tasks, peer -> {
                if (!request(peer).startsWith("GET /models HTTP/1.1\r\n")) throw new IOException("fixture_catalog_request");
                write(peer, "HTTP/1.1 302 Found\r\nLocation: https://127.0.0.1/\r\nContent-Length: 0\r\n\r\n");
            }, connector -> () -> {
                try (OriginalAccountModelEgress egress = new OriginalAccountModelEgress(OWNER, GENERATION, credential::get, connector)) {
                    denied("MODEL_REDIRECT_DENIED", () -> begin(egress, OriginalAccountModelEgress.Operation.CATALOG, EMPTY).start());
                }
            });

            withTls(tls, tasks, peer -> {
                peer.startHandshake();
                if (peer.getInputStream().read() != -1) throw new IOException("changed_grant_sent_request_bytes");
            }, connector -> () -> {
                try (OriginalAccountModelEgress egress = new OriginalAccountModelEgress(OWNER, GENERATION, credential::get,
                        exchange -> {
                            Socket verified = connector.connect(exchange);
                            credential.set("rotated-while-connecting");
                            return verified;
                        })) {
                    denied("MODEL_ACCOUNT_GRANT_CHANGED", () -> begin(egress, OriginalAccountModelEgress.Operation.CATALOG, EMPTY).start());
                } finally { credential.set(FIXTURE_TOKEN); }
            });

            withTls(tls, tasks, peer -> {
                request(peer);
                write(peer, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 8\r\n\r\n{}");
            }, connector -> () -> {
                try (OriginalAccountModelEgress egress = new OriginalAccountModelEgress(OWNER, GENERATION, credential::get, connector);
                        OriginalAccountModelEgress.Exchange exchange = begin(egress, OriginalAccountModelEgress.Operation.CATALOG, EMPTY)) {
                    OriginalAccountModelEgress.Response response = exchange.start();
                    yes(response.status == 200 && "{}".equals(take(response.body, 2)), "catalog_tls_reply");
                    denied("MODEL_RESPONSE_PROTOCOL", () -> response.body.read());
                }
            });

            CountDownLatch reading = new CountDownLatch(1);
            withTls(tls, tasks, peer -> {
                request(peer);
                write(peer, "HTTP/1.1 429 Too Many Requests\r\nContent-Type: application/json\r\nRetry-After: 7\r\nRequest-Id: disposable\r\nContent-Length: 200\r\n\r\n{");
                if (!reading.await(3, TimeUnit.SECONDS)) throw new IOException("fixture_no_cancellation");
                if (peer.getInputStream().read() != -1) throw new IOException("fixture_socket_remains_open");
            }, connector -> () -> {
                try (OriginalAccountModelEgress egress = new OriginalAccountModelEgress(OWNER, GENERATION, credential::get, connector);
                        OriginalAccountModelEgress.Exchange exchange = begin(egress, OriginalAccountModelEgress.Operation.CATALOG, EMPTY)) {
                    OriginalAccountModelEgress.Response response = exchange.start();
                    yes(response.status == 429 && "7".equals(response.retryAfter) && "disposable".equals(response.requestId),
                            "bounded_provider_error_metadata");
                    yes(response.body.read() == '{', "real_error_body");
                    Future<?> received = tasks.submit(() -> {
                        reading.countDown();
                        denied("MODEL_CANCELLED", () -> response.body.read());
                        return null;
                    });
                    if (!reading.await(2, TimeUnit.SECONDS)) throw new AssertionError("fixture_no_read");
                    egress.close();
                    received.get(2, TimeUnit.SECONDS);
                    denied("MODEL_SCOPE_REVOKED_OR_FOREIGN", () -> begin(egress, OriginalAccountModelEgress.Operation.CATALOG, EMPTY));
                }
            });

            withTls(tls, (SSLSocketFactory) SSLSocketFactory.getDefault(), tasks, peer -> {
                try { peer.startHandshake(); }
                catch (IOException expected) { return; }
                throw new AssertionError("fixture_certificate_accepted_by_default_trust");
            }, connector -> () -> {
                try (OriginalAccountModelEgress egress = new OriginalAccountModelEgress(OWNER, GENERATION, credential::get, connector)) {
                    denied("MODEL_TRANSPORT", () -> begin(egress, OriginalAccountModelEgress.Operation.CATALOG, EMPTY).start());
                }
            });
            expiredUploads();
            if(args.length==3)wireControl(tls,tasks,args[1],args[2]);
        } finally { tasks.shutdownNow(); }
        System.out.println("ORIGINAL_ACCOUNT_MODEL_TLS_SCOPE_STREAM_CANCEL_AND_NEGATIVES=PASS_HOST checks=" + checks);
    }
}
