package com.dsh.android.engine;

import java.io.IOException;
import java.net.URI;
import java.net.URISyntaxException;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Locale;

/** A native user choice. Worker requests can only match these two exact URLs. */
final class NextModelEndpoint {
    enum Protocol {
        OPENAI_COMPLETIONS("openai-completions", "/chat/completions"),
        OPENAI_RESPONSES("openai-responses", "/responses"),
        ANTHROPIC_MESSAGES("anthropic-messages", "/v1/messages?beta=true");
        final String id, generationPath;
        Protocol(String id, String path) { this.id=id; generationPath=path; }
        @Override public String toString() { return id; }
    }
    private static final String[] ANTHROPIC_BETAS = {
        "fine-grained-tool-streaming-2025-05-14", "interleaved-thinking-2025-05-14",
        "server-side-fallback-2026-07-01", "mid-conversation-output-config-2026-07-01",
        "thinking-binding-controls-2026-08-01", "inline-tools-2026-09-15"
    };
    static final int BETA_MASK=(1<<ANTHROPIC_BETAS.length)-1;
    final String host, authority, catalog, generate;
    final int port;
    final Protocol protocol;

    NextModelEndpoint(String input, Protocol protocol) throws IOException {
        if (input==null || input.length()>1024 || protocol==null) throw invalid();
        try {
            URI uri = new URI(input);
            host = uri.getHost()==null ? "" : uri.getHost().toLowerCase(Locale.ROOT);
            port = uri.getPort()==-1 ? 443 : uri.getPort();
            String prefix=uri.getRawPath();
            if (!"https".equals(uri.getScheme()) || uri.getUserInfo()!=null ||
                    uri.getRawQuery()!=null || uri.getRawFragment()!=null || port<1 || port>65535 ||
                    !host.matches("(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\\.)+[a-z]{2,63}") ||
                    !prefix.matches("(?:/[A-Za-z0-9_~.-]+)*/?") || !uri.normalize().equals(uri) ||
                    prefix.endsWith("/.") || prefix.endsWith("/..")) throw invalid();
            if (prefix.endsWith("/")) prefix=prefix.substring(0,prefix.length()-1);
            authority=host+(port==443 ? "" : ":"+port);
            generate=prefix+protocol.generationPath;
            if (protocol==Protocol.ANTHROPIC_MESSAGES && prefix.endsWith("/v1"))
                prefix=prefix.substring(0,prefix.length()-3);
            catalog=prefix+(protocol==Protocol.ANTHROPIC_MESSAGES ? "/v1/models?limit=1000" : "/models");
            this.protocol=protocol;
        } catch (URISyntaxException bad) { throw invalid(); }
    }

    String betaHeader(int flags) {
        java.util.ArrayList<String> values=new java.util.ArrayList<>();
        for(int i=0;i<ANTHROPIC_BETAS.length;i++)
            if((flags & (1<<i))!=0) values.add(ANTHROPIC_BETAS[i]);
        return String.join(",",values);
    }

    byte[] requestBody(OriginalAccountModelEgress.Operation op, byte[] frame) throws IOException {
        boolean listing=op==OriginalAccountModelEgress.Operation.PROVIDER_MODELS;
        if (!listing && op!=OriginalAccountModelEgress.Operation.PROVIDER_GENERATE) throw invalid();
        String expected="https://"+authority+(listing?catalog:generate);
        byte[] prefix=expected.getBytes(StandardCharsets.US_ASCII);
        if (frame.length<=prefix.length || frame[prefix.length]!=0 ||
                listing!=(frame.length==prefix.length+1)) throw invalid();
        for (int i=0;i<prefix.length;i++) if(frame[i]!=prefix[i]) throw invalid();
        return Arrays.copyOfRange(frame,prefix.length+1,frame.length);
    }

    private static IOException invalid() { return new IOException("MODEL_PROVIDER_SCOPE"); }
}
