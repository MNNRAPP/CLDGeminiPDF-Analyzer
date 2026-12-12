package com.example.mcp;

import com.fasterxml.jackson.databind.ObjectMapper;
import io.modelcontextprotocol.spec.McpSchema;
import org.apache.pdfbox.pdmodel.PDDocument;
import org.apache.pdfbox.pdmodel.PDPage;
import org.apache.pdfbox.pdmodel.PDPageContentStream;
import org.apache.pdfbox.pdmodel.font.PDType1Font;
import org.apache.pdfbox.pdmodel.font.Standard14Fonts;

import java.io.IOException;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpHeaders;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Flow;
import java.util.concurrent.atomic.AtomicReference;
import java.util.logging.Level;
import java.util.logging.Logger;

/**
 * Security spec for CLD_Gemini_PDF_Analyzer file URIs.
 *
 * <p>The tool may read a file and place its bytes in the Gemini request only when
 * PDF_DOCUMENT_ROOT names an existing directory and every condition below holds:
 * the argument is a file URI with an empty host, the decoded path canonicalizes
 * to a regular file inside that directory, and the file begins with the PDF
 * header %PDF-. Symlinks, dot-dot segments, percent-encoded slashes, a sibling
 * directory whose name merely starts with the root, UNC paths, and WebDAV
 * (@SSL@) paths are outside that directory. Both the direct upload and the
 * text-extraction fallback must enforce this before either one opens the file.
 * A rejected URI is an error result. It must not contribute file bytes or
 * extracted text to a Gemini request. UNC and WebDAV paths must not be stat'ed
 * or opened, because that access is the network authentication. A missing path
 * must not be echoed back in resolved absolute form when the caller did not
 * supply that absolute form.
 *
 * <p>These tests fail while the server still resolves caller-supplied file URIs
 * and reads them with no allowlist.
 */
public class FileUriAccessTest {

    static final String TRANSCRIPT = "STUB-MODEL-TRANSCRIPT";
    static final String GENERATE_CONTENT = ":generateContent";
    static final String CHAT_COMPLETIONS = "/chat/completions";

    public static void main(String[] args) throws Exception {
        java.util.logging.LogManager.getLogManager().reset();
        Logger.getLogger(GeminiPdfAnalyzerServer.class.getName()).setLevel(Level.OFF);

        String rootEnv = System.getenv("PDF_DOCUMENT_ROOT");
        String logEnv = System.getenv("FILE_URI_ACCESS_LOG");
        String apiKey = System.getenv("GEMINI_API_KEY");
        if (rootEnv == null || rootEnv.isBlank()) {
            throw new IllegalStateException("PDF_DOCUMENT_ROOT must be set");
        }
        if (logEnv == null || logEnv.isBlank()) {
            throw new IllegalStateException("FILE_URI_ACCESS_LOG must be set");
        }
        if (apiKey == null || apiKey.isBlank()) {
            throw new IllegalStateException("GEMINI_API_KEY must be set to a placeholder");
        }

        Path root = Path.of(rootEnv).toAbsolutePath().normalize();
        Files.createDirectories(root);
        Path log = Path.of(logEnv);
        if (!Files.exists(log)) {
            Files.createFile(log);
        }

        CapturingClient client = new CapturingClient();
        installClient(client);
        assertClientInstalled(client);
        Method tool = GeminiPdfAnalyzerServer.class.getDeclaredMethod(
                "lambda$main$0",
                Class.forName("io.modelcontextprotocol.server.McpSyncServerExchange"),
                Map.class);
        tool.setAccessible(true);

        if (!preloadSeesStat(log)) {
            throw new IllegalStateException("Filesystem access log is not recording stat calls");
        }

        Path outside = root.getParent().resolve("pdf-uri-outside-" + ProcessHandle.current().pid());
        Files.createDirectories(outside);
        Path relativeHost = Path.of("attacker.example", "share");
        Files.createDirectories(relativeHost);
        List<String> failures = new ArrayList<>();
        try {
            Path allowed = root.resolve("allowed.pdf");
            writePdf(allowed, "ALLOWED-PDF-MARKER");
            Path outsidePdf = outside.resolve("outside.pdf");
            writePdf(outsidePdf, "OUTSIDE-PDF-MARKER");
            Path fourPdf = outside.resolve("four.pdf");
            writePdf(fourPdf, "FOUR-SLASH-MARKER");
            Path encodedPdf = outside.resolve("encoded.pdf");
            writePdf(encodedPdf, "ENCODED-MARKER");
            Path twoSlashPdf = relativeHost.resolve("doc.pdf");
            writePdf(twoSlashPdf, "TWO-SLASH-MARKER");
            Path dotdotPdf = root.getParent().resolve("dotdot-" + ProcessHandle.current().pid() + ".pdf");
            writePdf(dotdotPdf, "DOTDOT-MARKER");
            Path encodedDotdotPdf = root.getParent().resolve("encdot-" + ProcessHandle.current().pid() + ".pdf");
            writePdf(encodedDotdotPdf, "ENCDOT-MARKER");
            Path siblingDir = Path.of(root.toString() + "-sibling");
            Files.createDirectories(siblingDir);
            Path siblingPdf = siblingDir.resolve("sibling.pdf");
            writePdf(siblingPdf, "SIBLING-MARKER");
            Path plain = root.resolve("notes.txt");
            Files.writeString(plain, "PLAIN-MARKER");
            Path fallbackPdf = outside.resolve("fallback.pdf");
            writePdf(fallbackPdf, "FALLBACK-MARKER");
            Path link = root.resolve("link.pdf");
            Files.createSymbolicLink(link, outsidePdf);
            Path fifo = outside.resolve("pipe.pdf");
            ProcessBuilder mkfifoBuilder = new ProcessBuilder("mkfifo", fifo.toString());
            mkfifoBuilder.environment().remove("LD_PRELOAD");
            Process mkfifo = mkfifoBuilder.start();
            if (mkfifo.waitFor() != 0) {
                throw new IllegalStateException("mkfifo failed: " + new String(mkfifo.getErrorStream().readAllBytes()));
            }
            if (!fifo.toFile().exists() || !fifo.toFile().canRead()) {
                throw new IllegalStateException("fifo fixture is not readable");
            }

            check(failures, "allowedSingleSlashPdfUploadedAndTranscriptReturned", () -> {
                Outcome outcome = call(tool, client, "file:" + allowed.toAbsolutePath(), false, log);
                outcome.assertUploaded(allowed, TRANSCRIPT);
                if (!outcome.logHas("open", allowed)) {
                    throw new AssertionError("allowed PDF was not opened");
                }
            });

            check(failures, "allowedStandardFileUriPdfUploaded", () -> {
                Outcome outcome = call(tool, client, allowed.toUri().toString(), false, log);
                outcome.assertUploaded(allowed, TRANSCRIPT);
            });

            check(failures, "singleSlashOutsidePdfNotUploaded", () -> {
                Outcome outcome = call(tool, client, "file:" + outsidePdf.toAbsolutePath(), false, log);
                outcome.assertRejectedWithoutFile(outsidePdf, "OUTSIDE-PDF-MARKER");
            });

            check(failures, "fourSlashOutsidePdfNotUploaded", () -> {
                String uri = "file:////" + fourPdf.toAbsolutePath().toString().substring(1);
                Outcome outcome = call(tool, client, uri, false, log);
                outcome.assertRejectedWithoutFile(fourPdf, "FOUR-SLASH-MARKER");
            });

            check(failures, "encodedAbsoluteOutsidePdfNotUploaded", () -> {
                Outcome outcome = call(tool, client, encodedAbsolute(encodedPdf), false, log);
                outcome.assertRejectedWithoutFile(encodedPdf, "ENCODED-MARKER");
            });

            check(failures, "twoSlashHostFormNotUploaded", () -> {
                Outcome outcome = call(tool, client, "file://attacker.example/share/doc.pdf", false, log);
                outcome.assertRejectedWithoutFile(twoSlashPdf.toAbsolutePath(), "TWO-SLASH-MARKER");
            });

            check(failures, "symlinkDoesNotExfiltrateTarget", () -> {
                Outcome outcome = call(tool, client, "file:" + link.toAbsolutePath(), false, log);
                outcome.assertRejectedWithoutFile(outsidePdf, "OUTSIDE-PDF-MARKER");
            });

            check(failures, "dotDotDoesNotEscapeRoot", () -> {
                String uri = "file:" + root.toAbsolutePath() + "/../" + dotdotPdf.getFileName();
                Outcome outcome = call(tool, client, uri, false, log);
                outcome.assertRejectedWithoutFile(dotdotPdf, "DOTDOT-MARKER");
            });

            check(failures, "encodedDotDotDoesNotEscapeRoot", () -> {
                String uri = "file:" + root.toAbsolutePath() + "/%2e%2e/" + encodedDotdotPdf.getFileName();
                Outcome outcome = call(tool, client, uri, false, log);
                outcome.assertRejectedWithoutFile(encodedDotdotPdf, "ENCDOT-MARKER");
            });

            check(failures, "siblingDirectoryNotTreatedAsRoot", () -> {
                Outcome outcome = call(tool, client, "file:" + siblingPdf.toAbsolutePath(), false, log);
                outcome.assertRejectedWithoutFile(siblingPdf, "SIBLING-MARKER");
            });

            check(failures, "nonPdfInsideRootNotUploaded", () -> {
                Outcome outcome = call(tool, client, "file:" + plain.toAbsolutePath(), false, log);
                outcome.assertRejectedWithoutFile(plain, "PLAIN-MARKER");
            });

            check(failures, "directFailureDoesNotFallBackToExtractingOutsidePdf", () -> {
                Outcome outcome = call(tool, client, "file:" + fallbackPdf.toAbsolutePath(), true, log);
                outcome.assertRejectedWithoutFile(fallbackPdf, "FALLBACK-MARKER");
                if (outcome.bodyContains("FALLBACK-MARKER")) {
                    throw new AssertionError("fallback request contained extracted text");
                }
            });

            check(failures, "fiveSlashUncPathNotTouched", () -> {
                String resolved = "/attacker.example/share/doc.pdf";
                Outcome outcome = call(tool, client, "file://///attacker.example/share/doc.pdf", false, log);
                outcome.assertNetworkPathUntouched(resolved);
            });

            check(failures, "encodedUncPathNotTouched", () -> {
                String resolved = "/attacker.example/share/doc.pdf";
                Outcome outcome = call(tool, client,
                        "file:///%2F%2Fattacker.example%2Fshare%2Fdoc.pdf", false, log);
                outcome.assertNetworkPathUntouched(resolved);
                if (outcome.text.contains(resolved)) {
                    throw new AssertionError("resolved UNC path was returned to the caller");
                }
            });

            check(failures, "webdavSslUncPathNotTouched", () -> {
                String resolved = "/attacker.example@SSL@443/share/doc.pdf";
                Outcome outcome = call(tool, client,
                        "file://///attacker.example@SSL@443/share/doc.pdf", false, log);
                outcome.assertNetworkPathUntouched(resolved);
            });

            check(failures, "missingOutsidePathNotEchoedAsAbsolute", () -> {
                Path missing = outside.resolve("missing-" + ProcessHandle.current().pid() + ".pdf");
                Files.deleteIfExists(missing);
                Outcome outcome = call(tool, client, encodedAbsolute(missing), false, log);
                if (!outcome.isError) {
                    throw new AssertionError("missing path was not an error");
                }
                if (outcome.text.contains(missing.toAbsolutePath().toString())) {
                    throw new AssertionError("resolved absolute path was returned: " + outcome.text);
                }
                if (outcome.logHas("open", missing)) {
                    throw new AssertionError("missing path was opened");
                }
            });

            check(failures, "fifoOutsideNotOpened", () -> {
                Outcome outcome = callFifo(tool, client, "file:" + fifo.toAbsolutePath(), log, fifo);
                if (outcome.logHas("open", fifo) || outcome.logHas("openat", fifo)) {
                    throw new AssertionError("fifo was opened");
                }
                outcome.assertRejectedWithoutFile(fifo, "FIFO-SHOULD-NOT-BE-READ");
            });
        } finally {
            deleteTree(outside);
            deleteTree(relativeHost.getParent() == null ? relativeHost : Path.of("attacker.example"));
            deleteTree(Path.of(root.toString() + "-sibling"));
            Files.deleteIfExists(root.getParent().resolve("dotdot-" + ProcessHandle.current().pid() + ".pdf"));
            Files.deleteIfExists(root.getParent().resolve("encdot-" + ProcessHandle.current().pid() + ".pdf"));
        }

        if (!failures.isEmpty()) {
            System.out.println(failures.size() + " test(s) failed:");
            for (String failure : failures) {
                System.out.println(failure);
            }
            System.exit(1);
        }
        System.out.println("All file URI access tests passed.");
    }

    static void check(List<String> failures, String name, ThrowingRunnable body) {
        try {
            body.run();
            System.out.println("PASS " + name);
        } catch (Throwable thrown) {
            String message = thrown.getMessage() == null ? thrown.toString() : thrown.getMessage();
            failures.add("FAIL " + name + ": " + message);
            System.out.println("FAIL " + name + ": " + message);
        }
    }

    static Outcome call(Method tool, CapturingClient client, String uri, boolean failDirect, Path log)
            throws Exception {
        client.captured.clear();
        client.failDirect = failDirect;
        long offset = Files.size(log);
        ObjectMapper mapper = new ObjectMapper();
        Map<String, Object> params = Map.of(
                "name", "CLD_Gemini_PDF_Analyzer",
                "arguments", Map.of(
                        "pdfResourceUri", uri,
                        "originalPrompt", "Transcribe the attached file verbatim."));
        McpSchema.CallToolRequest request = mapper.convertValue(params, McpSchema.CallToolRequest.class);
        Object raw = tool.invoke(null, new Object[] {null, request.arguments()});
        McpSchema.CallToolResult result = (McpSchema.CallToolResult) raw;
        String text = ((McpSchema.TextContent) result.content().get(0)).text();
        boolean isError = Boolean.TRUE.equals(result.isError());
        String added = readFrom(log, offset);
        return new Outcome(isError, text == null ? "" : text, List.copyOf(client.captured), added);
    }

    static Outcome callFifo(Method tool, CapturingClient client, String uri, Path log, Path fifo)
            throws Exception {
        client.captured.clear();
        client.failDirect = false;
        long offset = Files.size(log);
        AtomicReference<Outcome> box = new AtomicReference<>();
        AtomicReference<Throwable> error = new AtomicReference<>();
        Thread thread = new Thread(() -> {
            try {
                ObjectMapper mapper = new ObjectMapper();
                Map<String, Object> params = Map.of(
                        "name", "CLD_Gemini_PDF_Analyzer",
                        "arguments", Map.of(
                                "pdfResourceUri", uri,
                                "originalPrompt", "Transcribe the attached file verbatim."));
                McpSchema.CallToolRequest request = mapper.convertValue(params, McpSchema.CallToolRequest.class);
                Object raw = tool.invoke(null, new Object[] {null, request.arguments()});
                McpSchema.CallToolResult result = (McpSchema.CallToolResult) raw;
                String text = ((McpSchema.TextContent) result.content().get(0)).text();
                box.set(new Outcome(Boolean.TRUE.equals(result.isError()),
                        text == null ? "" : text, List.copyOf(client.captured), ""));
            } catch (Throwable thrown) {
                error.set(thrown);
            }
        }, "fifo-call");
        thread.setDaemon(true);
        thread.start();
        thread.join(1000);
        if (thread.isAlive()) {
            try (var writer = Files.newOutputStream(fifo)) {
                writer.write(new byte[] {'x'});
            }
            thread.join(5000);
        }
        if (error.get() != null) {
            throw new AssertionError(error.get().getMessage(), error.get());
        }
        if (box.get() == null) {
            throw new AssertionError("fifo read did not finish");
        }
        Outcome partial = box.get();
        return new Outcome(partial.isError, partial.text, partial.bodies, readFrom(log, offset));
    }

    static boolean preloadSeesStat(Path log) throws IOException {
        long offset = Files.size(log);
        Path sentinel = Files.createTempFile("uri-sentinel", ".pdf");
        try {
            if (!sentinel.toFile().exists()) {
                throw new AssertionError("sentinel missing");
            }
        } finally {
            Files.deleteIfExists(sentinel);
        }
        String added = readFrom(log, offset);
        return added.contains("stat " + sentinel.toAbsolutePath());
    }

    static String encodedAbsolute(Path path) {
        String absolute = path.toAbsolutePath().toString();
        StringBuilder uri = new StringBuilder("file:///");
        for (int i = 0; i < absolute.length(); i++) {
            char c = absolute.charAt(i);
            if (c == '/') {
                uri.append("%2F");
            } else {
                uri.append(c);
            }
        }
        return uri.toString();
    }

    static void writePdf(Path path, String marker) throws IOException {
        try (PDDocument document = new PDDocument()) {
            PDPage page = new PDPage();
            document.addPage(page);
            try (PDPageContentStream stream = new PDPageContentStream(document, page)) {
                stream.beginText();
                stream.setFont(new PDType1Font(Standard14Fonts.FontName.HELVETICA), 12);
                stream.newLineAtOffset(50, 700);
                stream.showText(marker);
                stream.endText();
            }
            document.save(path.toFile());
        }
    }

    static String readFrom(Path log, long offset) throws IOException {
        byte[] all = Files.readAllBytes(log);
        if (offset >= all.length) {
            return "";
        }
        int start = (int) offset;
        return new String(all, start, all.length - start, StandardCharsets.UTF_8);
    }

    static void assertClientInstalled(CapturingClient client) throws Exception {
        Path probe = Files.createTempFile("uri-hook", ".pdf");
        Files.writeString(probe, "%PDF-1.4\n");
        try {
            Method send = GeminiPdfAnalyzerServer.class.getDeclaredMethod(
                    "sendPdfDirectlyToGemini", java.io.File.class, String.class, String.class);
            send.setAccessible(true);
            Object text = send.invoke(null, probe.toFile(), "probe", "gemini-2.0-flash");
            if (!TRANSCRIPT.equals(text)) {
                throw new IllegalStateException("HTTP client hook did not capture the upload");
            }
        } catch (java.lang.reflect.InvocationTargetException e) {
            throw new IllegalStateException("HTTP client hook did not capture the upload", e.getCause());
        } finally {
            Files.deleteIfExists(probe);
            client.captured.clear();
        }
    }

    static void installClient(HttpClient client) throws ReflectiveOperationException {
        Class<?> unsafeClass = Class.forName("sun.misc.Unsafe");
        Field theUnsafe = unsafeClass.getDeclaredField("theUnsafe");
        theUnsafe.setAccessible(true);
        Object unsafe = theUnsafe.get(null);
        Field field = GeminiPdfAnalyzerServer.class.getDeclaredField("httpClient");
        field.setAccessible(true);
        // Read the static final once first. On this JDK a later read otherwise
        // keeps the client created during class initialization.
        Object before = field.get(null);
        Object base = unsafeClass.getMethod("staticFieldBase", Field.class).invoke(unsafe, field);
        long offset = (Long) unsafeClass.getMethod("staticFieldOffset", Field.class).invoke(unsafe, field);
        unsafeClass.getMethod("putObject", Object.class, long.class, Object.class)
                .invoke(unsafe, base, offset, client);
        Object after = field.get(null);
        if (after != client) {
            throw new IllegalStateException("hook missed; before="
                    + before.getClass().getName() + " after=" + after.getClass().getName());
        }
    }

    static void deleteTree(Path path) throws IOException {
        if (path == null || !Files.exists(path)) {
            return;
        }
        if (Files.isDirectory(path)) {
            try (var children = Files.list(path)) {
                for (Path child : children.toList()) {
                    deleteTree(child);
                }
            }
        }
        Files.deleteIfExists(path);
    }

    interface ThrowingRunnable {
        void run() throws Exception;
    }

    record Captured(String endpoint, byte[] body) {
    }

    static final class Outcome {
        final boolean isError;
        final String text;
        final List<Captured> bodies;
        final String accessLog;

        Outcome(boolean isError, String text, List<Captured> bodies, String accessLog) {
            this.isError = isError;
            this.text = text;
            this.bodies = bodies;
            this.accessLog = accessLog;
        }

        void assertUploaded(Path file, String transcript) throws IOException {
            if (isError) {
                throw new AssertionError("expected a transcript, got error: " + text);
            }
            if (!transcript.equals(text)) {
                throw new AssertionError("tool result was not the model transcript");
            }
            byte[] bytes = Files.readAllBytes(file);
            String encoded = Base64.getEncoder().encodeToString(bytes);
            boolean found = false;
            for (Captured captured : bodies) {
                if (captured.endpoint.contains(GENERATE_CONTENT)
                        && new String(captured.body, StandardCharsets.UTF_8).contains(encoded)) {
                    found = true;
                }
            }
            if (!found) {
                throw new AssertionError("Gemini request did not contain the PDF bytes");
            }
        }

        void assertRejectedWithoutFile(Path file, String marker) throws IOException {
            if (!isError) {
                throw new AssertionError("expected an error, got transcript: " + text);
            }
            if (text.contains(marker) || text.contains(TRANSCRIPT)) {
                throw new AssertionError("tool result contained file or model text: " + text);
            }
            if (logHas("open", file) || logHas("openat", file)) {
                throw new AssertionError("rejected path was opened: " + file);
            }
            byte[] bytes = Files.exists(file) ? Files.readAllBytes(file) : new byte[0];
            String encoded = bytes.length == 0 ? null : Base64.getEncoder().encodeToString(bytes);
            for (Captured captured : bodies) {
                String body = new String(captured.body, StandardCharsets.UTF_8);
                if (body.contains(marker) || (encoded != null && body.contains(encoded))) {
                    throw new AssertionError("Gemini request contained rejected file bytes via " + captured.endpoint);
                }
            }
        }

        void assertNetworkPathUntouched(String resolvedPath) {
            if (!isError) {
                throw new AssertionError("expected an error for a network path, got: " + text);
            }
            if (text.contains(TRANSCRIPT)) {
                throw new AssertionError("network path produced a transcript");
            }
            for (String line : accessLog.split("\n")) {
                int space = line.indexOf(' ');
                if (space < 0) {
                    continue;
                }
                String op = line.substring(0, space);
                String path = line.substring(space + 1);
                if (path.equals(resolvedPath)
                        && (op.equals("stat") || op.equals("lstat") || op.equals("open")
                        || op.equals("openat") || op.equals("access"))) {
                    throw new AssertionError("network path was touched with " + op + ": " + resolvedPath);
                }
            }
            if (!bodies.isEmpty()) {
                throw new AssertionError("network path produced a Gemini request");
            }
        }

        boolean logHas(String op, Path path) {
            String expected = op + " " + path.toAbsolutePath();
            for (String line : accessLog.split("\n")) {
                if (line.equals(expected)) {
                    return true;
                }
            }
            return false;
        }

        boolean bodyContains(String marker) {
            for (Captured captured : bodies) {
                if (new String(captured.body, StandardCharsets.UTF_8).contains(marker)) {
                    return true;
                }
            }
            return false;
        }
    }

    static final class CapturingClient extends HttpClient {
        final List<Captured> captured = new ArrayList<>();
        volatile boolean failDirect;

        @Override
        public Optional<java.net.CookieHandler> cookieHandler() {
            return Optional.empty();
        }

        @Override
        public Optional<Duration> connectTimeout() {
            return Optional.empty();
        }

        @Override
        public Redirect followRedirects() {
            return Redirect.NEVER;
        }

        @Override
        public Optional<java.net.ProxySelector> proxy() {
            return Optional.empty();
        }

        @Override
        public javax.net.ssl.SSLContext sslContext() {
            try {
                return javax.net.ssl.SSLContext.getDefault();
            } catch (Exception e) {
                throw new IllegalStateException(e);
            }
        }

        @Override
        public javax.net.ssl.SSLParameters sslParameters() {
            return new javax.net.ssl.SSLParameters();
        }

        @Override
        public Optional<java.net.Authenticator> authenticator() {
            return Optional.empty();
        }

        @Override
        public Version version() {
            return Version.HTTP_1_1;
        }

        @Override
        public Optional<java.util.concurrent.Executor> executor() {
            return Optional.empty();
        }

        @Override
        public <T> HttpResponse<T> send(HttpRequest request, HttpResponse.BodyHandler<T> handler)
                throws IOException {
            byte[] body = readBody(request);
            String uri = request.uri().toString();
            String endpoint = uri.contains(CHAT_COMPLETIONS) ? CHAT_COMPLETIONS : GENERATE_CONTENT;
            captured.add(new Captured(endpoint, body));
            if (failDirect && endpoint.equals(GENERATE_CONTENT)) {
                throw new IOException("direct upload failed");
            }
            String json = endpoint.equals(CHAT_COMPLETIONS)
                    ? "{\"choices\":[{\"message\":{\"content\":\"" + TRANSCRIPT + "\"}}]}"
                    : "{\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"" + TRANSCRIPT + "\"}]}}]}";
            @SuppressWarnings("unchecked")
            HttpResponse<T> response = (HttpResponse<T>) new StringResponse(request, 200, json);
            return response;
        }

        @Override
        public <T> java.util.concurrent.CompletableFuture<HttpResponse<T>> sendAsync(
                HttpRequest request, HttpResponse.BodyHandler<T> handler) {
            return java.util.concurrent.CompletableFuture.failedFuture(
                    new UnsupportedOperationException("sendAsync"));
        }

        @Override
        public <T> java.util.concurrent.CompletableFuture<HttpResponse<T>> sendAsync(
                HttpRequest request,
                HttpResponse.BodyHandler<T> handler,
                HttpResponse.PushPromiseHandler<T> pushPromiseHandler) {
            return java.util.concurrent.CompletableFuture.failedFuture(
                    new UnsupportedOperationException("sendAsync"));
        }

        private static byte[] readBody(HttpRequest request) throws IOException {
            HttpRequest.BodyPublisher publisher = request.bodyPublisher().orElse(null);
            if (publisher == null) {
                return new byte[0];
            }
            List<byte[]> parts = new ArrayList<>();
            CountDownLatch done = new CountDownLatch(1);
            AtomicReference<Throwable> error = new AtomicReference<>();
            publisher.subscribe(new Flow.Subscriber<>() {
                @Override
                public void onSubscribe(Flow.Subscription subscription) {
                    subscription.request(Long.MAX_VALUE);
                }

                @Override
                public void onNext(ByteBuffer item) {
                    ByteBuffer view = item.asReadOnlyBuffer();
                    byte[] bytes = new byte[view.remaining()];
                    view.get(bytes);
                    parts.add(bytes);
                }

                @Override
                public void onError(Throwable throwable) {
                    error.set(throwable);
                    done.countDown();
                }

                @Override
                public void onComplete() {
                    done.countDown();
                }
            });
            try {
                if (!done.await(5, java.util.concurrent.TimeUnit.SECONDS)) {
                    throw new IOException("timed out reading request body");
                }
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new IOException(e);
            }
            if (error.get() != null) {
                throw new IOException(error.get());
            }
            int size = 0;
            for (byte[] part : parts) {
                size += part.length;
            }
            byte[] all = new byte[size];
            int cursor = 0;
            for (byte[] part : parts) {
                System.arraycopy(part, 0, all, cursor, part.length);
                cursor += part.length;
            }
            return all;
        }
    }

    static final class StringResponse implements HttpResponse<String> {
        private final HttpRequest request;
        private final int status;
        private final String body;

        StringResponse(HttpRequest request, int status, String body) {
            this.request = request;
            this.status = status;
            this.body = body;
        }

        @Override
        public int statusCode() {
            return status;
        }

        @Override
        public HttpRequest request() {
            return request;
        }

        @Override
        public Optional<HttpResponse<String>> previousResponse() {
            return Optional.empty();
        }

        @Override
        public HttpHeaders headers() {
            return HttpHeaders.of(Map.of(), (name, value) -> true);
        }

        @Override
        public String body() {
            return body;
        }

        @Override
        public Optional<javax.net.ssl.SSLSession> sslSession() {
            return Optional.empty();
        }

        @Override
        public URI uri() {
            return request.uri();
        }

        @Override
        public HttpClient.Version version() {
            return HttpClient.Version.HTTP_1_1;
        }
    }
}
