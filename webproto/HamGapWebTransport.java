package org.telegram.messenger;

import android.util.Base64;

import java.io.ByteArrayOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Collections;

import javax.net.ssl.SNIHostName;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;

/**
 * HamGap built-in transport: tgnet talks to a loopback SOCKS5 listener,
 * and each stream is carried inside a real HTTPS WebSocket connection
 * (WSS, port 443) to our own server, where Caddy terminates TLS and
 * reverse-proxies /apiws to the MTProto server. The MTProto byte stream
 * itself is forwarded unchanged. If the WSS path cannot be established,
 * the stream falls back to a direct TCP connection to the server, so
 * the app keeps working exactly as before. No user-visible settings.
 */
public final class HamGapWebTransport {
    // Temporary prototype hostname resolving to the HamGap server.
    // Switch to connect.ham-gap.ir once its DNS points at the server
    // and Caddy has issued a certificate for it.
    private static final String HOST = "194-32-214-17.sslip.io";
    private static final String FALLBACK_IP = "194.32.214.17";
    private static final int FALLBACK_PORT = 5222;
    private static final int CONNECT_TIMEOUT_MS = 8000;

    private static ServerSocket serverSocket;
    private static int localPort;

    private HamGapWebTransport() {
    }

    public static synchronized int start() {
        if (serverSocket != null && !serverSocket.isClosed()) {
            return localPort;
        }
        try {
            serverSocket = new ServerSocket(0, 128, InetAddress.getByName("127.0.0.1"));
            localPort = serverSocket.getLocalPort();
            Thread t = new Thread(HamGapWebTransport::acceptLoop, "hamgap-web-transport");
            t.setDaemon(true);
            t.start();
            FileLog.d("HamGapWebTransport listening on 127.0.0.1:" + localPort);
            return localPort;
        } catch (Exception e) {
            FileLog.e(e);
            return 0;
        }
    }

    private static void acceptLoop() {
        while (true) {
            try {
                Socket client = serverSocket.accept();
                client.setTcpNoDelay(true);
                Thread t = new Thread(() -> handle(client), "hamgap-web-stream");
                t.setDaemon(true);
                t.start();
            } catch (Exception e) {
                FileLog.e(e);
                return;
            }
        }
    }

    private static void handle(Socket client) {
        try {
            if (!socksHandshake(client)) {
                client.close();
                return;
            }
            try {
                Socket ws = connectWebSocket();
                FileLog.d("HamGapWebTransport stream via WSS");
                relayWebSocket(client, ws);
                return;
            } catch (Exception e) {
                FileLog.d("HamGapWebTransport WSS failed, direct fallback: " + e);
            }
            Socket direct = new Socket();
            direct.connect(new InetSocketAddress(FALLBACK_IP, FALLBACK_PORT), CONNECT_TIMEOUT_MS);
            direct.setTcpNoDelay(true);
            relayRaw(client, direct);
        } catch (Exception e) {
            try {
                client.close();
            } catch (Exception ignore) {
            }
        }
    }

    private static boolean socksHandshake(Socket client) throws IOException {
        InputStream in = client.getInputStream();
        OutputStream out = client.getOutputStream();
        int ver = in.read();
        int nMethods = in.read();
        if (ver != 5 || nMethods <= 0) {
            return false;
        }
        readFully(in, new byte[nMethods]);
        out.write(new byte[]{5, 0});
        out.flush();
        byte[] head = new byte[4];
        readFully(in, head);
        if (head[0] != 5 || head[1] != 1) {
            return false;
        }
        int atyp = head[3] & 0xff;
        if (atyp == 1) {
            readFully(in, new byte[4]);
        } else if (atyp == 3) {
            int len = in.read();
            if (len <= 0) {
                return false;
            }
            readFully(in, new byte[len]);
        } else if (atyp == 4) {
            readFully(in, new byte[16]);
        } else {
            return false;
        }
        readFully(in, new byte[2]);
        out.write(new byte[]{5, 0, 0, 1, 127, 0, 0, 1, 0, 0});
        out.flush();
        return true;
    }

    private static Socket connectWebSocket() throws IOException {
        SSLSocketFactory factory = (SSLSocketFactory) SSLSocketFactory.getDefault();
        SSLSocket socket = (SSLSocket) factory.createSocket();
        socket.connect(new InetSocketAddress(HOST, 443), CONNECT_TIMEOUT_MS);
        socket.setSoTimeout(CONNECT_TIMEOUT_MS);
        SSLParameters params = socket.getSSLParameters();
        params.setServerNames(Collections.singletonList(new SNIHostName(HOST)));
        params.setEndpointIdentificationAlgorithm("HTTPS");
        if (android.os.Build.VERSION.SDK_INT >= 29) {
            params.setApplicationProtocols(new String[]{"http/1.1"});
        }
        socket.setSSLParameters(params);
        socket.startHandshake();
        socket.setTcpNoDelay(true);

        byte[] keyBytes = new byte[16];
        new SecureRandom().nextBytes(keyBytes);
        String key = Base64.encodeToString(keyBytes, Base64.NO_WRAP);
        String request = "GET /apiws HTTP/1.1\r\n"
                + "Host: " + HOST + "\r\n"
                + "Upgrade: websocket\r\n"
                + "Connection: Upgrade\r\n"
                + "Sec-WebSocket-Key: " + key + "\r\n"
                + "Sec-WebSocket-Version: 13\r\n"
                + "Sec-WebSocket-Protocol: binary\r\n"
                + "User-Agent: Mozilla/5.0 (Linux; Android) AppleWebKit/537.36 Chrome/120 Mobile Safari/537.36\r\n"
                + "\r\n";
        OutputStream out = socket.getOutputStream();
        out.write(request.getBytes(StandardCharsets.US_ASCII));
        out.flush();

        InputStream in = socket.getInputStream();
        ByteArrayOutputStream headers = new ByteArrayOutputStream();
        int matched = 0;
        byte[] end = {'\r', '\n', '\r', '\n'};
        while (headers.size() < 16384) {
            int b = in.read();
            if (b < 0) {
                throw new EOFException("WSS handshake closed");
            }
            headers.write(b);
            matched = (b == end[matched]) ? matched + 1 : (b == '\r' ? 1 : 0);
            if (matched == 4) {
                break;
            }
        }
        String response = headers.toString(StandardCharsets.US_ASCII.name());
        if (!response.startsWith("HTTP/1.1 101")) {
            socket.close();
            throw new IOException("WSS handshake rejected: " + response.split("\r\n")[0]);
        }
        socket.setSoTimeout(0);
        return socket;
    }

    private static void relayWebSocket(Socket client, Socket ws) {
        Object writeLock = new Object();
        Thread up = new Thread(() -> {
            try {
                InputStream in = client.getInputStream();
                OutputStream out = ws.getOutputStream();
                byte[] buffer = new byte[32768];
                int count;
                while ((count = in.read(buffer)) >= 0) {
                    if (count == 0) {
                        continue;
                    }
                    synchronized (writeLock) {
                        writeFrame(out, 0x2, buffer, count);
                    }
                }
            } catch (Exception ignore) {
            } finally {
                closeQuietly(ws);
                closeQuietly(client);
            }
        }, "hamgap-web-up");
        up.setDaemon(true);
        up.start();
        try {
            InputStream in = ws.getInputStream();
            OutputStream out = client.getOutputStream();
            OutputStream wsOut = ws.getOutputStream();
            while (true) {
                int b0 = in.read();
                if (b0 < 0) {
                    break;
                }
                int b1 = in.read();
                if (b1 < 0) {
                    break;
                }
                int opcode = b0 & 0x0f;
                boolean masked = (b1 & 0x80) != 0;
                long length = b1 & 0x7f;
                if (length == 126) {
                    length = (readByte(in) << 8) | readByte(in);
                } else if (length == 127) {
                    length = 0;
                    for (int i = 0; i < 8; i++) {
                        length = (length << 8) | readByte(in);
                    }
                }
                byte[] mask = masked ? new byte[4] : null;
                if (masked) {
                    readFully(in, mask);
                }
                if (length > 16L * 1024 * 1024) {
                    break;
                }
                byte[] payload = new byte[(int) length];
                readFully(in, payload);
                if (masked) {
                    for (int i = 0; i < payload.length; i++) {
                        payload[i] ^= mask[i % 4];
                    }
                }
                if (opcode == 0x8) {
                    break;
                } else if (opcode == 0x9) {
                    synchronized (writeLock) {
                        writeFrame(wsOut, 0xA, payload, payload.length);
                    }
                } else if (opcode == 0x0 || opcode == 0x1 || opcode == 0x2) {
                    out.write(payload);
                    out.flush();
                }
            }
        } catch (Exception ignore) {
        } finally {
            closeQuietly(ws);
            closeQuietly(client);
        }
    }

    private static void writeFrame(OutputStream out, int opcode, byte[] payload, int length) throws IOException {
        byte[] mask = new byte[4];
        new SecureRandom().nextBytes(mask);
        ByteArrayOutputStream frame = new ByteArrayOutputStream(length + 14);
        frame.write(0x80 | opcode);
        if (length < 126) {
            frame.write(0x80 | length);
        } else if (length <= 0xffff) {
            frame.write(0x80 | 126);
            frame.write((length >> 8) & 0xff);
            frame.write(length & 0xff);
        } else {
            frame.write(0x80 | 127);
            for (int i = 7; i >= 0; i--) {
                frame.write((int) ((length >> (8 * i)) & 0xff));
            }
        }
        frame.write(mask);
        for (int i = 0; i < length; i++) {
            frame.write(payload[i] ^ mask[i % 4]);
        }
        out.write(frame.toByteArray());
        out.flush();
    }

    private static void relayRaw(Socket a, Socket b) {
        Thread t = new Thread(() -> pump(a, b), "hamgap-direct-up");
        t.setDaemon(true);
        t.start();
        pump(b, a);
    }

    private static void pump(Socket from, Socket to) {
        try {
            InputStream in = from.getInputStream();
            OutputStream out = to.getOutputStream();
            byte[] buffer = new byte[32768];
            int count;
            while ((count = in.read(buffer)) >= 0) {
                if (count > 0) {
                    out.write(buffer, 0, count);
                    out.flush();
                }
            }
        } catch (Exception ignore) {
        } finally {
            closeQuietly(from);
            closeQuietly(to);
        }
    }

    private static int readByte(InputStream in) throws IOException {
        int b = in.read();
        if (b < 0) {
            throw new EOFException();
        }
        return b;
    }

    private static void readFully(InputStream in, byte[] buffer) throws IOException {
        int offset = 0;
        while (offset < buffer.length) {
            int count = in.read(buffer, offset, buffer.length - offset);
            if (count < 0) {
                throw new EOFException();
            }
            offset += count;
        }
    }

    private static void closeQuietly(Socket socket) {
        try {
            socket.close();
        } catch (Exception ignore) {
        }
    }
}
