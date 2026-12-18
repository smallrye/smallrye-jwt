/*
 *   Copyright 2026 Red Hat, Inc, and individual contributors.
 *
 *   Licensed under the Apache License, Version 2.0 (the "License");
 *   you may not use this file except in compliance with the License.
 *   You may obtain a copy of the License at
 *
 *        http://www.apache.org/licenses/LICENSE-2.0
 *
 *   Unless required by applicable law or agreed to in writing, software
 *   distributed under the License is distributed on an "AS IS" BASIS,
 *   WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 *   See the License for the specific language governing permissions and
 *   limitations under the License.
 *
 */
package io.smallrye.jwt.config;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.OutputStream;
import java.lang.reflect.Field;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.util.Date;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicInteger;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.sun.net.httpserver.HttpServer;

import io.smallrye.jwt.auth.UnresolvableKeyException;
import io.smallrye.jwt.auth.VerificationKeyResolver;
import io.smallrye.jwt.auth.principal.DefaultJWTTokenParser;
import io.smallrye.jwt.auth.principal.JWTAuthContextInfo;
import io.smallrye.jwt.auth.principal.ParseException;
import io.smallrye.jwt.util.KeyUtils;

/**
 * End-to-end test of {@code smallrye.jwt.resolve-remote-keys-at-startup} in {@link JWTAuthContextInfoProvider},
 * driving the real {@code RemoteJwkSet} against a local HTTP server (early build, reuse, rotation/revocation,
 * fail-fast and TLS).
 */
class JWTAuthContextInfoProviderStartupResolverTest {

    private static final String ISSUER = "https://server.example.com";
    private static final String SUBJECT = "jdoe";
    private static final String KID = "k1";

    private HttpServer server;
    private final AtomicInteger requests = new AtomicInteger();
    private KeyPair pair;
    private volatile String jwks;

    /** Exposes the protected resolver getter so the test can assert the resolver instance is reused. */
    private static final class ExposingParser extends DefaultJWTTokenParser {
        VerificationKeyResolver verificationResolver(JWTAuthContextInfo ctx) throws UnresolvableKeyException {
            return getVerificationKeyResolver(ctx);
        }
    }

    @BeforeEach
    void setUp() throws Exception {
        pair = KeyUtils.generateKeyPair(2048);
        jwks = jwks(jwk((RSAPublicKey) pair.getPublic(), KID));
        server = HttpServer.create(new InetSocketAddress("localhost", 0), 0);
        server.createContext("/jwks", exchange -> {
            requests.incrementAndGet();
            byte[] body = jwks.getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(200, body.length);
            try (OutputStream os = exchange.getResponseBody()) {
                os.write(body);
            }
        });
        server.start();
    }

    @AfterEach
    void tearDown() {
        if (server != null) {
            server.stop(0);
        }
    }

    @Test
    void resolverIsBuiltEarlyStoredAndReused() throws Exception {
        JWTAuthContextInfoProvider provider = JWTAuthContextInfoProvider.createWithKeyLocation(location(), ISSUER);
        setField(provider, "fetchRemoteKeysOnStartup", true);

        JWTAuthContextInfo contextInfo = provider.getContextInfo();

        // The key location is kept (so the resolver refreshes) and the key content is NOT frozen.
        assertEquals(location(), contextInfo.getPublicKeyLocation());
        assertNull(contextInfo.getPublicKeyContent());
        // The resolver was built early and the JWK set fetched exactly once.
        assertNotNull(contextInfo.getVerificationKeyResolver());
        assertEquals(1, requests.get());

        // Parsing a token reuses the stored resolver (cached keys), so no additional fetch happens.
        assertNotNull(new DefaultJWTTokenParser().parse(token(pair, KID), contextInfo));
        assertEquals(1, requests.get());
    }

    @Test
    void resolverIsNotBuiltWhenPropertyDisabled() {
        JWTAuthContextInfoProvider provider = JWTAuthContextInfoProvider.createWithKeyLocation(location(), ISSUER);

        JWTAuthContextInfo contextInfo = provider.getContextInfo();

        assertEquals(location(), contextInfo.getPublicKeyLocation());
        assertNull(contextInfo.getVerificationKeyResolver());
        assertEquals(0, requests.get());
    }

    @Test
    void remoteKeySetIsRefreshedForRotationAndRevocation() throws Exception {
        JWTAuthContextInfoProvider provider = JWTAuthContextInfoProvider.createWithKeyLocation(location(), ISSUER);
        setField(provider, "fetchRemoteKeysOnStartup", true);
        // Expire the cache immediately and allow forced refreshes so rotation/revocation show without waiting.
        setField(provider, "jwksRefreshInterval", 0);
        setField(provider, "forcedJwksRefreshInterval", 0);

        KeyPair rotated = KeyUtils.generateKeyPair(2048);
        jwks = jwks(jwk((RSAPublicKey) pair.getPublic(), "A"));

        // Early build fetches the JWK set once and stores the real resolver on the context.
        JWTAuthContextInfo contextInfo = provider.getContextInfo();
        VerificationKeyResolver builtResolver = contextInfo.getVerificationKeyResolver();
        assertNotNull(builtResolver);

        ExposingParser parser = new ExposingParser();
        // Baseline: key 'A' is accepted.
        assertNotNull(parser.parse(token(pair, "A"), contextInfo));

        // Rotation: key 'B' is published and accepted once the JWK set refreshes (poll, timing varies on CI).
        jwks = jwks(jwk((RSAPublicKey) pair.getPublic(), "A"), jwk((RSAPublicKey) rotated.getPublic(), "B"));
        awaitTokenAccepted(parser, contextInfo, token(rotated, "B"));

        // Revocation: key 'A' is removed; a token signed by 'A' is rejected after the JWK set refreshes.
        jwks = jwks(jwk((RSAPublicKey) rotated.getPublic(), "B"));
        awaitTokenRejected(parser, contextInfo, token(pair, "A"));

        // The resolver was built exactly once (by the provider) and reused by the parser throughout.
        assertSame(builtResolver, parser.verificationResolver(contextInfo));
    }

    private static void awaitTokenAccepted(DefaultJWTTokenParser parser, JWTAuthContextInfo ctx, String token)
            throws Exception {
        // parse() throwing is a not-yet-met condition; await() keeps the last failure as the AssertionError cause.
        await("token accepted", () -> {
            parser.parse(token, ctx);
            return true;
        });
    }

    private static void awaitTokenRejected(DefaultJWTTokenParser parser, JWTAuthContextInfo ctx, String token)
            throws Exception {
        await("token rejected", () -> {
            try {
                parser.parse(token, ctx);
                return false;
            } catch (ParseException e) {
                return true;
            }
        });
    }

    private static void await(String description, Condition condition) throws Exception {
        long deadline = System.currentTimeMillis() + 5000L;
        Exception lastError = null;
        do {
            try {
                if (condition.met()) {
                    return;
                }
            } catch (Exception e) {
                lastError = e;
            }
            Thread.sleep(50L);
        } while (System.currentTimeMillis() < deadline);
        throw new AssertionError("Condition not met within 5s: " + description, lastError);
    }

    @FunctionalInterface
    private interface Condition {
        boolean met() throws Exception;
    }

    @Test
    void eagerDecryptionResolverIsBuiltAndFetchedOnce() throws Exception {
        // No verification key location, only an HTTP decryption key location.
        JWTAuthContextInfoProvider provider = JWTAuthContextInfoProvider.createWithKeyLocation("NONE", ISSUER);
        setField(provider, "fetchRemoteKeysOnStartup", true);
        setField(provider, "mpJwtDecryptKeyLocation", location());

        JWTAuthContextInfo contextInfo = provider.getContextInfo();

        assertEquals(location(), contextInfo.getDecryptionKeyLocation());
        assertNull(contextInfo.getDecryptionKeyContent());
        assertNotNull(contextInfo.getDecryptionKeyResolver());
        assertNull(contextInfo.getVerificationKeyResolver());
        assertEquals(1, requests.get());
    }

    @Test
    void failsFastWhenJwksEndpointIsUnreachable() throws Exception {
        String location = location();
        server.stop(0);
        server = null;

        JWTAuthContextInfoProvider provider = JWTAuthContextInfoProvider.createWithKeyLocation(location, ISSUER);
        setField(provider, "fetchRemoteKeysOnStartup", true);

        assertThrows(RuntimeException.class, provider::getContextInfo);
    }

    @Test
    void startupFetchHonoursTlsConfiguration() throws Exception {
        JWTAuthContextInfoProvider provider = JWTAuthContextInfoProvider.createWithKeyLocation(location(), ISSUER);
        setField(provider, "fetchRemoteKeysOnStartup", true);
        // An unloadable TLS certificate path fails the early fetch, proving the startup path applies client.tls.* (#912).
        setField(provider, "tlsCertificatePath", Optional.of("missing-certificate.pem"));

        RuntimeException thrown = assertThrows(RuntimeException.class, provider::getContextInfo);
        // SRJWT07023 == "Failed to load the TLS trusted certificate".
        assertTrue(causeChainMentions(thrown, "SRJWT07023"), () -> "Unexpected cause chain: " + describe(thrown));
    }

    private String location() {
        return "http://localhost:" + server.getAddress().getPort() + "/jwks";
    }

    private static String jwks(String... jwkJson) {
        return "{\"keys\":[" + String.join(",", jwkJson) + "]}";
    }

    private static String jwk(RSAPublicKey publicKey, String kid) {
        return new RSAKey.Builder(publicKey).keyID(kid).build().toJSONString();
    }

    private String token(KeyPair signingPair, String kid) throws Exception {
        JWTClaimsSet claims = new JWTClaimsSet.Builder()
                .issuer(ISSUER)
                .subject(SUBJECT)
                .issueTime(new Date())
                .expirationTime(new Date(System.currentTimeMillis() + 3600_000L))
                .build();
        SignedJWT jwt = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS256).keyID(kid).build(), claims);
        jwt.sign(new RSASSASigner((RSAPrivateKey) signingPair.getPrivate()));
        return jwt.serialize();
    }

    private static boolean causeChainMentions(Throwable throwable, String text) {
        for (Throwable t = throwable; t != null; t = t.getCause()) {
            if (t.getMessage() != null && t.getMessage().contains(text)) {
                return true;
            }
        }
        return false;
    }

    private static String describe(Throwable throwable) {
        StringBuilder sb = new StringBuilder();
        for (Throwable t = throwable; t != null; t = t.getCause()) {
            sb.append(t).append(" -> ");
        }
        return sb.toString();
    }

    private static void setField(Object target, String name, Object value) throws Exception {
        Field field = JWTAuthContextInfoProvider.class.getDeclaredField(name);
        field.setAccessible(true);
        field.set(target, value);
    }
}
