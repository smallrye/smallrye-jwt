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
package io.smallrye.jwt.auth.principal;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.security.KeyPair;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;

import org.junit.jupiter.api.Test;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;

import io.smallrye.jwk.JsonWebKey;
import io.smallrye.jwt.auth.DecryptionKeyResolver;
import io.smallrye.jwt.auth.JwtContext;
import io.smallrye.jwt.auth.UnresolvableKeyException;
import io.smallrye.jwt.auth.VerificationKeyResolver;
import io.smallrye.jwt.util.KeyUtils;

/**
 * Verifies that a resolver set on {@link JWTAuthContextInfo} is reused by {@link DefaultJWTTokenParser} and that
 * {@link KeyResolverFactory} selects the same resolver on the early and lazy paths. The real remote JWK set
 * refresh is covered by {@code JWTAuthContextInfoProviderStartupResolverTest}.
 */
class ResolverViaContextTest {

    private static final String ISSUER = "https://server.example.com";
    private static final String SUBJECT = "jdoe";

    /** Exposes the protected resolver getters for assertions. */
    private static final class TestParser extends DefaultJWTTokenParser {
        VerificationKeyResolver verificationResolver(JWTAuthContextInfo ctx) throws UnresolvableKeyException {
            return getVerificationKeyResolver(ctx);
        }

        DecryptionKeyResolver decryptionResolver(JWTAuthContextInfo ctx) throws UnresolvableKeyException {
            return getDecryptionKeyResolver(ctx);
        }
    }

    @Test
    void parserReusesVerificationKeyResolverFromContext() throws Exception {
        JWTAuthContextInfo ctx = new JWTAuthContextInfo();
        VerificationKeyResolver resolver = jws -> null;
        ctx.setVerificationKeyResolver(resolver);

        assertSame(resolver, new TestParser().verificationResolver(ctx));
    }

    @Test
    void parserReusesDecryptionKeyResolverFromContext() throws Exception {
        JWTAuthContextInfo ctx = new JWTAuthContextInfo();
        DecryptionKeyResolver resolver = jwe -> null;
        ctx.setDecryptionKeyResolver(resolver);

        assertSame(resolver, new TestParser().decryptionResolver(ctx));
    }

    @Test
    void parserBuildsResolverWhenContextHasNone() throws Exception {
        JWTAuthContextInfo ctx = new JWTAuthContextInfo("publicKey.pem", ISSUER);

        assertInstanceOf(KeyLocationResolver.class, new TestParser().verificationResolver(ctx));
    }

    @Test
    void copyConstructorCopiesResolverReferences() {
        JWTAuthContextInfo orig = new JWTAuthContextInfo();
        VerificationKeyResolver verification = jws -> null;
        DecryptionKeyResolver decryption = jwe -> null;
        orig.setVerificationKeyResolver(verification);
        orig.setDecryptionKeyResolver(decryption);

        JWTAuthContextInfo copy = new JWTAuthContextInfo(orig);

        assertSame(verification, copy.getVerificationKeyResolver());
        assertSame(decryption, copy.getDecryptionKeyResolver());
    }

    @Test
    void factorySelectsResolverByContext() throws Exception {
        assertInstanceOf(KeyLocationResolver.class,
                KeyResolverFactory.createVerificationKeyResolver(new JWTAuthContextInfo("publicKey.pem", ISSUER)));

        JWTAuthContextInfo thumbprint = new JWTAuthContextInfo("publicCrt.pem", ISSUER);
        thumbprint.setVerifyCertificateThumbprint(true);
        assertInstanceOf(X509KeyLocationResolver.class,
                KeyResolverFactory.createVerificationKeyResolver(thumbprint));

        JWTAuthContextInfo decryption = new JWTAuthContextInfo();
        decryption.setDecryptionKeyContent(KeyUtils.readKeyContent("decryptPrivateKey.jwk"));
        assertInstanceOf(DecryptionKeyLocationResolver.class,
                KeyResolverFactory.createDecryptionKeyResolver(decryption));
    }

    @Test
    void parserVerifiesTokenUsingContextResolver() throws Exception {
        KeyPair pair = KeyUtils.generateKeyPair(2048);
        JWTAuthContextInfo ctx = new JWTAuthContextInfo();
        ctx.setIssuedBy(ISSUER);
        ctx.setVerificationKeyResolver(jws -> pair.getPublic());

        // No key location/content is configured, so a successful verification proves the context resolver was used.
        JwtContext context = new DefaultJWTTokenParser().parse(token((RSAPrivateKey) pair.getPrivate(), "k1"), ctx);
        assertNotNull(context);
        assertEquals(SUBJECT, context.claims().getSubject());
    }

    // The remote JWK set is stubbed (no real HTTP fetch/refresh); the real RemoteJwkSet refresh is covered by
    // JWTAuthContextInfoProviderStartupResolverTest.remoteKeySetIsRefreshedForRotationAndRevocation.
    @Test
    void adoptedResolverIsReusedAcrossRotationAndRevocation() throws Exception {
        KeyPair pairA = KeyUtils.generateKeyPair(2048);
        KeyPair pairB = KeyUtils.generateKeyPair(2048);

        // A mutable, stubbed remote JWK set, initially holding key 'A' only.
        List<JsonWebKey> jwks = new ArrayList<>();
        jwks.add(jwk((RSAPublicKey) pairA.getPublic(), "A"));
        AtomicInteger resolverBuilds = new AtomicInteger();

        JWTAuthContextInfo ctx = new JWTAuthContextInfo("https://jwks.example.com/keys", ISSUER);
        ctx.setJwksRefreshInterval(10);
        KeyLocationResolver resolver = new KeyLocationResolver(ctx) {
            @Override
            protected RemoteJwkSet createRemoteJwkSet(String location) throws UnresolvableKeyException {
                resolverBuilds.incrementAndGet();
                return new RemoteJwkSet(location, authContextInfo) {
                    @Override
                    void refresh() {
                        // no-op: the test mutates the shared 'jwks' list directly
                    }

                    @Override
                    List<JsonWebKey> getKeys() {
                        return jwks;
                    }
                };
            }
        };
        ctx.setVerificationKeyResolver(resolver);

        DefaultJWTTokenParser parser = new DefaultJWTTokenParser();

        // Baseline: key 'A' is accepted (proves the parser adopts the context resolver).
        assertNotNull(parser.parse(token((RSAPrivateKey) pairA.getPrivate(), "A"), ctx));

        // Rotation: key 'B' is added to the stubbed set and a token signed by 'B' is accepted.
        jwks.add(jwk((RSAPublicKey) pairB.getPublic(), "B"));
        assertNotNull(parser.parse(token((RSAPrivateKey) pairB.getPrivate(), "B"), ctx));

        // Revocation: key 'A' is removed from the stubbed set and a token signed by 'A' is rejected.
        jwks.removeIf(key -> "A".equals(key.keyId()));
        assertThrows(ParseException.class, () -> parser.parse(token((RSAPrivateKey) pairA.getPrivate(), "A"), ctx));

        // The resolver was built exactly once and reused for every parse.
        assertEquals(1, resolverBuilds.get());
    }

    private static String token(RSAPrivateKey privateKey, String kid) throws Exception {
        JWTClaimsSet claims = new JWTClaimsSet.Builder()
                .issuer(ISSUER)
                .subject(SUBJECT)
                .issueTime(new Date())
                .expirationTime(new Date(System.currentTimeMillis() + 3600_000L))
                .build();
        SignedJWT jwt = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS256).keyID(kid).build(), claims);
        jwt.sign(new RSASSASigner(privateKey));
        return jwt.serialize();
    }

    private static JsonWebKey jwk(RSAPublicKey publicKey, String kid) throws Exception {
        return JsonWebKey.parse(new RSAKey.Builder(publicKey).keyID(kid).build().toJSONString());
    }
}
