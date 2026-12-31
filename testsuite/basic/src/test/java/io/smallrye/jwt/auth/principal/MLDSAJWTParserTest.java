package io.smallrye.jwt.auth.principal;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Security;
import java.util.Base64;
import java.util.Set;

import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import io.smallrye.jwt.algorithm.SignatureAlgorithm;
import io.smallrye.jwt.build.Jwt;
import io.smallrye.jwt.util.KeyUtils;

/**
 * ML-DSA is available in Java 24 or later, BouncyCastle provides it in the earlier versions.
 */
class MLDSAJWTParserTest {

    private static final String ISSUER = "https://server.example.com";

    @BeforeAll
    static void installBouncyCastleProvider() {
        Security.addProvider(new BouncyCastleProvider());
    }

    @AfterAll
    static void uninstallBouncyCastleProvider() {
        Security.removeProvider(BouncyCastleProvider.PROVIDER_NAME);
    }

    @ParameterizedTest
    @EnumSource(names = { "ML_DSA_44", "ML_DSA_65", "ML_DSA_87" })
    void verifyWithPublicKey(SignatureAlgorithm algorithm) throws Exception {
        KeyPair keyPair = generateKeyPair(algorithm);

        assertEquals("jdoe@example.com",
                new DefaultJWTParser().verify(sign(keyPair), keyPair.getPublic()).getName());
    }

    @ParameterizedTest
    @EnumSource(names = { "ML_DSA_44", "ML_DSA_65", "ML_DSA_87" })
    void parseWithConfiguredPemKey(SignatureAlgorithm algorithm) throws Exception {
        KeyPair keyPair = generateKeyPair(algorithm);
        JWTAuthContextInfo config = config(keyPair);
        config.setSignatureAlgorithm(Set.of(algorithm));

        assertEquals("jdoe@example.com", new DefaultJWTParser(config).parse(sign(keyPair)).getName());
    }

    @Test
    void parseWithSeveralConfiguredAlgorithms() throws Exception {
        KeyPair keyPair = generateKeyPair(SignatureAlgorithm.ML_DSA_65);
        JWTAuthContextInfo config = config(keyPair);
        config.setSignatureAlgorithm(
                Set.of(SignatureAlgorithm.RS256, SignatureAlgorithm.ML_DSA_44, SignatureAlgorithm.ML_DSA_65));

        assertEquals("jdoe@example.com", new DefaultJWTParser(config).parse(sign(keyPair)).getName());
    }

    @Test
    void parseWithDefaultAlgorithms() throws Exception {
        KeyPair keyPair = generateKeyPair(SignatureAlgorithm.ML_DSA_44);

        // ML-DSA must be enabled
        assertThrows(ParseException.class, () -> new DefaultJWTParser(config(keyPair)).parse(sign(keyPair)));
    }

    @Test
    void verifyWithOtherKeys() throws Exception {
        String token = sign(generateKeyPair(SignatureAlgorithm.ML_DSA_44));
        DefaultJWTParser parser = new DefaultJWTParser();

        for (SignatureAlgorithm algorithm : Set.of(SignatureAlgorithm.ML_DSA_44, SignatureAlgorithm.ML_DSA_65)) {
            KeyPair otherKeyPair = generateKeyPair(algorithm);
            assertThrows(ParseException.class, () -> parser.verify(token, otherKeyPair.getPublic()));
        }
        KeyPair rsaKeyPair = KeyUtils.generateKeyPair(2048);
        assertThrows(ParseException.class, () -> parser.verify(token, rsaKeyPair.getPublic()));
    }

    @Test
    void verifyWithPublicKeyAndOtherConfiguredAlgorithm() throws Exception {
        KeyPair keyPair = generateKeyPair(SignatureAlgorithm.ML_DSA_44);
        JWTAuthContextInfo config = new JWTAuthContextInfo();
        config.setSignatureAlgorithm(Set.of(SignatureAlgorithm.ML_DSA_87));

        // the configured ML-DSA algorithm is not replaced
        assertThrows(ParseException.class,
                () -> new DefaultJWTParser(config).verify(sign(keyPair), keyPair.getPublic()));
    }

    private static String sign(KeyPair keyPair) {
        return Jwt.upn("jdoe@example.com").issuer(ISSUER).sign(keyPair.getPrivate());
    }

    private static JWTAuthContextInfo config(KeyPair keyPair) {
        JWTAuthContextInfo config = new JWTAuthContextInfo();
        config.setIssuedBy(ISSUER);
        config.setPublicKeyContent("-----BEGIN PUBLIC KEY-----\n"
                + Base64.getMimeEncoder().encodeToString(keyPair.getPublic().getEncoded())
                + "\n-----END PUBLIC KEY-----");
        return config;
    }

    private static KeyPair generateKeyPair(SignatureAlgorithm algorithm) throws Exception {
        return KeyPairGenerator.getInstance(algorithm.getAlgorithm()).generateKeyPair();
    }
}
