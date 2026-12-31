package io.smallrye.jwt.build;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PublicKey;
import java.security.Security;
import java.util.Base64;

import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import com.nimbusds.jwt.SignedJWT;

import io.smallrye.jws.JwsVerifier;
import io.smallrye.jwt.algorithm.SignatureAlgorithm;
import io.smallrye.jwt.util.KeyUtils;

/**
 * ML-DSA is available in Java 24 or later, BouncyCastle provides it in the earlier versions.
 */
class JwtSignMLDSATest {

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
    void signClaimsWithAlgorithmOfKey(SignatureAlgorithm algorithm) throws Exception {
        KeyPair keyPair = generateKeyPair(algorithm);

        String jwt = Jwt.claims().claim("customClaim", "custom-value").sign(keyPair.getPrivate());

        verify(jwt, keyPair.getPublic(), algorithm);
    }

    @ParameterizedTest
    @EnumSource(names = { "ML_DSA_44", "ML_DSA_65", "ML_DSA_87" })
    void signClaimsWithConfiguredAlgorithm(SignatureAlgorithm algorithm) throws Exception {
        KeyPair keyPair = generateKeyPair(algorithm);

        verify(Jwt.claims().claim("customClaim", "custom-value").jws().algorithm(algorithm).sign(keyPair.getPrivate()),
                keyPair.getPublic(), algorithm);
        verify(Jwt.claims().claim("customClaim", "custom-value").jws().header("alg", algorithm.getAlgorithm())
                .sign(keyPair.getPrivate()), keyPair.getPublic(), algorithm);
    }

    @ParameterizedTest
    @EnumSource(names = { "ML_DSA_44", "ML_DSA_65", "ML_DSA_87" })
    void signClaimsWithPemKey(SignatureAlgorithm algorithm, @TempDir Path dir) throws Exception {
        KeyPair keyPair = generateKeyPair(algorithm);
        Path pem = dir.resolve("privateKey.pem");
        Files.writeString(pem, "-----BEGIN PRIVATE KEY-----\n"
                + Base64.getMimeEncoder().encodeToString(keyPair.getPrivate().getEncoded())
                + "\n-----END PRIVATE KEY-----");

        String jwt = Jwt.claims().claim("customClaim", "custom-value").jws().algorithm(algorithm)
                .sign(pem.toUri().toString());

        verify(jwt, keyPair.getPublic(), algorithm);
    }

    @Test
    void signClaimsWithOtherAlgorithm() throws Exception {
        KeyPair keyPair = generateKeyPair(SignatureAlgorithm.ML_DSA_44);

        assertThrows(JwtSignatureException.class,
                () -> Jwt.claims().jws().algorithm(SignatureAlgorithm.ML_DSA_65).sign(keyPair.getPrivate()));
        JwtSignatureException ex = assertThrows(JwtSignatureException.class,
                () -> Jwt.claims().jws().algorithm(SignatureAlgorithm.RS256).sign(keyPair.getPrivate()));
        assertTrue(ex.getMessage().contains("Unsupported signature algorithm"), ex.getMessage());

        KeyPair rsaKeyPair = KeyUtils.generateKeyPair(2048);
        assertThrows(JwtSignatureException.class,
                () -> Jwt.claims().jws().algorithm(SignatureAlgorithm.ML_DSA_44).sign(rsaKeyPair.getPrivate()));
    }

    private static void verify(String jwt, PublicKey key, SignatureAlgorithm algorithm) throws Exception {
        JwsVerifier.builder(key).algorithm(algorithm).build().verify(jwt);
        SignedJWT signedJWT = SignedJWT.parse(jwt);
        assertEquals("custom-value", signedJWT.getJWTClaimsSet().getClaim("customClaim"));
        JwtSignTest.checkDefaultClaimsAndHeaders(JwtSignTest.getJwsHeaders(jwt, 2), signedJWT.getJWTClaimsSet(),
                algorithm.getAlgorithm(), 300);
    }

    private static KeyPair generateKeyPair(SignatureAlgorithm algorithm) throws Exception {
        return KeyPairGenerator.getInstance(algorithm.getAlgorithm()).generateKeyPair();
    }
}
