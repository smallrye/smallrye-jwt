package io.smallrye.jws;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.InvalidKeyException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.Provider;
import java.security.PublicKey;
import java.security.Security;
import java.security.Signature;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.Set;

import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.junit.After;
import org.junit.Before;
import org.junit.Test;

import io.smallrye.jwt.algorithm.SignatureAlgorithm;
import io.smallrye.jwt.util.KeyUtils;
import io.smallrye.jwt.util.ResourceUtils;

/**
 * ML-DSA is available in Java 24 or later, BouncyCastle provides it in the earlier versions.
 */
public class MLDSATest {

    private static final Set<SignatureAlgorithm> ML_DSA = Set.of(SignatureAlgorithm.ML_DSA_44,
            SignatureAlgorithm.ML_DSA_65, SignatureAlgorithm.ML_DSA_87);
    private static final String CONTENT = "{\"sub\":\"alice\"}";

    @Before
    public void installBouncyCastleProvider() {
        Security.addProvider(new BouncyCastleProvider());
    }

    @After
    public void uninstallBouncyCastleProvider() {
        Security.removeProvider(BouncyCastleProvider.PROVIDER_NAME);
    }

    @Test
    public void algorithmNames() {
        assertEquals(SignatureAlgorithm.ML_DSA_44, SignatureAlgorithm.fromAlgorithm("ML-DSA-44"));
        assertEquals(SignatureAlgorithm.ML_DSA_65, SignatureAlgorithm.fromAlgorithm("ML-DSA-65"));
        assertEquals(SignatureAlgorithm.ML_DSA_87, SignatureAlgorithm.fromAlgorithm("ml-dsa-87"));
        assertEquals("ML-DSA-44", SignatureAlgorithm.ML_DSA_44.getAlgorithm());

        IllegalArgumentException ex = assertThrows(IllegalArgumentException.class,
                () -> SignatureAlgorithm.fromAlgorithm("ML-DSA"));
        assertTrue(ex.getMessage(), ex.getMessage().contains("ML-DSA-44, ML-DSA-65, ML-DSA-87"));
    }

    @Test
    public void verifyRfc9964Example() throws Exception {
        PublicKey key = KeyUtils.readPublicKey("ML-DSA-44-public-key.pem", SignatureAlgorithm.ML_DSA_44);
        String jws = ResourceUtils.readResource("ML-DSA-44-signature.jws").trim();

        assertEquals("It\u2019s a dangerous business, Frodo, going out your door.",
                verifier(key, SignatureAlgorithm.ML_DSA_44).verify(jws));
    }

    @Test
    public void signAndVerify() throws Exception {
        for (KeyPair keyPair : keyPairs()) {
            SignatureAlgorithm algorithm = KeyUtils.getMLDSAAlgorithm(keyPair.getPublic());

            String jws = sign(keyPair.getPrivate(), algorithm);

            assertEquals(algorithm.getAlgorithm(), JsonWebSignature.parse(jws).headers().algorithm());
            assertEquals(CONTENT, verifier(keyPair.getPublic(), algorithm).verify(jws));
        }
    }

    @Test
    public void signAndVerifyWithBouncyCastlePreferred() throws Exception {
        uninstallBouncyCastleProvider();
        Security.insertProviderAt(new BouncyCastleProvider(), 1);

        signAndVerify();
        algorithmOfKey();
        signWithKeyOfOtherSize();
        verifyWithKeyOfOtherSize();
        verifyInvalidSignature();
    }

    @Test
    public void algorithmOfKey() throws Exception {
        for (SignatureAlgorithm algorithm : ML_DSA) {
            for (Provider provider : providers()) {
                KeyPair keyPair = keyPair(algorithm, provider);
                assertEquals(algorithm, KeyUtils.getMLDSAAlgorithm(keyPair.getPrivate()));
                assertEquals(algorithm, KeyUtils.getMLDSAAlgorithm(keyPair.getPublic()));
            }
        }
        KeyPair rsaKeyPair = KeyUtils.generateKeyPair(2048);
        assertNull(KeyUtils.getMLDSAAlgorithm(rsaKeyPair.getPrivate()));
        assertNull(KeyUtils.getMLDSAAlgorithm(rsaKeyPair.getPublic()));
    }

    @Test
    public void algorithmOfUnusableKey() {
        assertThrows(InvalidKeyException.class, () -> KeyUtils.getMLDSAAlgorithm(new UnusablePrivateKey()));
    }

    @Test
    public void signWithKeyOfOtherSize() throws Exception {
        for (KeyPair keyPair : keyPairs()) {
            SignatureAlgorithm keyAlgorithm = KeyUtils.getMLDSAAlgorithm(keyPair.getPrivate());
            for (SignatureAlgorithm algorithm : ML_DSA) {
                if (algorithm != keyAlgorithm) {
                    JwsException ex = assertThrows(JwsException.class, () -> sign(keyPair.getPrivate(), algorithm));
                    assertTrue(ex.getMessage(), ex.getMessage().startsWith("ML-DSA signing failed"));
                }
            }
        }
    }

    @Test
    public void verifyWithKeyOfOtherSize() throws Exception {
        for (KeyPair keyPair : keyPairs()) {
            String jws = sign(keyPair.getPrivate(), KeyUtils.getMLDSAAlgorithm(keyPair.getPrivate()));
            for (KeyPair otherKeyPair : keyPairs()) {
                JwsVerifier verifier = JwsVerifier.builder(otherKeyPair.getPublic()).algorithms(ML_DSA).build();
                assertThrows(JwsException.class, () -> verifier.verify(jws));
            }
        }
    }

    @Test
    public void verifyHeaderAlgorithmOfOtherSize() throws Exception {
        for (KeyPair keyPair : keyPairs()) {
            SignatureAlgorithm keyAlgorithm = KeyUtils.getMLDSAAlgorithm(keyPair.getPrivate());
            for (SignatureAlgorithm algorithm : ML_DSA) {
                String signingInput = encode(
                        ("{\"alg\":\"" + algorithm.getAlgorithm() + "\"}").getBytes(StandardCharsets.UTF_8))
                        + "." + encode(CONTENT.getBytes(StandardCharsets.UTF_8));
                Signature signature = Signature.getInstance(keyAlgorithm.getAlgorithm());
                signature.initSign(keyPair.getPrivate());
                signature.update(signingInput.getBytes(StandardCharsets.UTF_8));
                String jws = signingInput + "." + encode(signature.sign());

                JwsVerifier verifier = JwsVerifier.builder(keyPair.getPublic()).algorithms(ML_DSA).build();
                if (algorithm == keyAlgorithm) {
                    assertEquals(CONTENT, verifier.verify(jws));
                } else {
                    JwsException ex = assertThrows(JwsException.class, () -> verifier.verify(jws));
                    assertTrue(ex.getMessage(), ex.getMessage().contains("ML-DSA verification failed"));
                }
            }
        }
    }

    @Test
    public void verifyAlgorithmWhichIsNotAllowed() throws Exception {
        KeyPair keyPair = keyPairs().get(0);
        String jws = sign(keyPair.getPrivate(), KeyUtils.getMLDSAAlgorithm(keyPair.getPrivate()));

        JwsException ex = assertThrows(JwsException.class,
                () -> verifier(keyPair.getPublic(), SignatureAlgorithm.RS256).verify(jws));
        assertTrue(ex.getMessage(), ex.getMessage().endsWith("is not allowed"));
    }

    @Test
    public void otherAlgorithmsWithMLDSAKey() throws Exception {
        KeyPair keyPair = keyPairs().get(0);
        KeyPair rsaKeyPair = KeyUtils.generateKeyPair(2048);

        assertThrows(JwsException.class, () -> sign(keyPair.getPrivate(), SignatureAlgorithm.RS256));
        assertThrows(JwsException.class, () -> sign(rsaKeyPair.getPrivate(), SignatureAlgorithm.ML_DSA_44));

        String jws = sign(rsaKeyPair.getPrivate(), SignatureAlgorithm.RS256);
        JwsException ex = assertThrows(JwsException.class,
                () -> verifier(keyPair.getPublic(), SignatureAlgorithm.RS256).verify(jws));
        assertTrue(ex.getMessage(), ex.getMessage().contains("Algorithm RS256 can not be used"));
    }

    @Test
    public void verifyInvalidSignature() throws Exception {
        for (KeyPair keyPair : keyPairs()) {
            SignatureAlgorithm algorithm = KeyUtils.getMLDSAAlgorithm(keyPair.getPrivate());
            String jws = sign(keyPair.getPrivate(), algorithm);
            String signingInput = jws.substring(0, jws.lastIndexOf('.') + 1);
            byte[] signature = Base64.getUrlDecoder().decode(jws.substring(signingInput.length()));

            byte[] altered = signature.clone();
            altered[0] ^= 1;
            assertInvalidSignature(keyPair, algorithm, signingInput, altered);
            assertInvalidSignature(keyPair, algorithm, signingInput, Arrays.copyOf(signature, signature.length - 1));
            assertInvalidSignature(keyPair, algorithm, signingInput, Arrays.copyOf(signature, signature.length + 1));
            assertInvalidSignature(keyPair, algorithm, signingInput, new byte[signature.length]);

            String otherContent = signingInput.substring(0, signingInput.indexOf('.') + 1)
                    + encode("{\"sub\":\"admin\"}".getBytes(StandardCharsets.UTF_8)) + ".";
            assertInvalidSignature(keyPair, algorithm, otherContent, signature);
        }
    }

    @Test
    public void verifyUnsupportedCriticalHeader() throws Exception {
        KeyPair keyPair = keyPairs().get(0);
        SignatureAlgorithm algorithm = KeyUtils.getMLDSAAlgorithm(keyPair.getPrivate());
        String jws = JwsSigner.builder(keyPair.getPrivate()).algorithm(algorithm)
                .header("crit", List.of("custom")).header("custom", "value").build().sign(CONTENT);

        JwsException ex = assertThrows(JwsException.class, () -> verifier(keyPair.getPublic(), algorithm).verify(jws));
        assertEquals("The JSON Web Signature sequence signature is invalid", ex.getMessage());
    }

    @Test
    public void hashMLDSAKeysAreNotSupported() throws Exception {
        // RFC 9964, section 7.2: HashML-DSA is a different algorithm which has no JOSE name
        KeyPair keyPair = KeyPairGenerator.getInstance("ML-DSA-44-WITH-SHA512", BouncyCastleProvider.PROVIDER_NAME)
                .generateKeyPair();

        assertNull(KeyUtils.getMLDSAAlgorithm(keyPair.getPrivate()));
        assertThrows(JwsException.class, () -> sign(keyPair.getPrivate(), SignatureAlgorithm.ML_DSA_44));
    }

    @Test
    public void readPrivateKeyLongerThan4096Characters() throws Exception {
        assertTrue(ResourceUtils.readResource("ML-DSA-65-private-key.pem").length() > 4096);

        PrivateKey key = KeyUtils.readPrivateKey("ML-DSA-65-private-key.pem", SignatureAlgorithm.ML_DSA_65);

        assertEquals(SignatureAlgorithm.ML_DSA_65, KeyUtils.getMLDSAAlgorithm(key));
        assertNotNull(sign(key, SignatureAlgorithm.ML_DSA_65));
    }

    @Test
    public void decodePemKeys() throws Exception {
        for (KeyPair keyPair : keyPairs()) {
            SignatureAlgorithm keyAlgorithm = KeyUtils.getMLDSAAlgorithm(keyPair.getPublic());
            String publicKeyPem = pem("PUBLIC", keyPair.getPublic().getEncoded());
            String privateKeyPem = pem("PRIVATE", keyPair.getPrivate().getEncoded());

            PublicKey publicKey = KeyUtils.decodePublicKey(publicKeyPem, keyAlgorithm);
            PrivateKey privateKey = KeyUtils.decodePrivateKey(privateKeyPem, keyAlgorithm);
            assertEquals(CONTENT, verifier(publicKey, keyAlgorithm).verify(sign(privateKey, keyAlgorithm)));

            for (SignatureAlgorithm algorithm : ML_DSA) {
                if (algorithm != keyAlgorithm) {
                    assertThrows(GeneralSecurityException.class, () -> KeyUtils.decodePublicKey(publicKeyPem, algorithm));
                    assertThrows(GeneralSecurityException.class, () -> KeyUtils.decodePrivateKey(privateKeyPem, algorithm));
                }
            }
        }
    }

    private static void assertInvalidSignature(KeyPair keyPair, SignatureAlgorithm algorithm, String signingInput,
            byte[] signature) {
        JwsException ex = assertThrows(JwsException.class,
                () -> verifier(keyPair.getPublic(), algorithm).verify(signingInput + encode(signature)));
        assertEquals("The JSON Web Signature sequence signature is invalid", ex.getMessage());
    }

    private static String sign(PrivateKey key, SignatureAlgorithm algorithm) throws JwsException {
        return JwsSigner.builder(key).algorithm(algorithm).build().sign(CONTENT);
    }

    private static JwsVerifier verifier(PublicKey key, SignatureAlgorithm algorithm) throws JwsException {
        return JwsVerifier.builder(key).algorithm(algorithm).build();
    }

    private static String encode(byte[] bytes) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    private static String pem(String type, byte[] encoded) {
        return "-----BEGIN " + type + " KEY-----\n" + Base64.getMimeEncoder(64, new byte[] { '\n' }).encodeToString(encoded)
                + "\n-----END " + type + " KEY-----\n";
    }

    // The keys of all sizes created by every installed provider
    private static List<KeyPair> keyPairs() throws Exception {
        List<KeyPair> keyPairs = new ArrayList<>();
        for (SignatureAlgorithm algorithm : ML_DSA) {
            for (Provider provider : providers()) {
                keyPairs.add(keyPair(algorithm, provider));
            }
        }
        return keyPairs;
    }

    private static KeyPair keyPair(SignatureAlgorithm algorithm, Provider provider) throws Exception {
        return KeyPairGenerator.getInstance(algorithm.getAlgorithm(), provider).generateKeyPair();
    }

    private static Provider[] providers() {
        Provider[] providers = Security.getProviders("KeyPairGenerator.ML-DSA-44");
        assertNotNull(providers);
        return providers;
    }

    private static class UnusablePrivateKey implements PrivateKey {
        private static final long serialVersionUID = 1L;

        @Override
        public String getAlgorithm() {
            return "ML-DSA";
        }

        @Override
        public String getFormat() {
            return null;
        }

        @Override
        public byte[] getEncoded() {
            return null;
        }
    }
}
