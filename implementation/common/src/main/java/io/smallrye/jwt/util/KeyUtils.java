/*
 *   Copyright 2019 Red Hat, Inc, and individual contributors.
 *
 *   Licensed under the Apache License, Version 2.0 (the "License");
 *   you may not use this file except in compliance with the License.
 *   You may obtain a copy of the License at
 *
 *   http://www.apache.org/licenses/LICENSE-2.0
 *
 *   Unless required by applicable law or agreed to in writing, software
 *   distributed under the License is distributed on an "AS IS" BASIS,
 *   WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 *   See the License for the specific language governing permissions and
 *   limitations under the License.
 *
 */
package io.smallrye.jwt.util;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.InvalidAlgorithmParameterException;
import java.security.InvalidKeyException;
import java.security.Key;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.Provider;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Security;
import java.security.Signature;
import java.security.cert.CertificateEncodingException;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.interfaces.RSAKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.text.ParseException;
import java.util.Base64;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;

import com.nimbusds.jose.util.JSONObjectUtils;

import io.smallrye.jwk.AsymmetricJsonWebKey;
import io.smallrye.jwk.JsonWebKey;
import io.smallrye.jwk.JsonWebKeyException;
import io.smallrye.jwk.JsonWebKeySet;
import io.smallrye.jwk.SecretJsonWebKey;
import io.smallrye.jwt.algorithm.KeyEncryptionAlgorithm;
import io.smallrye.jwt.algorithm.SignatureAlgorithm;

/**
 * Utility methods for dealing with decoding public and private keys resources
 */
public final class KeyUtils {

    private static final String RSA = "RSA";
    private static final String EC = "EC";
    private static final String ML_DSA = "ML-DSA";
    private static final List<SignatureAlgorithm> ML_DSA_ALGORITHMS = List.of(SignatureAlgorithm.ML_DSA_44,
            SignatureAlgorithm.ML_DSA_65, SignatureAlgorithm.ML_DSA_87);

    private KeyUtils() {
    }

    protected static final EnumMap<KeyEncryptionAlgorithm, Integer> KEY_ENCRYPTION_BITS = new EnumMap<>(
            KeyEncryptionAlgorithm.class);
    static {
        KEY_ENCRYPTION_BITS.put(KeyEncryptionAlgorithm.A128KW, 128);
        KEY_ENCRYPTION_BITS.put(KeyEncryptionAlgorithm.A192KW, 192);
        KEY_ENCRYPTION_BITS.put(KeyEncryptionAlgorithm.A256KW, 256);
    }

    protected static final EnumMap<SignatureAlgorithm, Integer> SIGNATURE_ALGORITHM_BITS = new EnumMap<>(
            SignatureAlgorithm.class);
    static {
        SIGNATURE_ALGORITHM_BITS.put(SignatureAlgorithm.HS256, 256);
        SIGNATURE_ALGORITHM_BITS.put(SignatureAlgorithm.HS384, 384);
        SIGNATURE_ALGORITHM_BITS.put(SignatureAlgorithm.HS512, 512);
    }

    /**
     * Minimum RSA key size in bits, as required by RFC 7518 for the RSA signature and key encryption algorithms.
     */
    public static final int MIN_RSA_KEY_SIZE = 2048;

    /**
     * Verify that an RSA key is at least {@link #MIN_RSA_KEY_SIZE} bits long. Keys which are not RSA keys are accepted.
     *
     * @param key the key
     * @throws InvalidKeyException if the key is an RSA key shorter than {@link #MIN_RSA_KEY_SIZE} bits
     */
    public static void verifyRsaKeySize(Key key) throws InvalidKeyException {
        if (key instanceof RSAKey) {
            int keySize = ((RSAKey) key).getModulus().bitLength();
            if (keySize < MIN_RSA_KEY_SIZE) {
                throw new InvalidKeyException("An RSA key of size " + MIN_RSA_KEY_SIZE + " bits or larger MUST be used"
                        + ", given key was only " + keySize + " bits");
            }
        }
    }

    /**
     * Check if a key is an ML-DSA key.
     *
     * @param key the key
     * @return true if the key is an ML-DSA key
     */
    public static boolean isMLDSAKey(Key key) {
        // The JDK keys do not name the parameter set while the BouncyCastle keys do
        return key != null && (ML_DSA.equalsIgnoreCase(key.getAlgorithm())
                || ML_DSA_ALGORITHMS.stream().anyMatch(a -> a.getAlgorithm().equalsIgnoreCase(key.getAlgorithm())));
    }

    /**
     * Get the only signature algorithm which an ML-DSA key can be used with, it is determined by the key parameter set.
     *
     * @param key the public or private key
     * @return the signature algorithm or null if the key is not an ML-DSA key
     * @throws GeneralSecurityException if ML-DSA is not available or the key can not be used
     */
    public static SignatureAlgorithm getMLDSAAlgorithm(Key key) throws GeneralSecurityException {
        if (!isMLDSAKey(key)) {
            return null;
        }
        // The key is only accepted by the signature algorithm which matches its parameter set
        InvalidKeyException invalidKeyException = null;
        for (SignatureAlgorithm algorithm : ML_DSA_ALGORITHMS) {
            Signature signature = Signature.getInstance(algorithm.getAlgorithm());
            try {
                if (key instanceof PrivateKey) {
                    signature.initSign((PrivateKey) key);
                } else {
                    signature.initVerify((PublicKey) key);
                }
                return algorithm;
            } catch (InvalidKeyException e) {
                invalidKeyException = e;
            }
        }
        throw invalidKeyException;
    }

    public static PrivateKey readPrivateKey(String pemResName) throws IOException, GeneralSecurityException {
        return readPrivateKey(pemResName, SignatureAlgorithm.RS256);
    }

    public static PrivateKey readPrivateKey(String pemResName, SignatureAlgorithm algo)
            throws IOException, GeneralSecurityException {
        InputStream contentIS = ResourceUtils.getAsClasspathResource(pemResName);
        return decodePrivateKey(new String(contentIS.readAllBytes(), StandardCharsets.UTF_8), algo);
    }

    public static PrivateKey readDecryptionPrivateKey(String pemResName) throws IOException, GeneralSecurityException {
        return readDecryptionPrivateKey(pemResName, KeyEncryptionAlgorithm.RSA_OAEP);
    }

    public static PrivateKey readDecryptionPrivateKey(String pemResName, KeyEncryptionAlgorithm algo)
            throws IOException, GeneralSecurityException {
        InputStream contentIS = ResourceUtils.getAsClasspathResource(pemResName);
        byte[] tmp = new byte[4096];
        int length = contentIS.read(tmp);
        return decodeDecryptionPrivateKey(new String(tmp, 0, length), algo);
    }

    public static PublicKey readPublicKey(String pemResName) throws IOException, GeneralSecurityException {
        return readPublicKey(pemResName, SignatureAlgorithm.RS256);
    }

    public static PublicKey readPublicKey(String pemResName, SignatureAlgorithm algo)
            throws IOException, GeneralSecurityException {
        InputStream contentIS = ResourceUtils.getAsClasspathResource(pemResName);
        byte[] tmp = new byte[4096];
        int length = contentIS.read(tmp);
        return decodePublicKey(new String(tmp, 0, length), algo);
    }

    public static PublicKey readEncryptionPublicKey(String pemResName) throws IOException, GeneralSecurityException {
        return readEncryptionPublicKey(pemResName, KeyEncryptionAlgorithm.RSA_OAEP);
    }

    public static PublicKey readEncryptionPublicKey(String pemResName, KeyEncryptionAlgorithm algo)
            throws IOException, GeneralSecurityException {
        InputStream contentIS = ResourceUtils.getAsClasspathResource(pemResName);
        byte[] tmp = new byte[4096];
        int length = contentIS.read(tmp);
        return decodeEncryptionPublicKey(new String(tmp, 0, length), algo);
    }

    public static KeyPair generateKeyPair(int keySize) throws NoSuchAlgorithmException {
        return generateKeyPair(keySize, SignatureAlgorithm.RS256);
    }

    public static KeyPair generateKeyPair(int keySize, SignatureAlgorithm algo) throws NoSuchAlgorithmException {
        KeyPairGenerator keyPairGenerator = KeyPairGenerator.getInstance(keyFactoryAlgorithm(algo));
        keyPairGenerator.initialize(keySize);
        return keyPairGenerator.genKeyPair();
    }

    /**
     * Decode a PEM RSA private key
     *
     * @param pemEncoded - pem string for key
     * @return RSA private key instance
     * @throws GeneralSecurityException - on failure to decode and create key
     */
    public static PrivateKey decodePrivateKey(String pemEncoded) throws GeneralSecurityException {
        return decodePrivateKey(pemEncoded, SignatureAlgorithm.RS256);
    }

    /**
     * Decode a PEM private key
     *
     * @param pemEncoded - pem string for key
     * @param algo - signature algorithm
     * @return Private key instance
     * @throws GeneralSecurityException - on failure to decode and create key
     */
    public static PrivateKey decodePrivateKey(String pemEncoded, SignatureAlgorithm algo) throws GeneralSecurityException {
        return decodePrivateKeyInternal(pemEncoded, keyFactoryAlgorithm(algo));
    }

    /**
     * Decode a decryption PEM private key
     *
     * @param pemEncoded - pem string for key
     * @return Private key instance
     * @throws GeneralSecurityException - on failure to decode and create key
     */
    public static PrivateKey decodeDecryptionPrivateKey(String pemEncoded) throws GeneralSecurityException {
        return decodePrivateKeyInternal(pemEncoded, "RSA");
    }

    /**
     * Decode a decryption PEM private key
     *
     * @param pemEncoded - pem string for key
     * @param algo - key encryption algorithm
     * @return Private key instance
     * @throws GeneralSecurityException - on failure to decode and create key
     */
    public static PrivateKey decodeDecryptionPrivateKey(String pemEncoded, KeyEncryptionAlgorithm algo)
            throws GeneralSecurityException {
        return decodePrivateKeyInternal(pemEncoded, encryptionKeyFactoryAlgorithm(algo));
    }

    static PrivateKey decodePrivateKeyInternal(String pemEncoded, String algo) throws GeneralSecurityException {
        pemEncoded = removePemKeyBeginEnd(pemEncoded);
        byte[] pkcs8EncodedBytes = Base64.getDecoder().decode(pemEncoded);

        // extract the private key

        PKCS8EncodedKeySpec keySpec = new PKCS8EncodedKeySpec(pkcs8EncodedBytes);
        KeyFactory kf = KeyFactory.getInstance(algo);
        return kf.generatePrivate(keySpec);
    }

    /**
     * Decode a PEM encoded public key string to an RSA PublicKey
     *
     * @param pemEncoded - PEM string for public key
     * @return PublicKey
     * @throws GeneralSecurityException on decode failure
     */
    public static PublicKey decodePublicKey(String pemEncoded) throws GeneralSecurityException {
        return decodePublicKey(pemEncoded, SignatureAlgorithm.RS256);
    }

    public static SecretKey createSecretKeyFromSecret(String secret) {
        byte[] secretBytes = secret.getBytes(StandardCharsets.UTF_8);
        return new SecretKeySpec(secretBytes, "AES");
    }

    public static SecretKey createSecretKeyFromEncodedSecret(String secret) {
        byte[] secretBytes = Base64.getUrlDecoder().decode(secret);
        return new SecretKeySpec(secretBytes, "AES");
    }

    /**
     * Generates a SecretKey.
     *
     * @param algo key encryption algorithm.
     * @return SecretKey.
     * @throws InvalidAlgorithmParameterException algorithm not found.
     */
    public static SecretKey generateSecretKey(KeyEncryptionAlgorithm algo) throws InvalidAlgorithmParameterException {
        if (!KEY_ENCRYPTION_BITS.containsKey(algo)) {
            throw JWTUtilMessages.msg.requiresSymmetricAlgo(algo.name());
        }

        byte[] secretBytes = new byte[KEY_ENCRYPTION_BITS.get(algo) / 8];
        SecureRandom secureRandom = new SecureRandom();
        secureRandom.nextBytes(secretBytes);

        return new SecretKeySpec(secretBytes, "AES");
    }

    /**
     * Generates a SecretKey.
     *
     * @param algo signature algorithm.
     * @return SecretKey.
     * @throws InvalidAlgorithmParameterException algorithm not found.
     */
    public static SecretKey generateSecretKey(SignatureAlgorithm algo) throws InvalidAlgorithmParameterException {
        if (!SIGNATURE_ALGORITHM_BITS.containsKey(algo)) {
            throw JWTUtilMessages.msg.requiresSymmetricAlgo(algo.name());
        }

        byte[] secretBytes = new byte[SIGNATURE_ALGORITHM_BITS.get(algo) / 8];
        SecureRandom secureRandom = new SecureRandom();
        secureRandom.nextBytes(secretBytes);

        return new SecretKeySpec(secretBytes, "HMAC");
    }

    /**
     * Decode a PEM encoded public key string to an RSA or EllipticCurve PublicKey
     *
     * @param pemEncoded - PEM string for public key
     * @param algo signature algorithm
     * @return PublicKey
     * @throws GeneralSecurityException on decode failure
     */
    public static PublicKey decodePublicKey(String pemEncoded, SignatureAlgorithm algo) throws GeneralSecurityException {
        pemEncoded = removePemKeyBeginEnd(pemEncoded);
        byte[] encodedBytes = Base64.getDecoder().decode(pemEncoded);

        X509EncodedKeySpec spec = new X509EncodedKeySpec(encodedBytes);
        KeyFactory kf = KeyFactory.getInstance(keyFactoryAlgorithm(algo));
        return kf.generatePublic(spec);
    }

    public static KeyStore loadKeyStore(String keyStorePath, String keyStorePassword, Optional<String> keyStoreType,
            Optional<String> keyStoreProvider)
            throws Exception {
        String theKeyStoreType = getKeyStoreType(keyStorePath, keyStoreType);
        Provider provider = null;
        if (keyStoreProvider.isPresent()) {
            provider = Security.getProvider(keyStoreProvider.get());
            if (provider == null) {
                throw JWTUtilMessages.msg.keystoreProviderNotFound(keyStoreProvider.get());
            }
        }
        KeyStore keyStore = provider != null
                ? KeyStore.getInstance(theKeyStoreType, provider)
                : KeyStore.getInstance(theKeyStoreType);
        if (keyStorePath != null) {
            InputStream is = ResourceUtils.getResourceStream(keyStorePath.trim());
            if (is != null) {
                try (InputStream keyStream = is) {
                    keyStore.load(keyStream, keyStorePassword.toCharArray());
                }
            }
        } else {
            keyStore.load(null, keyStorePassword.toCharArray());
        }
        return keyStore;
    }

    private static String getKeyStoreType(String keyStorePath, Optional<String> keyStoreType) {
        if (keyStoreType.isPresent()) {
            return keyStoreType.get().toUpperCase();
        }
        if (keyStorePath.endsWith(".p12") || keyStorePath.endsWith(".pkcs12") || keyStorePath.endsWith(".pfx")) {
            return "PKCS12";
        } else {
            // assume jks
            return "JKS";
        }
    }

    public static PublicKey decodeEncryptionPublicKey(String pemEncoded, KeyEncryptionAlgorithm algo)
            throws GeneralSecurityException {
        pemEncoded = removePemKeyBeginEnd(pemEncoded);
        byte[] encodedBytes = Base64.getDecoder().decode(pemEncoded);

        X509EncodedKeySpec spec = new X509EncodedKeySpec(encodedBytes);
        KeyFactory kf = KeyFactory.getInstance(encryptionKeyFactoryAlgorithm(algo));
        return kf.generatePublic(spec);
    }

    static String keyFactoryAlgorithm(SignatureAlgorithm algo) throws NoSuchAlgorithmException {
        if (algo.name().startsWith("RS") || algo.name().startsWith("PS")) {
            return RSA;
        }
        if (algo.name().startsWith("ES")) {
            return EC;
        }
        if (algo == SignatureAlgorithm.EDDSA || ML_DSA_ALGORITHMS.contains(algo)) {
            return algo.getAlgorithm();
        }
        throw JWTUtilMessages.msg.unsupportedAlgorithm(algo.name());
    }

    static String encryptionKeyFactoryAlgorithm(KeyEncryptionAlgorithm algo) throws NoSuchAlgorithmException {
        if (algo.name().startsWith("RS")) {
            return RSA;
        }
        if (algo.name().startsWith("EC")) {
            return EC;
        }
        throw JWTUtilMessages.msg.unsupportedAlgorithm(algo.name());
    }

    /**
     * Decode a PEM encoded certificate string to an RSA PublicKey
     *
     * @param pemEncoded - PEM string for certificate
     * @return PublicKey
     * @throws GeneralSecurityException on decode failure
     */
    public static PublicKey decodeCertificate(String pemEncoded) throws GeneralSecurityException {
        return getCertificate(pemEncoded).getPublicKey();
    }

    /**
     * Decode a PEM encoded certificate string to X509Certificate
     *
     * @param pemEncoded - PEM string for certificate
     * @return X509Certificate
     * @throws GeneralSecurityException on decode failure
     */
    public static X509Certificate getCertificate(String pemEncoded) throws GeneralSecurityException {
        pemEncoded = removeCertBeginEnd(pemEncoded);
        byte[] encodedBytes = Base64.getDecoder().decode(pemEncoded);
        return (X509Certificate) CertificateFactory.getInstance("X.509")
                .generateCertificate(new ByteArrayInputStream(encodedBytes));
    }

    /**
     * Compute the X.509 certificate SHA-1 thumbprint, the value of the `x5t` JOSE header and JWK parameter.
     *
     * @param certificate the certificate
     * @return the Base64 URL-encoded thumbprint
     * @throws CertificateEncodingException if the certificate can not be encoded
     */
    public static String getCertificateThumbprint(X509Certificate certificate) throws CertificateEncodingException {
        return getCertificateThumbprint(certificate, "SHA-1");
    }

    /**
     * Compute the X.509 certificate SHA-256 thumbprint, the value of the `x5t#S256` JOSE header and JWK parameter.
     *
     * @param certificate the certificate
     * @return the Base64 URL-encoded thumbprint
     * @throws CertificateEncodingException if the certificate can not be encoded
     */
    public static String getCertificateSha256Thumbprint(X509Certificate certificate)
            throws CertificateEncodingException {
        return getCertificateThumbprint(certificate, "SHA-256");
    }

    private static String getCertificateThumbprint(X509Certificate certificate, String algorithm)
            throws CertificateEncodingException {
        try {
            byte[] thumbprint = MessageDigest.getInstance(algorithm).digest(certificate.getEncoded());
            return Base64.getUrlEncoder().withoutPadding().encodeToString(thumbprint);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    /**
     * Strip any -----BEGIN*KEY... header and -----END*KEY... footer and newlines
     *
     * @param pem encoded string with option header/footer
     * @return a single base64 encoded pem string
     */
    public static String removePemKeyBeginEnd(String pem) {
        pem = pem.replaceAll("-----BEGIN(.*?)KEY-----", "");
        pem = pem.replaceAll("-----END(.*?)KEY-----", "");
        pem = pem.replaceAll("\r\n", "");
        pem = pem.replaceAll("\n", "");
        pem = pem.replaceAll("\\\\n", "");
        return pem.trim();
    }

    /**
     * Strip any -----BEGIN*CERTIFICATE... header and -----END*CERTIFICATE... footer and newlines
     *
     * @param pem encoded string with option header/footer
     * @return a single base64 encoded pem string
     */
    private static String removeCertBeginEnd(String pem) {
        pem = pem.replaceAll("-----BEGIN(.*?)CERTIFICATE-----", "");
        pem = pem.replaceAll("-----END(.*?)CERTIFICATE-----", "");
        pem = pem.replaceAll("\r\n", "");
        pem = pem.replaceAll("\n", "");
        pem = pem.replaceAll("\\\\n", "");
        return pem.trim();
    }

    public static String readKeyContent(String keyLocation) throws IOException {

        String content = ResourceUtils.readResource(keyLocation);
        if (content == null) {
            throw JWTUtilMessages.msg.keyNotFound(keyLocation);
        }
        return content;
    }

    public static PrivateKey tryAsPemSigningPrivateKey(String content, SignatureAlgorithm alg) {
        JWTUtilLogging.log.creatingKeyFromPemKey();
        try {
            return decodePrivateKey(content, alg);
        } catch (Exception e) {
            JWTUtilLogging.log.creatingKeyFromPemKeyFailed(e);
        }
        return null;
    }

    public static PublicKey tryAsPemEncryptionPublicKey(String content, KeyEncryptionAlgorithm alg) {
        JWTUtilLogging.log.creatingKeyFromPemKey();
        try {
            return decodeEncryptionPublicKey(content, alg);
        } catch (Exception e) {
            JWTUtilLogging.log.creatingKeyFromPemKeyFailed(e);
        }
        return null;
    }

    static PublicKey tryAsPEMCertificate(String content) {
        JWTUtilLogging.log.creatingKeyFromPemCertificate();
        try {
            return KeyUtils.decodeCertificate(content);
        } catch (Exception e) {
            JWTUtilLogging.log.creatingKeyFromPemCertificateFailed(e);
        }
        return null;
    }

    public static JsonWebKeySet loadJsonWebKeys(String content) {
        JWTUtilLogging.log.loadingJwks();

        Map<String, Object> json;
        try {
            json = JSONObjectUtils.parse(content);
        } catch (ParseException ex) {
            JWTUtilLogging.log.loadingJwksFailed(ex);
            return null;
        }

        try {
            // As before the migration, a JWK set has a "keys" member, otherwise it is a single JWK,
            // so that only the relevant error is logged
            if (json.containsKey("keys")) {
                return JsonWebKeySet.parse(content);
            }
            return JsonWebKeySet.of(JsonWebKey.jwk(json));
        } catch (JsonWebKeyException ex) {
            JWTUtilLogging.log.loadingJwksFailed(ex);
            return null;
        }
    }

    public static Key readEncryptionKey(String location, String kid) throws IOException {
        return readEncryptionKey(location, kid, KeyEncryptionAlgorithm.RSA_OAEP_256);
    }

    public static Key readEncryptionKey(String location, String kid, KeyEncryptionAlgorithm alg) throws IOException {
        String content = readKeyContent(location);

        Key key = tryAsPemEncryptionPublicKey(content, alg);
        if (key == null) {
            key = tryAsPEMCertificate(content);
        }
        if (key == null) {
            JsonWebKey jwk = getJwkKeyFromJwkSet(kid, content);
            if (jwk != null) {
                key = getPublicOrSecretEncryptingKey(jwk, alg);
            }
        }
        return key;
    }

    public static Key getPublicOrSecretEncryptingKey(JsonWebKey currentJwk, KeyEncryptionAlgorithm alg) {
        String jwkAlg = currentJwk.algorithm();
        if (alg != null && jwkAlg != null && !jwkAlg.equals(alg.getAlgorithm())) {
            return null;
        }
        Set<String> keyOps = currentJwk.keyOperations();
        if (keyOps == null || keyOps.contains("encrypt")) {
            if (currentJwk instanceof SecretJsonWebKey secretJwk) {
                return secretJwk.secretKey();
            }
            try {
                return ((AsymmetricJsonWebKey) currentJwk).publicKey();
            } catch (JsonWebKeyException e) {
                JWTUtilLogging.log.loadingJwksFailed(e);
                return null;
            }
        }
        return null;
    }

    public static Key readSigningKey(String location, String kid) throws IOException {
        return readSigningKey(location, kid, SignatureAlgorithm.RS256);
    }

    public static Key readSigningKey(String location, String kid, SignatureAlgorithm alg) throws IOException {
        String content = readKeyContent(location);

        Key key = alg != null ? tryAsPemSigningPrivateKey(content, alg) : null;
        if (key == null) {
            JsonWebKey jwk = getJwkKeyFromJwkSet(kid, content);
            if (jwk != null) {
                key = getPrivateOrSecretSigningKey(jwk, alg);
            }
        }
        return key;
    }

    public static JsonWebKey getJwkKeyFromJwkSet(String kid, String keyContent) {
        JsonWebKeySet jwkSet = loadJsonWebKeys(keyContent);
        if (jwkSet != null) {
            JsonWebKey jwk = jwkSet.keyWithId(kid);
            if (jwk != null) {
                return jwk;
            }
            // if JWK set contains a single JWK only then try to use it
            // but only if 'kid' is not set in both the token and this JWK
            List<JsonWebKey> jwks = jwkSet.keys();
            if (jwks.size() == 1 && (kid == null || jwks.get(0).keyId() == null)) {
                return jwks.get(0);
            }
        }
        return null;
    }

    public static Key getPrivateOrSecretSigningKey(JsonWebKey currentJwk, SignatureAlgorithm alg) {
        String jwkAlg = currentJwk.algorithm();
        if (alg != null && jwkAlg != null && !jwkAlg.equals(alg.getAlgorithm())) {
            return null;
        }
        Set<String> keyOps = currentJwk.keyOperations();
        if (keyOps == null || keyOps.contains("sign")) {
            if (currentJwk instanceof SecretJsonWebKey secretJwk) {
                return secretJwk.secretKey();
            }
            try {
                return ((AsymmetricJsonWebKey) currentJwk).privateKey();
            } catch (JsonWebKeyException e) {
                JWTUtilLogging.log.loadingJwksFailed(e);
                return null;
            }
        }
        return null;
    }
}
