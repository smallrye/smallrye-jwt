package io.smallrye.jws;

import java.security.InvalidKeyException;
import java.security.Key;
import java.security.PublicKey;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.EdECPublicKey;
import java.security.interfaces.RSAPublicKey;
import java.util.HashSet;
import java.util.Set;
import java.util.stream.Collectors;

import javax.crypto.SecretKey;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSVerifier;
import com.nimbusds.jose.crypto.ECDSAVerifier;
import com.nimbusds.jose.crypto.MACVerifier;
import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jwt.SignedJWT;

import io.smallrye.jwt.algorithm.EdDSAVerifier;
import io.smallrye.jwt.algorithm.MLDSAVerifier;
import io.smallrye.jwt.algorithm.SignatureAlgorithm;
import io.smallrye.jwt.util.KeyUtils;

/**
 * Verifies the signature of a JSON Web Signature compact sequence with a given key.
 * <p>
 * The verified content is an arbitrary string such as encoded JWT claims or any other text.
 */
public class JwsVerifier {

    private final Key key;
    private final Set<String> algorithms;

    private JwsVerifier(Key key, Set<SignatureAlgorithm> algorithms) {
        this.key = key;
        this.algorithms = algorithms.stream().map(SignatureAlgorithm::getAlgorithm).collect(Collectors.toSet());
    }

    /**
     * Create a builder of a verifier which will use the given verification key.
     *
     * @param key the RSA, EC, EdDSA or ML-DSA public key or the secret key
     * @return the builder
     */
    public static Builder builder(Key key) {
        return new Builder(key);
    }

    /**
     * Verify the JSON Web Signature sequence.
     *
     * @param jws the JSON Web Signature compact sequence
     * @return the verified content
     * @throws JwsException if the sequence is invalid or its signature can not be verified
     */
    public String verify(String jws) throws JwsException {
        return verify(JsonWebSignature.parse(jws));
    }

    /**
     * Verify the already parsed JSON Web Signature sequence.
     *
     * @param jws the parsed JSON Web Signature sequence
     * @return the verified content
     * @throws JwsException if the signature can not be verified
     */
    public String verify(JsonWebSignature jws) throws JwsException {
        String algorithm = jws.headers().algorithm();
        if (!algorithms.contains(algorithm)) {
            throw new JwsException("Signature algorithm " + algorithm + " is not allowed");
        }

        SignedJWT signedJWT = jws.signedJWT();

        boolean verified;
        try {
            verified = signedJWT.verify(createVerifier(key, signedJWT.getHeader().getAlgorithm()));
        } catch (JOSEException ex) {
            throw new JwsException("Failed to verify the JSON Web Signature sequence: " + ex.getMessage(), ex);
        }
        if (!verified) {
            // Nimbus signals a failed signature by returning false rather than throwing.
            throw new JwsException("The JSON Web Signature sequence signature is invalid");
        }
        return signedJWT.getPayload().toString();
    }

    private static JWSVerifier createVerifier(Key key, JWSAlgorithm algorithm) throws JOSEException {
        final JWSVerifier verifier;
        if (key instanceof RSAPublicKey) {
            verifier = new RSASSAVerifier((RSAPublicKey) key);
        } else if (key instanceof ECPublicKey) {
            verifier = new ECDSAVerifier((ECPublicKey) key);
        } else if (key instanceof SecretKey) {
            verifier = new MACVerifier((SecretKey) key);
        } else if (key instanceof EdECPublicKey) {
            verifier = new EdDSAVerifier((PublicKey) key);
        } else if (key instanceof PublicKey && KeyUtils.isMLDSAKey(key)) {
            verifier = new MLDSAVerifier((PublicKey) key);
        } else {
            throw new JOSEException("Unsupported key type for verification: " + key.getClass().getName());
        }
        // The verifier is selected from the key type, confirm it can do what the token asks for.
        if (!verifier.supportedJWSAlgorithms().contains(algorithm)) {
            throw new JOSEException("Algorithm " + algorithm + " can not be used with the "
                    + key.getAlgorithm() + " verification key");
        }
        return verifier;
    }

    /**
     * A builder of a {@link JwsVerifier}.
     */
    public static class Builder {

        private final Key key;
        private Set<SignatureAlgorithm> algorithms;
        private boolean relaxKeyValidation;

        private Builder(Key key) {
            this.key = key;
        }

        /**
         * Accept an RSA public key which is shorter than 2048 bits, `false` by default.
         * <p>
         * Note that relaxing the key size validation is not possible for the HMAC algorithms.
         *
         * @param relaxKeyValidation true if a weak RSA public key is accepted
         * @return this builder
         */
        public Builder relaxKeyValidation(boolean relaxKeyValidation) {
            this.relaxKeyValidation = relaxKeyValidation;
            return this;
        }

        /**
         * Set the only `alg` signature algorithm which is accepted during the verification.
         *
         * @param algorithm the signature algorithm
         * @return this builder
         */
        public Builder algorithm(SignatureAlgorithm algorithm) {
            return algorithms(algorithm != null ? Set.of(algorithm) : null);
        }

        /**
         * Set the `alg` signature algorithms which are accepted during the verification.
         *
         * @param algorithms the signature algorithms
         * @return this builder
         */
        public Builder algorithms(Set<SignatureAlgorithm> algorithms) {
            this.algorithms = algorithms != null && !algorithms.isEmpty() ? new HashSet<>(algorithms) : null;
            return this;
        }

        /**
         * Build the verifier.
         *
         * @return the verifier
         * @throws JwsException if the key or the accepted algorithms are not set, or the RSA key is too short
         */
        public JwsVerifier build() throws JwsException {
            if (key == null) {
                throw new JwsException("Verification key is not set");
            }
            if (algorithms == null || algorithms.isEmpty()) {
                throw new JwsException("At least one accepted signature algorithm is required");
            }
            if (!relaxKeyValidation) {
                try {
                    KeyUtils.verifyRsaKeySize(key);
                } catch (InvalidKeyException ex) {
                    throw new JwsException(ex.getMessage(), ex);
                }
            }
            return new JwsVerifier(key, algorithms);
        }
    }
}
