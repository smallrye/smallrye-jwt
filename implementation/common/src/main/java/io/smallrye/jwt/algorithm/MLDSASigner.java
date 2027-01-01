package io.smallrye.jwt.algorithm;

import java.security.PrivateKey;
import java.security.Signature;
import java.util.Set;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.JWSSigner;
import com.nimbusds.jose.jca.JCAContext;
import com.nimbusds.jose.util.Base64URL;

/**
 * JWS signer for ML-DSA using JCA, Nimbus does not support it.
 *
 * @see <a href="https://www.rfc-editor.org/rfc/rfc9964">RFC 9964</a>
 */
public class MLDSASigner implements JWSSigner {

    static final Set<JWSAlgorithm> SUPPORTED_ALGORITHMS = Set.of(
            JWSAlgorithm.parse(SignatureAlgorithm.ML_DSA_44.getAlgorithm()),
            JWSAlgorithm.parse(SignatureAlgorithm.ML_DSA_65.getAlgorithm()),
            JWSAlgorithm.parse(SignatureAlgorithm.ML_DSA_87.getAlgorithm()));

    private final PrivateKey privateKey;
    private final JCAContext jcaContext = new JCAContext();

    public MLDSASigner(PrivateKey privateKey) {
        this.privateKey = privateKey;
    }

    @Override
    public Base64URL sign(JWSHeader header, byte[] signingInput) throws JOSEException {
        try {
            // The JOSE and JCA algorithm names are the same, a key with another parameter set is rejected
            Signature sig = Signature.getInstance(header.getAlgorithm().getName());
            sig.initSign(privateKey);
            sig.update(signingInput);
            return Base64URL.encode(sig.sign());
        } catch (Exception e) {
            throw new JOSEException("ML-DSA signing failed: " + e.getMessage(), e);
        }
    }

    @Override
    public Set<JWSAlgorithm> supportedJWSAlgorithms() {
        return SUPPORTED_ALGORITHMS;
    }

    @Override
    public JCAContext getJCAContext() {
        return jcaContext;
    }
}
