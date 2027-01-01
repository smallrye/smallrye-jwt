package io.smallrye.jwt.algorithm;

import java.security.PublicKey;
import java.security.Signature;
import java.security.SignatureException;
import java.util.Set;

import com.nimbusds.jose.CriticalHeaderParamsAware;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.JWSVerifier;
import com.nimbusds.jose.crypto.impl.CriticalHeaderParamsDeferral;
import com.nimbusds.jose.jca.JCAContext;
import com.nimbusds.jose.util.Base64URL;

/**
 * JWS verifier for ML-DSA using JCA, Nimbus does not support it.
 *
 * @see <a href="https://www.rfc-editor.org/rfc/rfc9964">RFC 9964</a>
 */
public class MLDSAVerifier implements JWSVerifier, CriticalHeaderParamsAware {

    private final PublicKey publicKey;
    private final JCAContext jcaContext = new JCAContext();
    private final CriticalHeaderParamsDeferral critPolicy = new CriticalHeaderParamsDeferral();

    public MLDSAVerifier(PublicKey publicKey) {
        this.publicKey = publicKey;
    }

    @Override
    public Set<String> getProcessedCriticalHeaderParams() {
        return critPolicy.getProcessedCriticalHeaderParams();
    }

    @Override
    public Set<String> getDeferredCriticalHeaderParams() {
        return critPolicy.getDeferredCriticalHeaderParams();
    }

    @Override
    public boolean verify(JWSHeader header, byte[] signingInput, Base64URL signature) throws JOSEException {
        // unsupported critical headers must be rejected, as in EdDSAVerifier
        if (!critPolicy.headerPasses(header)) {
            return false;
        }
        try {
            // The JOSE and JCA algorithm names are the same, a key with another parameter set is rejected
            Signature sig = Signature.getInstance(header.getAlgorithm().getName());
            sig.initVerify(publicKey);
            sig.update(signingInput);
            return sig.verify(signature.decode());
        } catch (SignatureException e) {
            // the JDK throws an exception if the signature length is wrong while BouncyCastle returns false
            return false;
        } catch (Exception e) {
            throw new JOSEException("ML-DSA verification failed: " + e.getMessage(), e);
        }
    }

    @Override
    public Set<JWSAlgorithm> supportedJWSAlgorithms() {
        return MLDSASigner.SUPPORTED_ALGORITHMS;
    }

    @Override
    public JCAContext getJCAContext() {
        return jcaContext;
    }
}
