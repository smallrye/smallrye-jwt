package io.smallrye.jwt.algorithm;

import java.util.StringJoiner;

/**
 * JWT JSON Web Signature Algorithms.
 *
 * @see <a href="https://tools.ietf.org/html/rfc7518#section-3">https://tools.ietf.org/html/rfc7518#section-3</a>
 * @see <a href="https://www.rfc-editor.org/rfc/rfc9964">https://www.rfc-editor.org/rfc/rfc9964</a>
 */
public enum SignatureAlgorithm {
    RS256("RS256"),
    RS384("RS384"),
    RS512("RS512"),
    ES256("ES256"),
    ES384("ES384"),
    ES512("ES512"),
    EDDSA("EdDSA"),
    HS256("HS256"),
    HS384("HS384"),
    HS512("HS512"),
    PS256("PS256"),
    PS384("PS384"),
    PS512("PS512"),
    ML_DSA_44("ML-DSA-44"),
    ML_DSA_65("ML-DSA-65"),
    ML_DSA_87("ML-DSA-87");

    private final String algorithmName;

    SignatureAlgorithm(String algorithmName) {
        this.algorithmName = algorithmName;
    }

    public String getAlgorithm() {
        return algorithmName;
    }

    public static SignatureAlgorithm fromAlgorithm(String algorithmName) {
        try {
            return SignatureAlgorithm.valueOf(algorithmName.toUpperCase().replace('-', '_'));
        } catch (Exception e) {
            throw new IllegalArgumentException(
                    "Invalid signature algorithm name: " + algorithmName + ", expected one of: " + getValidNames(), e);
        }
    }

    private static String getValidNames() {
        var names = new StringJoiner(", ");
        for (var alg : values()) {
            names.add(alg.getAlgorithm());
        }
        return names.toString();
    }
}
