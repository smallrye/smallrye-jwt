/*
 *   Copyright 2026 Red Hat, Inc, and individual contributors.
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
package io.smallrye.jwt.auth.principal;

import io.smallrye.jwt.KeyProvider;
import io.smallrye.jwt.auth.DecryptionKeyResolver;
import io.smallrye.jwt.auth.UnresolvableKeyException;
import io.smallrye.jwt.auth.VerificationKeyResolver;

/**
 * Selects the {@link VerificationKeyResolver}/{@link DecryptionKeyResolver} for a {@link JWTAuthContextInfo},
 * so the provider (early) and {@link DefaultJWTTokenParser} (lazy) always build the same resolver.
 */
public final class KeyResolverFactory {

    private KeyResolverFactory() {
    }

    /** AWS-ALB key provider, certificate thumbprint, or default key location resolver, in that order. */
    public static VerificationKeyResolver createVerificationKeyResolver(JWTAuthContextInfo authContextInfo)
            throws UnresolvableKeyException {
        if (KeyProvider.AWS_ALB == authContextInfo.getKeyProvider()) {
            return new AwsAlbKeyResolver(authContextInfo);
        } else if (authContextInfo.isVerifyCertificateThumbprint()) {
            return new X509KeyLocationResolver(authContextInfo);
        }
        return new KeyLocationResolver(authContextInfo);
    }

    public static DecryptionKeyResolver createDecryptionKeyResolver(JWTAuthContextInfo authContextInfo)
            throws UnresolvableKeyException {
        return new DecryptionKeyLocationResolver(authContextInfo);
    }
}
