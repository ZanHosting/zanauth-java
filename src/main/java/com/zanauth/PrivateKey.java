package com.zanauth;

import com.zanauth.internal.Der;
import java.security.AlgorithmParameters;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.NoSuchAlgorithmException;
import java.security.Signature;
import java.security.interfaces.ECPrivateKey;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.Base64;

/**
 * Private key for {@code private_key_jwt} client assertions (RFC 7523): an
 * unencrypted PKCS#8 PEM and its signing algorithm (EdDSA, ES256, ES384,
 * RS256, ML-DSA-44, ML-DSA-65, or ML-DSA-87).
 */
public final class PrivateKey {
    private final java.security.PrivateKey key;
    private final String alg;
    private final String kid;

    public PrivateKey(String key, String alg) {
        this(key, alg, null);
    }

    public PrivateKey(String key, String alg, String kid) {
        this.alg = alg;
        this.kid = kid;
        String factory = switch (alg) {
            case "EdDSA" -> "Ed25519";
            case "ES256", "ES384" -> "EC";
            case "RS256" -> "RSA";
            case "ML-DSA-44", "ML-DSA-65", "ML-DSA-87" -> alg;
            default -> throw new ConfigException("invalid_key", "This SDK does not sign '" + alg + "'.");
        };
        try {
            byte[] der = Base64.getDecoder().decode(key.replaceAll("-----[^-]+-----|\\s", ""));
            this.key = KeyFactory.getInstance(factory).generatePrivate(new PKCS8EncodedKeySpec(der));
            if (factory.equals("EC") && !onCurve((ECPrivateKey) this.key, alg.equals("ES256") ? "secp256r1" : "secp384r1")) {
                throw unreadable(alg);
            }
        } catch (NoSuchAlgorithmException error) {
            throw new UnsupportedAlgorithmException("unsupported_algorithm", "This Java cannot sign '" + alg + "'.");
        } catch (GeneralSecurityException | IllegalArgumentException error) {
            throw unreadable(alg);
        }
    }

    private static ConfigException unreadable(String alg) {
        return new ConfigException("invalid_key", "The private key is not an unencrypted PEM key for '" + alg + "'.");
    }

    private static boolean onCurve(ECPrivateKey key, String curve) throws GeneralSecurityException {
        AlgorithmParameters parameters = AlgorithmParameters.getInstance("EC");
        parameters.init(new ECGenParameterSpec(curve));
        ECParameterSpec wanted = parameters.getParameterSpec(ECParameterSpec.class);
        return key.getParams().getCurve().equals(wanted.getCurve()) && key.getParams().getOrder().equals(wanted.getOrder());
    }

    public String alg() {
        return alg;
    }

    public String kid() {
        return kid;
    }

    /** Computes the JWS signature over {@code data}. */
    byte[] sign(byte[] data) {
        String algorithm = switch (alg) {
            case "EdDSA" -> "Ed25519";
            case "ES256" -> "SHA256withECDSA";
            case "ES384" -> "SHA384withECDSA";
            case "RS256" -> "SHA256withRSA";
            default -> alg;
        };
        try {
            Signature signer = Signature.getInstance(algorithm);
            signer.initSign(key);
            signer.update(data);
            byte[] signature = signer.sign();
            return alg.startsWith("ES") ? Der.ecdsaToRaw(signature, alg.equals("ES256") ? 32 : 48) : signature;
        } catch (GeneralSecurityException error) {
            throw new UnsupportedAlgorithmException("unsupported_algorithm", "This Java cannot sign '" + alg + "'.");
        }
    }

    @Override
    public String toString() {
        return "PrivateKey[alg=" + alg + ", kid=" + kid + "]";
    }
}
