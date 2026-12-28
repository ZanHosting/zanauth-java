package com.zanauth.internal;

import com.zanauth.TokenException;
import com.zanauth.UnsupportedAlgorithmException;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.NoSuchAlgorithmException;
import java.security.PublicKey;
import java.security.Signature;
import java.security.SignatureException;
import java.security.spec.X509EncodedKeySpec;
import java.util.Map;

/**
 * JWS signature verification using the JDK's security providers. Platforms that
 * lack an algorithm (such as ML-DSA before JDK 24) throw an exception saying so.
 */
public final class Verify {
    private static final int MIN_RSA_BITS = 2048;
    private static final byte[] ED25519 = {0x06, 0x03, 0x2b, 0x65, 0x70};
    private static final byte[] EC = {0x06, 0x07, 0x2a, (byte) 0x86, 0x48, (byte) 0xce, 0x3d, 0x02, 0x01};
    private static final byte[] P256 = {0x06, 0x08, 0x2a, (byte) 0x86, 0x48, (byte) 0xce, 0x3d, 0x03, 0x01, 0x07};
    private static final byte[] P384 = {0x06, 0x05, 0x2b, (byte) 0x81, 0x04, 0x00, 0x22};
    private static final byte[] RSA = {0x06, 0x09, 0x2a, (byte) 0x86, 0x48, (byte) 0x86, (byte) 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00};
    private static final byte[] ML_DSA = {0x06, 0x09, 0x60, (byte) 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03};

    private Verify() {}

    public static boolean signature(String alg, Map<String, Object> jwk, String signingInput, byte[] signature) {
        String factory;
        String verifier;
        byte[] spki;
        byte[] checked = signature;
        int rsaBits = 0;
        switch (alg) {
            case "EdDSA" -> {
                expect(jwk, "OKP", "Ed25519");
                byte[] x = member(jwk, "x");
                if (x.length != 32) {
                    throw new TokenException("invalid_key", "The signing key is not a valid public key.");
                }
                if (signature.length != 64) {
                    return false;
                }
                factory = verifier = "Ed25519";
                spki = Der.publicKey(ED25519, x);
            }
            case "ES256", "ES384" -> {
                boolean small = alg.equals("ES256");
                int size = small ? 32 : 48;
                expect(jwk, "EC", small ? "P-256" : "P-384");
                byte[] x = member(jwk, "x");
                byte[] y = member(jwk, "y");
                if (x.length != size || y.length != size) {
                    throw new TokenException("invalid_key", "The signing key's coordinates have the wrong size.");
                }
                if (signature.length != 2 * size) {
                    return false;
                }
                byte[] point = new byte[1 + 2 * size];
                point[0] = 4;
                System.arraycopy(x, 0, point, 1, size);
                System.arraycopy(y, 0, point, 1 + size, size);
                byte[] curve = small ? P256 : P384;
                byte[] algorithm = new byte[EC.length + curve.length];
                System.arraycopy(EC, 0, algorithm, 0, EC.length);
                System.arraycopy(curve, 0, algorithm, EC.length, curve.length);
                factory = "EC";
                verifier = small ? "SHA256withECDSA" : "SHA384withECDSA";
                spki = Der.publicKey(algorithm, point);
                checked = Der.ecdsaFromRaw(signature);
            }
            case "RS256" -> {
                expect(jwk, "RSA", null);
                byte[] n = member(jwk, "n");
                byte[] e = member(jwk, "e");
                rsaBits = new BigInteger(1, n).bitLength();
                factory = "RSA";
                verifier = "SHA256withRSA";
                spki = Der.publicKey(RSA, Der.item(0x30, Der.integer(n), Der.integer(e)));
            }
            case "ML-DSA-44", "ML-DSA-65", "ML-DSA-87" -> {
                expect(jwk, "AKP", null);
                byte[] oid = java.util.Arrays.copyOf(ML_DSA, ML_DSA.length + 1);
                oid[ML_DSA.length] = (byte) (alg.equals("ML-DSA-44") ? 0x11 : alg.equals("ML-DSA-65") ? 0x12 : 0x13);
                factory = verifier = alg;
                spki = Der.publicKey(oid, member(jwk, "pub"));
            }
            default -> throw unsupported(alg);
        }
        try {
            PublicKey key = KeyFactory.getInstance(factory).generatePublic(new X509EncodedKeySpec(spki));
            if (alg.equals("RS256") && rsaBits < MIN_RSA_BITS) {
                return false;
            }
            Signature check = Signature.getInstance(verifier);
            check.initVerify(key);
            check.update(signingInput.getBytes(StandardCharsets.US_ASCII));
            try {
                return check.verify(checked);
            } catch (SignatureException error) {
                return false;
            }
        } catch (NoSuchAlgorithmException error) {
            throw unsupported(alg);
        } catch (GeneralSecurityException error) {
            throw new TokenException("invalid_key", "The signing key is not a valid public key.");
        }
    }

    private static UnsupportedAlgorithmException unsupported(String alg) {
        return new UnsupportedAlgorithmException(
            "unsupported_algorithm",
            "This Java cannot verify '" + alg + "' (ML-DSA needs JDK 24). Choose EdDSA, ES384 or RS256 in the organization's settings.");
    }

    private static void expect(Map<String, Object> jwk, String type, String curve) {
        if (!type.equals(jwk.get("kty")) || curve != null && !curve.equals(jwk.get("crv"))) {
            throw new TokenException("invalid_key", "The signing key does not fit the token's algorithm.");
        }
    }

    private static byte[] member(Map<String, Object> jwk, String name) {
        byte[] value = jwk.get(name) instanceof String text ? Base64Url.decode(text) : null;
        if (value == null) {
            throw new TokenException("invalid_key", "The signing key's '" + name + "' is missing or not base64url.");
        }
        return value;
    }
}
