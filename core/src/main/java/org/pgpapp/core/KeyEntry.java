package org.pgpapp.core;

import java.util.ArrayList;
import java.util.Date;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

import org.bouncycastle.bcpg.KeyIdentifier;
import org.bouncycastle.bcpg.PublicKeyAlgorithmTags;
import org.bouncycastle.openpgp.api.OpenPGPCertificate;
import org.bouncycastle.openpgp.api.OpenPGPCertificate.OpenPGPComponentKey;
import org.bouncycastle.openpgp.api.OpenPGPCertificate.OpenPGPUserId;
import org.bouncycastle.openpgp.api.OpenPGPKey;
import org.bouncycastle.util.encoders.Hex;

/** One person's key: always the public part, and the password-protected private part if it is the user's own. */
public final class KeyEntry {
    private final OpenPGPCertificate certificate;
    private final OpenPGPKey privateKey;

    KeyEntry(OpenPGPCertificate certificate, OpenPGPKey privateKey) {
        this.certificate = certificate;
        this.privateKey = privateKey;
    }

    static KeyEntry of(OpenPGPCertificate certificateOrKey) {
        if (certificateOrKey instanceof OpenPGPKey) {
            OpenPGPKey key = (OpenPGPKey) certificateOrKey;
            return new KeyEntry(key.toCertificate(), key);
        }
        return new KeyEntry(certificateOrKey, null);
    }

    OpenPGPCertificate certificate() {
        return certificate;
    }

    OpenPGPKey privateKey() {
        return privateKey;
    }

    public boolean hasPrivateKey() {
        return privateKey != null;
    }

    /** "Name &lt;email&gt;" as stated by the key. Only the fingerprint proves whose key it is. */
    public String userId() {
        OpenPGPUserId id = certificate.getPrimaryUserId();
        if (id == null && !certificate.getAllUserIds().isEmpty()) {
            id = certificate.getAllUserIds().get(0);
        }
        return id == null ? "(no name)" : FileNames.cleanText(id.getUserId());
    }

    /** Fingerprint as lowercase hex without spaces. */
    public String fingerprint() {
        return Hex.toHexString(certificate.getFingerprint());
    }

    /** Fingerprint in groups of four, for comparing by eye or phone. */
    public String prettyFingerprint() {
        return fingerprint().toUpperCase(Locale.ROOT).replaceAll("(.{4})(?!$)", "$1 ");
    }

    public int version() {
        return certificate.getPrimaryKey().getVersion();
    }

    public Date created() {
        return certificate.getPrimaryKey().getCreationTime();
    }

    public String algorithms() {
        Set<String> names = new LinkedHashSet<>();
        for (OpenPGPComponentKey key : certificate.getKeys()) {
            names.add(algorithmName(key.getAlgorithm()));
        }
        return "v" + version() + ": " + String.join(", ", names);
    }

    public boolean canEncrypt() {
        return !certificate.getEncryptionKeys().isEmpty();
    }

    /** True if messages to this key stay secret even against a quantum computer. */
    public boolean isQuantumSafe() {
        List<OpenPGPComponentKey> keys = certificate.getEncryptionKeys();
        for (OpenPGPComponentKey key : keys) {
            int algorithm = key.getAlgorithm();
            if (algorithm != PublicKeyAlgorithmTags.MLKEM768_X25519
                    && algorithm != PublicKeyAlgorithmTags.MLKEM1024_X448) {
                return false;
            }
        }
        return !keys.isEmpty();
    }

    /** True if the key has an SLH-DSA signing subkey, so the user can choose how to sign. */
    public boolean hasSlhDsa() {
        for (OpenPGPComponentKey key : certificate.getSigningKeys()) {
            if (isSlhDsa(key)) {
                return true;
            }
        }
        return false;
    }

    /** The signing subkeys to use for a choice; empty if the key cannot sign that way. */
    List<OpenPGPComponentKey> signingKeys(SignatureChoice choice) {
        OpenPGPComponentKey regular = null;
        OpenPGPComponentKey slhDsa = null;
        for (OpenPGPComponentKey key : certificate.getSigningKeys()) {
            if (isSlhDsa(key)) {
                slhDsa = newer(slhDsa, key);
            } else {
                regular = newer(regular, key);
            }
        }
        List<OpenPGPComponentKey> result = new ArrayList<>();
        if (choice != SignatureChoice.SLH_DSA && regular != null) {
            result.add(regular);
        }
        boolean onlySlhDsa = choice == SignatureChoice.DEFAULT && regular == null;
        if ((choice != SignatureChoice.DEFAULT || onlySlhDsa) && slhDsa != null) {
            result.add(slhDsa);
        }
        return choice == SignatureChoice.BOTH && result.size() < 2 ? new ArrayList<>() : result;
    }

    private static OpenPGPComponentKey newer(OpenPGPComponentKey a, OpenPGPComponentKey b) {
        return a != null && !b.getCreationTime().after(a.getCreationTime()) ? a : b;
    }

    boolean ownsPrivateKey(KeyIdentifier id) {
        return privateKey != null && privateKey.getSecretKey(id) != null;
    }

    private static boolean isSlhDsa(OpenPGPComponentKey key) {
        int algorithm = key.getAlgorithm();
        return algorithm == PublicKeyAlgorithmTags.SLHDSA_SHAKE_128s
                || algorithm == PublicKeyAlgorithmTags.SLHDSA_SHAKE_128f
                || algorithm == PublicKeyAlgorithmTags.SLHDSA_SHAKE_256s;
    }

    static String algorithmName(int id) {
        switch (id) {
            case PublicKeyAlgorithmTags.RSA_GENERAL:
            case PublicKeyAlgorithmTags.RSA_ENCRYPT:
            case PublicKeyAlgorithmTags.RSA_SIGN:
                return "RSA";
            case PublicKeyAlgorithmTags.DSA: return "DSA";
            case PublicKeyAlgorithmTags.ECDH: return "ECDH";
            case PublicKeyAlgorithmTags.ECDSA: return "ECDSA";
            case PublicKeyAlgorithmTags.EDDSA_LEGACY: return "EdDSA (legacy)";
            case PublicKeyAlgorithmTags.X25519: return "X25519";
            case PublicKeyAlgorithmTags.X448: return "X448";
            case PublicKeyAlgorithmTags.Ed25519: return "Ed25519";
            case PublicKeyAlgorithmTags.Ed448: return "Ed448";
            case PublicKeyAlgorithmTags.MLDSA65_Ed25519: return "ML-DSA-65+Ed25519";
            case PublicKeyAlgorithmTags.MLDSA87_Ed448: return "ML-DSA-87+Ed448";
            case PublicKeyAlgorithmTags.SLHDSA_SHAKE_128s: return "SLH-DSA-SHAKE-128s";
            case PublicKeyAlgorithmTags.SLHDSA_SHAKE_128f: return "SLH-DSA-SHAKE-128f";
            case PublicKeyAlgorithmTags.SLHDSA_SHAKE_256s: return "SLH-DSA-SHAKE-256s";
            case PublicKeyAlgorithmTags.MLKEM768_X25519: return "ML-KEM-768+X25519";
            case PublicKeyAlgorithmTags.MLKEM1024_X448: return "ML-KEM-1024+X448";
            default: return "algorithm " + id;
        }
    }

    @Override
    public String toString() {
        return userId();
    }
}
