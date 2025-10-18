package com.hg.ejercicios.service;


import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import java.security.SecureRandom;
import java.util.Base64;

public class AesEncryptionService {
    private static final String ALGO = "AES/GCM/NoPadding";
    private static final int AES_KEY_SIZE = 256; // 128 ó 256 (dependiendo del JDK)
    private static final int GCM_IV_LENGTH = 12; // 12 bytes recomendado
    private static final int GCM_TAG_LENGTH = 128; // bits

    private final SecretKey secretKey;
    private final SecureRandom secureRandom = new SecureRandom();

    public AesEncryptionService() throws Exception {
        KeyGenerator keyGen = KeyGenerator.getInstance("AES");
        keyGen.init(AES_KEY_SIZE);
        this.secretKey = keyGen.generateKey();
    }

    /**
     * Devuelve Base64( iv || ciphertext )
     */
    public String encrypt(String plainText) throws Exception {
        byte[] iv = new byte[GCM_IV_LENGTH];
        secureRandom.nextBytes(iv);

        Cipher cipher = Cipher.getInstance(ALGO);
        GCMParameterSpec spec = new GCMParameterSpec(GCM_TAG_LENGTH, iv);
        cipher.init(Cipher.ENCRYPT_MODE, secretKey, spec);

        byte[] cipherText = cipher.doFinal(plainText.getBytes("UTF-8"));

        byte[] ivAndCipher = new byte[iv.length + cipherText.length];
        System.arraycopy(iv, 0, ivAndCipher, 0, iv.length);
        System.arraycopy(cipherText, 0, ivAndCipher, iv.length, cipherText.length);

        return Base64.getEncoder().encodeToString(ivAndCipher);
    }

    /**
     * Espera Base64( iv || ciphertext )
     */
    public String decrypt(String base64IvAndCipherText) throws Exception {
        byte[] ivAndCipher = Base64.getDecoder().decode(base64IvAndCipherText);

        byte[] iv = new byte[GCM_IV_LENGTH];
        System.arraycopy(ivAndCipher, 0, iv, 0, iv.length);

        int cipherLen = ivAndCipher.length - iv.length;
        byte[] cipherText = new byte[cipherLen];
        System.arraycopy(ivAndCipher, iv.length, cipherText, 0, cipherLen);

        Cipher cipher = Cipher.getInstance(ALGO);
        GCMParameterSpec spec = new GCMParameterSpec(GCM_TAG_LENGTH, iv);
        cipher.init(Cipher.DECRYPT_MODE, secretKey, spec);

        byte[] plain = cipher.doFinal(cipherText);
        return new String(plain, "UTF-8");
    }

    // Método opcional para exportar la clave en Base64 (para fines didácticos)
    public String getBase64SecretKey() {
        return Base64.getEncoder().encodeToString(secretKey.getEncoded());
    }
}

