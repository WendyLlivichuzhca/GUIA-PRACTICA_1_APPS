package com.hg.ejercicios.controller;


import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import com.hg.ejercicios.service.AesEncryptionService;
import com.hg.ejercicios.service.RsaEncryptionService;

@RestController
@RequestMapping("/api/crypto")
public class CryptoController {

    private final AesEncryptionService aesService;
    private final RsaEncryptionService rsaService;

    public CryptoController() throws Exception {
        this.aesService = new AesEncryptionService();
        this.rsaService = new RsaEncryptionService();
    }

    // AES
    @PostMapping("/aes/encrypt")
    public ResponseEntity<String> encryptAes(@RequestBody String input) throws Exception {
        return ResponseEntity.ok(aesService.encrypt(input));
    }

    @PostMapping("/aes/decrypt")
    public ResponseEntity<String> decryptAes(@RequestBody String input) throws Exception {
        return ResponseEntity.ok(aesService.decrypt(input));
    }

    // RSA
    @PostMapping("/rsa/encrypt")
    public ResponseEntity<String> encryptRsa(@RequestBody String input) throws Exception {
        return ResponseEntity.ok(rsaService.encrypt(input));
    }

    @PostMapping("/rsa/decrypt")
    public ResponseEntity<String> decryptRsa(@RequestBody String input) throws Exception {
        return ResponseEntity.ok(rsaService.decrypt(input));
    }

    @GetMapping("/rsa/public-key")
    public ResponseEntity<String> rsaPublicKey() {
        return ResponseEntity.ok(rsaService.getPublicKeyBase64());
    }
}
