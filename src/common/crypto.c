/*
 * crypto.c — Cryptographic functions for DPAPI BOFs
 * Ported from SharpDPAPI/lib/Crypto.cs
 *
 * Uses Windows BCrypt API for all crypto operations.
 */
#include "crypto.h"
#include "helpers.h"
#include "interop.h"

/* ---- Internal: BCrypt hash helper ---- */
static BOOL bcrypt_hash(const wchar_t* alg_id, const BYTE* data, ULONG data_len,
                        const BYTE* secret, ULONG secret_len,
                        BYTE* out_hash, ULONG hash_len, BOOL is_hmac) {
    BCRYPT_ALG_HANDLE hAlg = NULL;
    BCRYPT_HASH_HANDLE hHash = NULL;
    NTSTATUS status;
    BOOL result = FALSE;
    ULONG flags = is_hmac ? BCRYPT_ALG_HANDLE_HMAC_FLAG : 0;

#ifdef BOF
    status = BCRYPT$BCryptOpenAlgorithmProvider(&hAlg, alg_id, NULL, flags);
    if (status != 0) goto cleanup;

    status = BCRYPT$BCryptCreateHash(hAlg, &hHash, NULL, 0,
                                     (PUCHAR)secret, secret_len, 0);
    if (status != 0) goto cleanup;

    status = BCRYPT$BCryptHashData(hHash, (PUCHAR)data, data_len, 0);
    if (status != 0) goto cleanup;

    status = BCRYPT$BCryptFinishHash(hHash, out_hash, hash_len, 0);
    result = (status == 0);

cleanup:
    if (hHash) BCRYPT$BCryptDestroyHash(hHash);
    if (hAlg) BCRYPT$BCryptCloseAlgorithmProvider(hAlg, 0);
#else
    status = BCryptOpenAlgorithmProvider(&hAlg, alg_id, NULL, flags);
    if (status != 0) goto cleanup;

    status = BCryptCreateHash(hAlg, &hHash, NULL, 0,
                              (PUCHAR)secret, secret_len, 0);
    if (status != 0) goto cleanup;

    status = BCryptHashData(hHash, (PUCHAR)data, data_len, 0);
    if (status != 0) goto cleanup;

    status = BCryptFinishHash(hHash, out_hash, hash_len, 0);
    result = (status == 0);

cleanup:
    if (hHash) BCryptDestroyHash(hHash);
    if (hAlg) BCryptCloseAlgorithmProvider(hAlg, 0);
#endif

    return result;
}

/* ---- HMAC-SHA512 ---- */
BOOL hmac_sha512(const BYTE* key, int key_len,
                 const BYTE* data, int data_len, BYTE* out_hash) {
    return bcrypt_hash(BCRYPT_SHA512_ALGORITHM, data, data_len,
                       key, key_len, out_hash, 64, TRUE);
}

/* ---- HMAC-SHA256 ---- */
BOOL hmac_sha256(const BYTE* key, int key_len,
                 const BYTE* data, int data_len, BYTE* out_hash) {
    return bcrypt_hash(BCRYPT_SHA256_ALGORITHM, data, data_len,
                       key, key_len, out_hash, 32, TRUE);
}

/* ---- HMAC-SHA1 ---- */
BOOL hmac_sha1(const BYTE* key, int key_len,
               const BYTE* data, int data_len, BYTE* out_hash) {
    return bcrypt_hash(BCRYPT_SHA1_ALGORITHM, data, data_len,
                       key, key_len, out_hash, 20, TRUE);
}

/* ---- SHA1 ---- */
BOOL sha1_hash(const BYTE* data, int data_len, BYTE* out_hash) {
    return bcrypt_hash(BCRYPT_SHA1_ALGORITHM, data, data_len,
                       NULL, 0, out_hash, 20, FALSE);
}

/* ---- SHA256 ---- */
BOOL sha256_hash(const BYTE* data, int data_len, BYTE* out_hash) {
    return bcrypt_hash(BCRYPT_SHA256_ALGORITHM, data, data_len,
                       NULL, 0, out_hash, 32, FALSE);
}

/* ---- SHA512 ---- */
BOOL sha512_hash(const BYTE* data, int data_len, BYTE* out_hash) {
    return bcrypt_hash(BCRYPT_SHA512_ALGORITHM, data, data_len,
                       NULL, 0, out_hash, 64, FALSE);
}

/* ---- MD4 (for NTLM hash) ---- */
BOOL md4_hash(const BYTE* data, int data_len, BYTE* out_hash) {
    return bcrypt_hash(BCRYPT_MD4_ALGORITHM, data, data_len,
                       NULL, 0, out_hash, 16, FALSE);
}

/* ---- Internal: BCrypt symmetric decrypt ---- */
static BOOL bcrypt_sym_decrypt(const wchar_t* alg_id, const wchar_t* chain_mode,
                               const BYTE* key, int key_len,
                               const BYTE* iv, int iv_len,
                               const BYTE* data, int data_len,
                               BYTE** decrypted, int* dec_len) {
    BCRYPT_ALG_HANDLE hAlg = NULL;
    BCRYPT_KEY_HANDLE hKey = NULL;
    NTSTATUS status;
    BOOL result = FALSE;
    BYTE* iv_copy = NULL;

#ifdef BOF
    status = BCRYPT$BCryptOpenAlgorithmProvider(&hAlg, alg_id, NULL, 0);
    if (status != 0) goto cleanup;

    if (chain_mode) {
        status = BCRYPT$BCryptSetProperty(hAlg, BCRYPT_CHAINING_MODE,
                                          (PUCHAR)chain_mode,
                                          (wcslen(chain_mode) + 1) * sizeof(wchar_t), 0);
        if (status != 0) goto cleanup;
    }

    status = BCRYPT$BCryptGenerateSymmetricKey(hAlg, &hKey, NULL, 0,
                                               (PUCHAR)key, key_len, 0);
    if (status != 0) goto cleanup;

    /* IV must be a writable copy — BCrypt modifies it */
    if (iv && iv_len > 0) {
        iv_copy = (BYTE*)intAlloc(iv_len);
        if (!iv_copy) goto cleanup;
        memcpy(iv_copy, iv, iv_len);
    }

    /* Get output size */
    ULONG out_size = 0;
    status = BCRYPT$BCryptDecrypt(hKey, (PUCHAR)data, data_len, NULL,
                                  iv_copy, iv_len, NULL, 0, &out_size, 0);
    if (status != 0) goto cleanup;

    *decrypted = (BYTE*)intAlloc(out_size);
    if (!*decrypted) goto cleanup;

    /* Reset IV copy */
    if (iv_copy && iv) memcpy(iv_copy, iv, iv_len);

    ULONG actual_size = 0;
    status = BCRYPT$BCryptDecrypt(hKey, (PUCHAR)data, data_len, NULL,
                                  iv_copy, iv_len, *decrypted, out_size,
                                  &actual_size, 0);
    if (status != 0) {
        intFree(*decrypted);
        *decrypted = NULL;
        goto cleanup;
    }

    *dec_len = (int)actual_size;
    result = TRUE;

cleanup:
    if (hKey) BCRYPT$BCryptDestroyKey(hKey);
    if (hAlg) BCRYPT$BCryptCloseAlgorithmProvider(hAlg, 0);
    if (iv_copy) intFree(iv_copy);
#else
    status = BCryptOpenAlgorithmProvider(&hAlg, alg_id, NULL, 0);
    if (status != 0) goto cleanup;

    if (chain_mode) {
        status = BCryptSetProperty(hAlg, BCRYPT_CHAINING_MODE,
                                   (PUCHAR)chain_mode,
                                   (wcslen(chain_mode) + 1) * sizeof(wchar_t), 0);
        if (status != 0) goto cleanup;
    }

    status = BCryptGenerateSymmetricKey(hAlg, &hKey, NULL, 0,
                                        (PUCHAR)key, key_len, 0);
    if (status != 0) goto cleanup;

    if (iv && iv_len > 0) {
        iv_copy = (BYTE*)intAlloc(iv_len);
        if (!iv_copy) goto cleanup;
        memcpy(iv_copy, iv, iv_len);
    }

    ULONG out_size = 0;
    status = BCryptDecrypt(hKey, (PUCHAR)data, data_len, NULL,
                           iv_copy, iv_len, NULL, 0, &out_size, 0);
    if (status != 0) goto cleanup;

    *decrypted = (BYTE*)intAlloc(out_size);
    if (!*decrypted) goto cleanup;

    if (iv_copy && iv) memcpy(iv_copy, iv, iv_len);

    ULONG actual_size = 0;
    status = BCryptDecrypt(hKey, (PUCHAR)data, data_len, NULL,
                           iv_copy, iv_len, *decrypted, out_size,
                           &actual_size, 0);
    if (status != 0) {
        intFree(*decrypted);
        *decrypted = NULL;
        goto cleanup;
    }

    *dec_len = (int)actual_size;
    result = TRUE;

cleanup:
    if (hKey) BCryptDestroyKey(hKey);
    if (hAlg) BCryptCloseAlgorithmProvider(hAlg, 0);
    if (iv_copy) intFree(iv_copy);
#endif

    return result;
}

/* ---- AES Decrypt (CBC mode) ---- */
BOOL aes_decrypt(const BYTE* key, int key_len,
                 const BYTE* iv, int iv_len,
                 const BYTE* data, int data_len,
                 BYTE** decrypted, int* dec_len) {
    return bcrypt_sym_decrypt(BCRYPT_AES_ALGORITHM, BCRYPT_CHAIN_MODE_CBC,
                              key, key_len, iv, iv_len,
                              data, data_len, decrypted, dec_len);
}

/* ---- Triple DES Decrypt (CBC mode) ---- */
BOOL triple_des_decrypt(const BYTE* key, int key_len,
                        const BYTE* iv, int iv_len,
                        const BYTE* data, int data_len,
                        BYTE** decrypted, int* dec_len) {
    return bcrypt_sym_decrypt(BCRYPT_3DES_ALGORITHM, BCRYPT_CHAIN_MODE_CBC,
                              key, key_len, iv, iv_len,
                              data, data_len, decrypted, dec_len);
}

/* ---- PBKDF2 ---- */
BOOL pbkdf2_hmac_sha1(const BYTE* password, int pw_len,
                      const BYTE* salt, int salt_len,
                      int iterations,
                      BYTE* out_key, int key_len) {
    BCRYPT_ALG_HANDLE hAlg = NULL;
    NTSTATUS status;
    BOOL result = FALSE;

#ifdef BOF
    status = BCRYPT$BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_SHA1_ALGORITHM,
                                                NULL, BCRYPT_ALG_HANDLE_HMAC_FLAG);
    if (status != 0) return FALSE;

    status = BCRYPT$BCryptDeriveKeyPBKDF2(hAlg,
                                           (PUCHAR)password, pw_len,
                                           (PUCHAR)salt, salt_len,
                                           (ULONGLONG)iterations,
                                           out_key, key_len, 0);
    result = (status == 0);
    BCRYPT$BCryptCloseAlgorithmProvider(hAlg, 0);
#else
    status = BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_SHA1_ALGORITHM,
                                        NULL, BCRYPT_ALG_HANDLE_HMAC_FLAG);
    if (status != 0) return FALSE;

    status = BCryptDeriveKeyPBKDF2(hAlg,
                                   (PUCHAR)password, pw_len,
                                   (PUCHAR)salt, salt_len,
                                   (ULONGLONG)iterations,
                                   out_key, key_len, 0);
    result = (status == 0);
    BCryptCloseAlgorithmProvider(hAlg, 0);
#endif

    return result;
}

BOOL pbkdf2_hmac_sha256(const BYTE* password, int pw_len,
                        const BYTE* salt, int salt_len,
                        int iterations,
                        BYTE* out_key, int key_len) {
    BCRYPT_ALG_HANDLE hAlg = NULL;
    NTSTATUS status;
    BOOL result = FALSE;

#ifdef BOF
    status = BCRYPT$BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_SHA256_ALGORITHM,
                                                NULL, BCRYPT_ALG_HANDLE_HMAC_FLAG);
    if (status != 0) return FALSE;

    status = BCRYPT$BCryptDeriveKeyPBKDF2(hAlg,
                                           (PUCHAR)password, pw_len,
                                           (PUCHAR)salt, salt_len,
                                           (ULONGLONG)iterations,
                                           out_key, key_len, 0);
    result = (status == 0);
    BCRYPT$BCryptCloseAlgorithmProvider(hAlg, 0);
#else
    status = BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_SHA256_ALGORITHM,
                                        NULL, BCRYPT_ALG_HANDLE_HMAC_FLAG);
    if (status != 0) return FALSE;

    status = BCryptDeriveKeyPBKDF2(hAlg,
                                   (PUCHAR)password, pw_len,
                                   (PUCHAR)salt, salt_len,
                                   (ULONGLONG)iterations,
                                   out_key, key_len, 0);
    result = (status == 0);
    BCryptCloseAlgorithmProvider(hAlg, 0);
#endif

    return result;
}

BOOL pbkdf2_hmac_sha512(const BYTE* password, int pw_len,
                        const BYTE* salt, int salt_len,
                        int iterations,
                        BYTE* out_key, int key_len) {
    BCRYPT_ALG_HANDLE hAlg = NULL;
    NTSTATUS status;
    BOOL result = FALSE;

#ifdef BOF
    status = BCRYPT$BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_SHA512_ALGORITHM,
                                                NULL, BCRYPT_ALG_HANDLE_HMAC_FLAG);
    if (status != 0) return FALSE;

    status = BCRYPT$BCryptDeriveKeyPBKDF2(hAlg,
                                           (PUCHAR)password, pw_len,
                                           (PUCHAR)salt, salt_len,
                                           (ULONGLONG)iterations,
                                           out_key, key_len, 0);
    result = (status == 0);
    BCRYPT$BCryptCloseAlgorithmProvider(hAlg, 0);
#else
    status = BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_SHA512_ALGORITHM,
                                        NULL, BCRYPT_ALG_HANDLE_HMAC_FLAG);
    if (status != 0) return FALSE;

    status = BCryptDeriveKeyPBKDF2(hAlg,
                                   (PUCHAR)password, pw_len,
                                   (PUCHAR)salt, salt_len,
                                   (ULONGLONG)iterations,
                                   out_key, key_len, 0);
    result = (status == 0);
    BCryptCloseAlgorithmProvider(hAlg, 0);
#endif

    return result;
}

/* ---- Kerberos password hash (via CDLocateCSystem) ---- */
BOOL kerberos_password_hash(DWORD etype, const wchar_t* password,
                            const wchar_t* salt, BYTE* out_key, int* key_len) {
    KERB_ECRYPT* pCSystem = NULL;
    int status;

#ifdef BOF
    status = CRYPTDLL$CDLocateCSystem(etype, (void**)&pCSystem);
#else
    /* CDLocateCSystem is loaded from cryptdll.dll */
    HMODULE hMod = LoadLibraryA("cryptdll.dll");
    if (!hMod) return FALSE;
    typedef int (WINAPI *CDLocateCSystem_t)(DWORD, void**);
    CDLocateCSystem_t pCDLocate = (CDLocateCSystem_t)GetProcAddress(hMod, "CDLocateCSystem");
    if (!pCDLocate) { FreeLibrary(hMod); return FALSE; }
    status = pCDLocate(etype, (void**)&pCSystem);
#endif

    if (status != 0 || !pCSystem) return FALSE;

    UNICODE_STRING uPassword, uSalt;
    uPassword.Buffer = (PWSTR)password;
    uPassword.Length = (USHORT)(wcslen(password) * sizeof(wchar_t));
    uPassword.MaximumLength = uPassword.Length + sizeof(wchar_t);

    uSalt.Buffer = (PWSTR)salt;
    uSalt.Length = salt ? (USHORT)(wcslen(salt) * sizeof(wchar_t)) : 0;
    uSalt.MaximumLength = uSalt.Length + sizeof(wchar_t);

    *key_len = pCSystem->KeySize;
    KERB_ECRYPT_HashPassword pHashPassword =
        (KERB_ECRYPT_HashPassword)pCSystem->HashPassword;

    status = pHashPassword(&uPassword, &uSalt, 4096, out_key);

    return (status == 0);
}

/* ---- DPAPI blob decrypt ----
 * Matches SharpDPAPI Crypto.DeriveKey() + Crypto.DecryptBlob():
 * session key derived from the masterkey SHA1 and the blob salt,
 * then CBC decryption with an all-zero IV */
BOOL decrypt_blob(const BYTE* encrypted, int enc_len,
                  const BYTE* key, int key_len,
                  DWORD alg_crypt, DWORD alg_hash,
                  const BYTE* salt, int salt_len,
                  BYTE** decrypted, int* dec_len) {
    if (!encrypted || enc_len <= 0 || !key || !salt || salt_len <= 0 ||
        !decrypted || !dec_len)
        return FALSE;

    if (alg_hash == CALG_HMAC) alg_hash = CALG_SHA1;

    /* Derive the session key */
    BYTE session[64];

    if (alg_hash == CALG_SHA_512) {
        /* sessionKey = HMAC-SHA512(masterkey_sha1, salt) */
        if (!hmac_sha512(key, key_len, salt, salt_len, session))
            return FALSE;
    } else if (alg_hash == CALG_SHA1) {
        BYTE ipad[64], opad[64];
        memset(ipad, 0x36, 64);
        memset(opad, 0x5C, 64);
        for (int i = 0; i < key_len && i < 64; i++) {
            ipad[i] ^= key[i];
            opad[i] ^= key[i];
        }

        /* round1 = SHA1(ipad || salt) */
        BYTE* buf = (BYTE*)intAlloc(64 + salt_len);
        if (!buf) return FALSE;
        memcpy(buf, ipad, 64);
        memcpy(buf + 64, salt, salt_len);
        BYTE sha1_i[20];
        BOOL ok = sha1_hash(buf, 64 + salt_len, sha1_i);
        intFree(buf);
        if (!ok) return FALSE;

        /* round2 = SHA1(opad || round1) */
        BYTE bufO[84];
        memcpy(bufO, opad, 64);
        memcpy(bufO + 64, sha1_i, 20);
        BYTE sha1_o[20];
        if (!sha1_hash(bufO, sizeof(bufO), sha1_o)) return FALSE;

        /* DeriveKeyRaw: SHA1(ipad ^ round2) || SHA1(opad ^ round2) */
        memset(ipad, 0x36, 64);
        memset(opad, 0x5C, 64);
        for (int i = 0; i < 20; i++) {
            ipad[i] ^= sha1_o[i];
            opad[i] ^= sha1_o[i];
        }
        if (!sha1_hash(ipad, 64, session)) return FALSE;
        if (!sha1_hash(opad, 64, session + 20)) return FALSE;
    } else {
        return FALSE;
    }

    /* CBC with all-zero IV; key = first N bytes of the session key */
    BYTE zero_iv[16];
    memset(zero_iv, 0, sizeof(zero_iv));

    switch (alg_crypt) {
        case CALG_3DES:
        case CALG_3DES_112:
            return triple_des_decrypt(session, 24, zero_iv, 8,
                                      encrypted, enc_len, decrypted, dec_len);
        case CALG_AES_256:
            return aes_decrypt(session, 32, zero_iv, 16,
                               encrypted, enc_len, decrypted, dec_len);
        case CALG_AES_192:
            return aes_decrypt(session, 24, zero_iv, 16,
                               encrypted, enc_len, decrypted, dec_len);
        case CALG_AES_128:
            return aes_decrypt(session, 16, zero_iv, 16,
                               encrypted, enc_len, decrypted, dec_len);
        default:
            return FALSE;
    }
}

/* ---- LSA AES Decrypt ----
 * Used for LSA secret decryption (Windows 10+)
 * Matches SharpDPAPI Crypto.LSAAESDecrypt() */
BOOL lsa_aes_decrypt(const BYTE* key, int key_len,
                     const BYTE* data, int data_len,
                     BYTE** decrypted, int* dec_len) {
    /* ECB mode for LSA AES */
    BCRYPT_ALG_HANDLE hAlg = NULL;
    BCRYPT_KEY_HANDLE hKey = NULL;
    NTSTATUS status;
    BOOL result = FALSE;

#ifdef BOF
    status = BCRYPT$BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_AES_ALGORITHM, NULL, 0);
    if (status != 0) return FALSE;

    status = BCRYPT$BCryptSetProperty(hAlg, BCRYPT_CHAINING_MODE,
                                      (PUCHAR)BCRYPT_CHAIN_MODE_ECB,
                                      sizeof(BCRYPT_CHAIN_MODE_ECB), 0);
    if (status != 0) goto cleanup;

    status = BCRYPT$BCryptGenerateSymmetricKey(hAlg, &hKey, NULL, 0,
                                               (PUCHAR)key, key_len, 0);
    if (status != 0) goto cleanup;

    *decrypted = (BYTE*)intAlloc(data_len);
    if (!*decrypted) goto cleanup;

    ULONG actual_size = 0;
    status = BCRYPT$BCryptDecrypt(hKey, (PUCHAR)data, data_len, NULL,
                                  NULL, 0, *decrypted, data_len,
                                  &actual_size, 0);
    if (status != 0) {
        intFree(*decrypted);
        *decrypted = NULL;
        goto cleanup;
    }

    *dec_len = (int)actual_size;
    result = TRUE;

cleanup:
    if (hKey) BCRYPT$BCryptDestroyKey(hKey);
    if (hAlg) BCRYPT$BCryptCloseAlgorithmProvider(hAlg, 0);
#else
    status = BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_AES_ALGORITHM, NULL, 0);
    if (status != 0) return FALSE;

    status = BCryptSetProperty(hAlg, BCRYPT_CHAINING_MODE,
                               (PUCHAR)BCRYPT_CHAIN_MODE_ECB,
                               sizeof(BCRYPT_CHAIN_MODE_ECB), 0);
    if (status != 0) goto cleanup;

    status = BCryptGenerateSymmetricKey(hAlg, &hKey, NULL, 0,
                                        (PUCHAR)key, key_len, 0);
    if (status != 0) goto cleanup;

    *decrypted = (BYTE*)intAlloc(data_len);
    if (!*decrypted) goto cleanup;

    ULONG actual_size = 0;
    status = BCryptDecrypt(hKey, (PUCHAR)data, data_len, NULL,
                           NULL, 0, *decrypted, data_len,
                           &actual_size, 0);
    if (status != 0) {
        intFree(*decrypted);
        *decrypted = NULL;
        goto cleanup;
    }

    *dec_len = (int)actual_size;
    result = TRUE;

cleanup:
    if (hKey) BCryptDestroyKey(hKey);
    if (hAlg) BCryptCloseAlgorithmProvider(hAlg, 0);
#endif

    return result;
}

/* ---- LSA SHA256 hash (for boot key derivation) ---- */
BOOL lsa_sha256_hash(const BYTE* key, int key_len,
                     const BYTE* data, int data_len,
                     BYTE* out_hash) {
    /* This is actually an HMAC-SHA256 in the LSA context */
    return hmac_sha256(key, key_len, data, data_len, out_hash);
}

/* ---- RSA Decrypt (stub — uses NCrypt) ---- */
BOOL rsa_decrypt(const BYTE* private_key, int pk_len,
                 const BYTE* encrypted, int enc_len,
                 BYTE** decrypted, int* dec_len) {
    /* TODO: Implement using NCrypt API */
    /* This requires importing the private key blob and using NCrypt to decrypt */
    return FALSE;
}

/* ---- Export private key from CAPI blob to PKCS#8 (stub) ---- */
BOOL export_private_key(const BYTE* capi_blob, int blob_len,
                        BYTE** pkcs8, int* pkcs8_len) {
    /* TODO: Implement CAPI -> PKCS#8 conversion using NCrypt */
    /* NCryptImportKey with LEGACY_RSAPRIVATE_BLOB, then NCryptExportKey with PKCS8 */
    return FALSE;
}

/* ---- AES-GCM Decrypt (for Chrome v80+ cookies/passwords) ---- */
BOOL aes_gcm_decrypt(const BYTE* key, int key_len,
                     const BYTE* nonce, int nonce_len,
                     const BYTE* data, int data_len,
                     const BYTE* tag, int tag_len,
                     BYTE** decrypted, int* dec_len) {
    BCRYPT_ALG_HANDLE hAlg = NULL;
    BCRYPT_KEY_HANDLE hKey = NULL;
    NTSTATUS status;
    BOOL result = FALSE;

    /* Build auth info struct */
    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO authInfo;
    BCRYPT_INIT_AUTH_MODE_INFO(authInfo);
    authInfo.pbNonce = (PUCHAR)nonce;
    authInfo.cbNonce = nonce_len;
    authInfo.pbTag = (PUCHAR)tag;
    authInfo.cbTag = tag_len;

#ifdef BOF
    status = BCRYPT$BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_AES_ALGORITHM, NULL, 0);
    if (status != 0) return FALSE;

    status = BCRYPT$BCryptSetProperty(hAlg, BCRYPT_CHAINING_MODE,
                                      (PUCHAR)BCRYPT_CHAIN_MODE_GCM,
                                      sizeof(BCRYPT_CHAIN_MODE_GCM), 0);
    if (status != 0) goto cleanup;

    status = BCRYPT$BCryptGenerateSymmetricKey(hAlg, &hKey, NULL, 0,
                                               (PUCHAR)key, key_len, 0);
    if (status != 0) goto cleanup;

    *decrypted = (BYTE*)intAlloc(data_len);
    if (!*decrypted) goto cleanup;

    ULONG actual_size = 0;
    status = BCRYPT$BCryptDecrypt(hKey, (PUCHAR)data, data_len,
                                  &authInfo, NULL, 0,
                                  *decrypted, data_len, &actual_size, 0);
    if (status != 0) {
        intFree(*decrypted);
        *decrypted = NULL;
        goto cleanup;
    }

    *dec_len = (int)actual_size;
    result = TRUE;

cleanup:
    if (hKey) BCRYPT$BCryptDestroyKey(hKey);
    if (hAlg) BCRYPT$BCryptCloseAlgorithmProvider(hAlg, 0);
#else
    status = BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_AES_ALGORITHM, NULL, 0);
    if (status != 0) return FALSE;

    status = BCryptSetProperty(hAlg, BCRYPT_CHAINING_MODE,
                               (PUCHAR)BCRYPT_CHAIN_MODE_GCM,
                               sizeof(BCRYPT_CHAIN_MODE_GCM), 0);
    if (status != 0) goto cleanup;

    status = BCryptGenerateSymmetricKey(hAlg, &hKey, NULL, 0,
                                        (PUCHAR)key, key_len, 0);
    if (status != 0) goto cleanup;

    *decrypted = (BYTE*)intAlloc(data_len);
    if (!*decrypted) goto cleanup;

    ULONG actual_size = 0;
    status = BCryptDecrypt(hKey, (PUCHAR)data, data_len,
                           &authInfo, NULL, 0,
                           *decrypted, data_len, &actual_size, 0);
    if (status != 0) {
        intFree(*decrypted);
        *decrypted = NULL;
        goto cleanup;
    }

    *dec_len = (int)actual_size;
    result = TRUE;

cleanup:
    if (hKey) BCryptDestroyKey(hKey);
    if (hAlg) BCryptCloseAlgorithmProvider(hAlg, 0);
#endif

    return result;
}
