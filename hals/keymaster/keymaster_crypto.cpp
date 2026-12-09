/*
 * OpenSSL / BoringSSL key and signature format conversion helpers.
 *
 * Corresponds to:
 *   FUN_00106fdc -> convert_pkcs8_blob_to_evp()
 *   FUN_00107100 -> pkcs8_to_internal()
 *   FUN_001074cc -> internal_to_x509()
 *   FUN_00107a3c -> ecsig_to_internal()
 *   FUN_00107bac -> internal_to_ecsig()
 *
 * Updated from Android 7.0 (API 24) direct struct member accesses
 * (rsa->n, rsa->e, pkey->type, sig->r, sig->s) to opaque BoringSSL/OpenSSL
 * accessors (RSA_set0_key, EVP_PKEY_id, ECDSA_SIG_get0, ECDSA_SIG_set0).
 */

#include "keymaster_qti.h"

#include <stdlib.h>
#include <string.h>

#include <android/log.h>
#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/ecdsa.h>
#include <openssl/evp.h>
#include <openssl/nid.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>

#define KM_LOGE(...) __android_log_print(ANDROID_LOG_ERROR, QTI_KM_LOG_TAG, __VA_ARGS__)

namespace {

int ec_curve_nid_for_byte_len(size_t byte_len) {
    switch (byte_len) {
        case 28: /* 224 bits */
            return NID_secp224r1;
        case 32: /* 256 bits */
            return NID_X9_62_prime256v1;
        case 48: /* 384 bits */
            return NID_secp384r1;
        case 66: /* 521 bits (ceil(521/8) = 66) */
            return NID_secp521r1;
        default:
            return NID_undef;
    }
}

uint32_t ec_curve_bits_for_byte_len(size_t byte_len) {
    switch (byte_len) {
        case 28:
            return 224;
        case 32:
            return 256;
        case 48:
            return 384;
        case 66:
            return 521;
        default:
            return 0;
    }
}

int write_bn_big_endian_padded(const BIGNUM* bn, uint8_t* out, size_t out_len) {
    size_t nbytes = static_cast<size_t>(BN_num_bytes(bn));
    if (nbytes > out_len) {
        return 0;
    }
    memset(out, 0, out_len);
    BN_bn2bin(bn, out + (out_len - nbytes));
    return 1;
}

/* FUN_00106fdc */
keymaster_error_t convert_pkcs8_blob_to_evp(const uint8_t* key_data,
                                            size_t key_data_len,
                                            uint32_t expected_alg,
                                            EVP_PKEY** out_pkey) {
    if (key_data == nullptr || key_data_len == 0) {
        return KM_ERROR_INVALID_KEY_BLOB;
    }

    const uint8_t* p = key_data;
    PKCS8_PRIV_KEY_INFO* p8 = d2i_PKCS8_PRIV_KEY_INFO(
        nullptr, &p, static_cast<long>(key_data_len));
    if (p8 == nullptr) {
        return KM_ERROR_INVALID_KEY_BLOB;
    }

    EVP_PKEY* pkey = EVP_PKCS82PKEY(p8);
    if (*out_pkey != pkey) {
        EVP_PKEY_free(*out_pkey);
        *out_pkey = pkey;
    }

    keymaster_error_t ret = KM_ERROR_INVALID_KEY_BLOB;
    if (pkey != nullptr) {
        int actual_type = EVP_PKEY_type(EVP_PKEY_id(pkey));
        int expected_type = -1;
        if (expected_alg == KM_ALGORITHM_RSA) {
            expected_type = EVP_PKEY_RSA; /* NID_rsaEncryption = 6 */
        } else if (expected_alg == KM_ALGORITHM_EC) {
            expected_type = EVP_PKEY_EC;  /* NID_X9_62_id_ecPublicKey = 408 */
        }

        if (actual_type != expected_type) {
            KM_LOGE("EVP key algorithm was %d, not the expected %d",
                    actual_type, expected_type);
        } else {
            ret = KM_ERROR_OK;
        }
    }

    PKCS8_PRIV_KEY_INFO_free(p8);
    return ret;
}

}  // namespace

/* FUN_00107100 */
keymaster_error_t pkcs8_to_internal(uint32_t algorithm,
                                    const keymaster_blob_t* key_data,
                                    km_internal_ec_priv_t* out) {
    EVP_PKEY* pkey = nullptr;
    BIGNUM* x = BN_new();
    BIGNUM* y = BN_new();
    EC_KEY* ec_key = nullptr;
    EC_GROUP* group = nullptr;
    uint8_t* priv_buf = nullptr;
    uint8_t* pub_x_buf = nullptr;
    uint8_t* pub_y_buf = nullptr;
    keymaster_error_t ret = KM_ERROR_UNEXPECTED_NULL_POINTER;

    if (key_data == nullptr || key_data->data == nullptr ||
        out == nullptr || key_data->data_length == 0) {
        goto cleanup;
    }

    if (x == nullptr || y == nullptr) {
        ret = KM_ERROR_MEMORY_ALLOCATION_FAILED;
        goto cleanup;
    }

    ret = convert_pkcs8_blob_to_evp(key_data->data, key_data->data_length, algorithm, &pkey);
    if (ret != KM_ERROR_OK) {
        KM_LOGE("convert_pkcs8_blob_to_evp failed with ret:%d", ret);
        KM_LOGE("import_alg:%u", algorithm);
        KM_LOGE("key_data->data_length:%zu", key_data->data_length);
        ret = KM_ERROR_INVALID_KEY_BLOB;
        goto cleanup;
    }

    ec_key = EVP_PKEY_get1_EC_KEY(pkey);
    if (ec_key == nullptr) {
        KM_LOGE("pEcKey get failed");
        ret = KM_ERROR_INVALID_KEY_BLOB;
        goto cleanup;
    }

    {
        const BIGNUM* priv_bn = EC_KEY_get0_private_key(ec_key);
        if (priv_bn == nullptr) {
            ret = KM_ERROR_INVALID_KEY_BLOB;
            goto cleanup;
        }

        size_t key_len = static_cast<size_t>(BN_num_bytes(priv_bn));
#ifndef QTI_PRESERVE_ORIG_BUGS
        /* Use the curve field size if the private scalar has leading zero bytes. */
        const EC_GROUP* key_group = EC_KEY_get0_group(ec_key);
        if (key_group != nullptr) {
            int degree = EC_GROUP_get_degree(key_group);
            if (degree > 0) {
                size_t curve_bytes = static_cast<size_t>((degree + 7) / 8);
                if (curve_bytes >= key_len &&
                    ec_curve_nid_for_byte_len(curve_bytes) != NID_undef) {
                    key_len = curve_bytes;
                }
            }
        }
#endif

        priv_buf = static_cast<uint8_t*>(malloc(key_len));
        if (priv_buf == nullptr) {
            KM_LOGE("Could not allocate memory for public key data");
            ret = KM_ERROR_KEY_EXPORT_OPTIONS_INVALID;
            goto cleanup;
        }
#ifdef QTI_PRESERVE_ORIG_BUGS
        BN_bn2bin(priv_bn, priv_buf);
#else
        if (!write_bn_big_endian_padded(priv_bn, priv_buf, key_len)) {
            ret = KM_ERROR_INVALID_KEY_BLOB;
            goto cleanup;
        }
#endif

        const EC_POINT* pub_pt = EC_KEY_get0_public_key(ec_key);
        if (pub_pt == nullptr) {
            KM_LOGE("pEcPubKey get failed");
            ret = KM_ERROR_INVALID_KEY_BLOB;
            goto cleanup;
        }

        int nid = ec_curve_nid_for_byte_len(key_len);
        if (nid != NID_undef) {
            group = EC_GROUP_new_by_curve_name(nid);
        }
        if (group == nullptr) {
            KM_LOGE("group get failed");
            KM_LOGE("Key size: %zu", key_len * 8);
            ret = KM_ERROR_INVALID_KEY_BLOB;
            goto cleanup;
        }

        if (EC_POINT_get_affine_coordinates_GFp(group, pub_pt, x, y, nullptr) == 0) {
            KM_LOGE("EC_POINT_get_affine_coordinates_GFp failed");
            ret = KM_ERROR_INVALID_KEY_BLOB;
            goto cleanup;
        }

        pub_x_buf = static_cast<uint8_t*>(malloc(key_len));
        if (pub_x_buf == nullptr) {
            KM_LOGE("Could not allocate memory for public key data");
            ret = KM_ERROR_KEY_EXPORT_OPTIONS_INVALID;
            goto cleanup;
        }
#ifdef QTI_PRESERVE_ORIG_BUGS
        BN_bn2bin(x, pub_x_buf);
#else
        if (!write_bn_big_endian_padded(x, pub_x_buf, key_len)) {
            ret = KM_ERROR_INVALID_KEY_BLOB;
            goto cleanup;
        }
#endif

        pub_y_buf = static_cast<uint8_t*>(malloc(key_len));
        if (pub_y_buf == nullptr) {
            KM_LOGE("Could not allocate memory for public key data");
            ret = KM_ERROR_KEY_EXPORT_OPTIONS_INVALID;
            goto cleanup;
        }
#ifdef QTI_PRESERVE_ORIG_BUGS
        BN_bn2bin(y, pub_y_buf);
#else
        if (!write_bn_big_endian_padded(y, pub_y_buf, key_len)) {
            ret = KM_ERROR_INVALID_KEY_BLOB;
            goto cleanup;
        }
#endif

        out->priv_key = priv_buf;
        out->priv_key_len = key_len;
        out->pub_x = pub_x_buf;
        out->pub_x_len = key_len;
        out->pub_y = pub_y_buf;
        out->pub_y_len = key_len;
        out->key_size_bits = ec_curve_bits_for_byte_len(key_len);

        priv_buf = nullptr;
        pub_x_buf = nullptr;
        pub_y_buf = nullptr;
        ret = KM_ERROR_OK;
    }

cleanup:
    free(pub_y_buf);
    free(pub_x_buf);
    free(priv_buf);
    if (group != nullptr) {
        EC_GROUP_free(group);
    }
    if (ec_key != nullptr) {
        EC_KEY_free(ec_key);
    }
    if (y != nullptr) {
        BN_free(y);
    }
    if (x != nullptr) {
        BN_free(x);
    }
    if (pkey != nullptr) {
        EVP_PKEY_free(pkey);
    }
    return ret;
}

/* FUN_001074cc */
keymaster_error_t internal_to_x509(const km_internal_pub_key_t* pub_key,
                                   keymaster_blob_t* export_data) {
    BIGNUM* bn_x = BN_new();
    BIGNUM* bn_y = BN_new();
    keymaster_error_t ret = KM_ERROR_UNEXPECTED_NULL_POINTER;

    if (pub_key == nullptr || export_data == nullptr) {
        goto cleanup;
    }

    if (pub_key->algorithm == KM_ALGORITHM_EC) {
        if (pub_key->ec_pub_x == nullptr || pub_key->ec_pub_x_len == 0) {
            KM_LOGE("Key blob appears to have incorrect pubkey_x length");
            ret = KM_ERROR_KEY_EXPORT_OPTIONS_INVALID;
            goto cleanup;
        }
        if (pub_key->ec_pub_y == nullptr || pub_key->ec_pub_y_len == 0) {
            KM_LOGE("Key blob appears to have incorrect pubkey_y length");
            ret = KM_ERROR_KEY_EXPORT_OPTIONS_INVALID;
            goto cleanup;
        }
        if (bn_x == nullptr || bn_y == nullptr) {
            ret = KM_ERROR_MEMORY_ALLOCATION_FAILED;
            goto cleanup;
        }

        EC_KEY* ec_key = EC_KEY_new();
        if (ec_key == nullptr) {
            KM_LOGE("pEcKey get failed");
            ret = KM_ERROR_INVALID_KEY_BLOB;
            goto cleanup;
        }

        uint32_t key_bits = static_cast<uint32_t>(pub_key->ec_pub_x_len) << 3;
        int nid = ec_curve_nid_for_byte_len(pub_key->ec_pub_x_len);
        EC_GROUP* group = (nid != NID_undef) ? EC_GROUP_new_by_curve_name(nid) : nullptr;
        if (group == nullptr) {
            KM_LOGE("group get failed");
            KM_LOGE("Key size: %u", key_bits);
            EC_KEY_free(ec_key);
            ret = KM_ERROR_INVALID_KEY_BLOB;
            goto cleanup;
        }

        if (EC_KEY_set_group(ec_key, group) == 0) {
            KM_LOGE("EC_KEY_set_group failed");
            EC_GROUP_free(group);
            EC_KEY_free(ec_key);
            ret = KM_ERROR_INVALID_KEY_BLOB;
            goto cleanup;
        }

        if (BN_bin2bn(pub_key->ec_pub_x, static_cast<int>(pub_key->ec_pub_x_len), bn_x) == nullptr ||
            BN_bin2bn(pub_key->ec_pub_y, static_cast<int>(pub_key->ec_pub_y_len), bn_y) == nullptr ||
            EC_KEY_set_public_key_affine_coordinates(ec_key, bn_x, bn_y) == 0) {
            KM_LOGE("EC_KEY_set_public_key_affine_coordinates get failed");
            EC_GROUP_free(group);
            EC_KEY_free(ec_key);
            ret = KM_ERROR_INVALID_KEY_BLOB;
            goto cleanup;
        }

        EVP_PKEY* pkey = EVP_PKEY_new();
        if (pkey == nullptr || EVP_PKEY_set1_EC_KEY(pkey, ec_key) == 0) {
            KM_LOGE("EVP_PKEY_set1_EC_KEY failed");
            ret = KM_ERROR_INVALID_KEY_BLOB;
        } else {
            int len = i2d_PUBKEY(pkey, nullptr);
            if (len <= 0) {
                KM_LOGE("Len returned is < 0 len = %d", len);
                ret = KM_ERROR_KEY_EXPORT_OPTIONS_INVALID;
            } else {
                uint8_t* der = static_cast<uint8_t*>(malloc(static_cast<size_t>(len)));
                if (der == nullptr) {
                    KM_LOGE("Could not allocate memory for public key data");
                    ret = KM_ERROR_KEY_EXPORT_OPTIONS_INVALID;
                } else {
                    uint8_t* p = der;
                    int len2 = i2d_PUBKEY(pkey, &p);
                    if (len2 != len) {
                        KM_LOGE("Len 2 returned is < 0 len = %d", len);
                        free(der);
                        ret = KM_ERROR_KEY_EXPORT_OPTIONS_INVALID;
                    } else {
                        export_data->data = der;
                        export_data->data_length = static_cast<size_t>(len);
                        ret = KM_ERROR_OK;
                    }
                }
            }
        }

        if (pkey != nullptr) {
            EVP_PKEY_free(pkey);
        }
        EC_GROUP_free(group);
        EC_KEY_free(ec_key);
    } else if (pub_key->algorithm == KM_ALGORITHM_RSA) {
        if (pub_key->rsa_exponent == nullptr || pub_key->rsa_exponent_len == 0) {
            KM_LOGE("Key blob appears to have incorrect exponent");
            ret = KM_ERROR_KEY_EXPORT_OPTIONS_INVALID;
            goto cleanup;
        }
        if (pub_key->rsa_modulus == nullptr || pub_key->rsa_modulus_len == 0) {
            KM_LOGE("Key blob appears to have incorrect modulus");
            ret = KM_ERROR_KEY_EXPORT_OPTIONS_INVALID;
            goto cleanup;
        }

        RSA* rsa = RSA_new();
        if (rsa == nullptr) {
            KM_LOGE("Could not allocate RSA structure");
            ret = KM_ERROR_KEY_EXPORT_OPTIONS_INVALID;
            goto cleanup;
        }

        BIGNUM* n = BN_bin2bn(pub_key->rsa_modulus,
                              static_cast<int>(pub_key->rsa_modulus_len),
                              nullptr);
        if (n == nullptr) {
            KM_LOGE("Failed to initialize  modulus");
            RSA_free(rsa);
            ret = KM_ERROR_KEY_EXPORT_OPTIONS_INVALID;
            goto cleanup;
        }

        BIGNUM* e = BN_bin2bn(pub_key->rsa_exponent,
                              static_cast<int>(pub_key->rsa_exponent_len),
                              nullptr);
        if (e == nullptr) {
            KM_LOGE("Failed to initialize public exponent");
            BN_free(n);
            RSA_free(rsa);
            ret = KM_ERROR_KEY_EXPORT_OPTIONS_INVALID;
            goto cleanup;
        }

        if (RSA_set0_key(rsa, n, e, nullptr) != 1) {
            KM_LOGE("Failed to assign rsa  parameters \n");
            BN_free(n);
            BN_free(e);
            RSA_free(rsa);
            ret = KM_ERROR_KEY_EXPORT_OPTIONS_INVALID;
            goto cleanup;
        }

        EVP_PKEY* pkey = EVP_PKEY_new();
        if (pkey == nullptr) {
            KM_LOGE("Could not allocate EVP_PKEY structure");
            RSA_free(rsa);
            ret = KM_ERROR_KEY_EXPORT_OPTIONS_INVALID;
            goto cleanup;
        }

        if (EVP_PKEY_assign_RSA(pkey, rsa) != 1) {
            KM_LOGE("Failed to assign rsa  parameters \n");
            EVP_PKEY_free(pkey);
            RSA_free(rsa);
            ret = KM_ERROR_KEY_EXPORT_OPTIONS_INVALID;
            goto cleanup;
        }

        int len = i2d_PUBKEY(pkey, nullptr);
        if (len <= 0) {
            KM_LOGE("Len returned is < 0 len = %d", len);
            EVP_PKEY_free(pkey);
            ret = KM_ERROR_KEY_EXPORT_OPTIONS_INVALID;
            goto cleanup;
        }

        uint8_t* der = static_cast<uint8_t*>(malloc(static_cast<size_t>(len)));
        if (der == nullptr) {
            KM_LOGE("Could not allocate memory for public key data");
            EVP_PKEY_free(pkey);
            ret = KM_ERROR_KEY_EXPORT_OPTIONS_INVALID;
            goto cleanup;
        }

        uint8_t* p = der;
        int len2 = i2d_PUBKEY(pkey, &p);
        if (len2 != len) {
            KM_LOGE("Len 2 returned is < 0 len = %d", len);
            free(der);
            EVP_PKEY_free(pkey);
            ret = KM_ERROR_KEY_EXPORT_OPTIONS_INVALID;
            goto cleanup;
        }

        export_data->data = der;
        export_data->data_length = static_cast<size_t>(len);
        EVP_PKEY_free(pkey);
        ret = KM_ERROR_OK;
    } else {
        KM_LOGE("Unsupported Alg: %u", pub_key->algorithm);
        ret = KM_ERROR_UNSUPPORTED_ALGORITHM;
    }

cleanup:
    if (bn_y != nullptr) {
        BN_free(bn_y);
    }
    if (bn_x != nullptr) {
        BN_free(bn_x);
    }
    return ret;
}

/* FUN_00107a3c */
keymaster_error_t ecsig_to_internal(const keymaster_blob_t* der_sig,
                                    km_internal_ec_sig_t* out) {
    if (der_sig == nullptr || out == nullptr || der_sig->data == nullptr) {
        return KM_ERROR_UNEXPECTED_NULL_POINTER;
    }

    const uint8_t* p = der_sig->data;
    ECDSA_SIG* sig = d2i_ECDSA_SIG(nullptr, &p, static_cast<long>(der_sig->data_length));
    if (sig == nullptr) {
        KM_LOGE("ecdsa_sig NULL or validation failed");
        return KM_ERROR_UNEXPECTED_NULL_POINTER;
    }

    keymaster_error_t ret = KM_ERROR_UNEXPECTED_NULL_POINTER;
    if (p != der_sig->data + der_sig->data_length) {
        KM_LOGE("ecdsa_sig NULL or validation failed");
        ECDSA_SIG_free(sig);
        return KM_ERROR_UNEXPECTED_NULL_POINTER;
    }

    const BIGNUM* bn_r = nullptr;
    const BIGNUM* bn_s = nullptr;
    ECDSA_SIG_get0(sig, &bn_r, &bn_s);

    uint32_t r_len = (bn_r != nullptr) ? static_cast<uint32_t>(BN_num_bytes(bn_r)) : 0;
    if (r_len == 0) {
        ret = KM_ERROR_UNKNOWN_ERROR;
    } else {
        uint8_t* r_buf = static_cast<uint8_t*>(malloc(r_len));
        if (r_buf == nullptr) {
            ret = KM_ERROR_MEMORY_ALLOCATION_FAILED;
        } else {
            uint32_t s_len = (bn_s != nullptr) ? static_cast<uint32_t>(BN_num_bytes(bn_s)) : 0;
            if (s_len == 0) {
                free(r_buf);
                ret = KM_ERROR_UNKNOWN_ERROR;
            } else {
                uint8_t* s_buf = static_cast<uint8_t*>(malloc(s_len));
                if (s_buf == nullptr) {
                    free(r_buf);
                    ret = KM_ERROR_MEMORY_ALLOCATION_FAILED;
                } else {
                    out->r = r_buf;
                    out->s = s_buf;
                    out->r_len = static_cast<size_t>(BN_bn2bin(bn_r, r_buf));
                    out->s_len = static_cast<size_t>(BN_bn2bin(bn_s, s_buf));
                    ret = KM_ERROR_OK;
                }
            }
        }
    }

    ECDSA_SIG_free(sig);
    return ret;
}

/* FUN_00107bac */
keymaster_error_t internal_to_ecsig(const km_internal_ec_sig_t* raw_sig,
                                    keymaster_blob_t* out_der) {
    if (raw_sig == nullptr || out_der == nullptr ||
        raw_sig->r == nullptr || raw_sig->r_len == 0 ||
        raw_sig->s == nullptr || raw_sig->s_len == 0) {
        return KM_ERROR_UNEXPECTED_NULL_POINTER;
    }

    ECDSA_SIG* sig = ECDSA_SIG_new();
    if (sig == nullptr) {
        KM_LOGE("ECDSA_SIG_new failed");
        return KM_ERROR_MEMORY_ALLOCATION_FAILED;
    }

    BIGNUM* bn_r = BN_bin2bn(raw_sig->r, static_cast<int>(raw_sig->r_len), nullptr);
    BIGNUM* bn_s = BN_bin2bn(raw_sig->s, static_cast<int>(raw_sig->s_len), nullptr);
    if (bn_r == nullptr || bn_s == nullptr || ECDSA_SIG_set0(sig, bn_r, bn_s) != 1) {
        BN_free(bn_r);
        BN_free(bn_s);
        ECDSA_SIG_free(sig);
        return KM_ERROR_MEMORY_ALLOCATION_FAILED;
    }

    keymaster_error_t ret = KM_ERROR_MEMORY_ALLOCATION_FAILED;
    int len = i2d_ECDSA_SIG(sig, nullptr);
    if (len <= 0) {
        KM_LOGE("i2d_ECDSA_SIG failed");
    } else {
        uint8_t* der = static_cast<uint8_t*>(malloc(static_cast<size_t>(len)));
        if (der != nullptr) {
            uint8_t* p = der;
            int len2 = i2d_ECDSA_SIG(sig, &p);
            if (len2 <= 0 || p != der + len2) {
                KM_LOGE("i2d_ECDSA_SIG failed");
                free(der);
            } else {
                out_der->data = der;
                out_der->data_length = static_cast<size_t>(len2);
                ret = KM_ERROR_OK;
            }
        }
    }

    ECDSA_SIG_free(sig);
    return ret;
}
