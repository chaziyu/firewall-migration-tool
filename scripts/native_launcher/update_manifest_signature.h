#pragma once

#include <bcrypt.h>
#include <wincrypt.h>

#include <algorithm>
#include <string>
#include <vector>

#include "update_manifest_public_key.h"

inline bool VerifySignedUpdateManifest(const std::string& manifest, const std::string& signatureBase64) {
    if (manifest.empty() || signatureBase64.empty() || manifest.size() > 1024 * 1024 || signatureBase64.size() > 8192) return false;

    std::vector<BYTE> signature((signatureBase64.size() * 3) / 4 + 8);
    DWORD signatureSize = static_cast<DWORD>(signature.size());
    if (!CryptStringToBinaryA(signatureBase64.data(), static_cast<DWORD>(signatureBase64.size()),
        CRYPT_STRING_BASE64 | CRYPT_STRING_STRICT, signature.data(), &signatureSize, nullptr, nullptr)) return false;
    signature.resize(signatureSize);
    if (signature.size() != 384) return false;

    const size_t modulusHexSize = sizeof(kUpdateManifestPublicModulusHex) - 1;
    if (modulusHexSize != 768) return false;
    std::vector<BYTE> modulus(384);
    auto hexValue = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    for (size_t i = 0; i < modulus.size(); ++i) {
        const int high = hexValue(kUpdateManifestPublicModulusHex[i * 2]);
        const int low = hexValue(kUpdateManifestPublicModulusHex[i * 2 + 1]);
        if (high < 0 || low < 0) return false;
        modulus[i] = static_cast<BYTE>((high << 4) | low);
    }

    BCRYPT_RSAKEY_BLOB publicHeader{};
    publicHeader.Magic = BCRYPT_RSAPUBLIC_MAGIC;
    publicHeader.BitLength = 3072;
    publicHeader.cbPublicExp = 3;
    publicHeader.cbModulus = static_cast<ULONG>(modulus.size());
    const BYTE exponent[] = {0x01, 0x00, 0x01};
    std::vector<BYTE> keyBlob(sizeof(publicHeader) + sizeof(exponent) + modulus.size());
    memcpy(keyBlob.data(), &publicHeader, sizeof(publicHeader));
    memcpy(keyBlob.data() + sizeof(publicHeader), exponent, sizeof(exponent));
    memcpy(keyBlob.data() + sizeof(publicHeader) + sizeof(exponent), modulus.data(), modulus.size());

    BCRYPT_ALG_HANDLE hashAlgorithm = nullptr, rsaAlgorithm = nullptr;
    BCRYPT_KEY_HANDLE key = nullptr;
    BCRYPT_HASH_HANDLE hash = nullptr;
    DWORD hashObjectSize = 0, bytesWritten = 0, hashSize = 0;
    bool ok = BCryptOpenAlgorithmProvider(&hashAlgorithm, BCRYPT_SHA256_ALGORITHM, nullptr, 0) == 0 &&
        BCryptOpenAlgorithmProvider(&rsaAlgorithm, BCRYPT_RSA_ALGORITHM, nullptr, 0) == 0 &&
        BCryptGetProperty(hashAlgorithm, BCRYPT_OBJECT_LENGTH, reinterpret_cast<PUCHAR>(&hashObjectSize), sizeof(hashObjectSize), &bytesWritten, 0) == 0 &&
        BCryptGetProperty(hashAlgorithm, BCRYPT_HASH_LENGTH, reinterpret_cast<PUCHAR>(&hashSize), sizeof(hashSize), &bytesWritten, 0) == 0 &&
        hashSize == 32;
    std::vector<BYTE> hashObject(hashObjectSize), digest(hashSize);
    if (ok) ok = BCryptImportKeyPair(rsaAlgorithm, nullptr, BCRYPT_RSAPUBLIC_BLOB, &key,
        keyBlob.data(), static_cast<ULONG>(keyBlob.size()), 0) == 0;
    if (ok) ok = BCryptCreateHash(hashAlgorithm, &hash, hashObject.data(), hashObjectSize, nullptr, 0, 0) == 0;
    if (ok) ok = BCryptHashData(hash, reinterpret_cast<PUCHAR>(const_cast<char*>(manifest.data())),
        static_cast<ULONG>(manifest.size()), 0) == 0 && BCryptFinishHash(hash, digest.data(), hashSize, 0) == 0;
    if (ok) {
        BCRYPT_PKCS1_PADDING_INFO padding{};
        padding.pszAlgId = BCRYPT_SHA256_ALGORITHM;
        ok = BCryptVerifySignature(key, &padding, digest.data(), hashSize, signature.data(),
            static_cast<ULONG>(signature.size()), BCRYPT_PAD_PKCS1) == 0;
    }
    if (hash) BCryptDestroyHash(hash);
    if (key) BCryptDestroyKey(key);
    if (rsaAlgorithm) BCryptCloseAlgorithmProvider(rsaAlgorithm, 0);
    if (hashAlgorithm) BCryptCloseAlgorithmProvider(hashAlgorithm, 0);
    return ok;
}
