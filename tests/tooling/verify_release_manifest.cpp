#include <windows.h>
#include <fstream>
#include <iterator>
#include "../../scripts/native_launcher/update_manifest_signature.h"

static std::string ReadBytes(const char* path) {
    std::ifstream file(path, std::ios::binary);
    return std::string(std::istreambuf_iterator<char>(file), {});
}

int main() {
    auto manifest = ReadBytes("SHA256SUMS.txt");
    auto signature = ReadBytes("SHA256SUMS.txt.sig");
    if (!VerifySignedUpdateManifest(manifest, signature)) return 1;
    manifest.front() ^= 1;
    if (VerifySignedUpdateManifest(manifest, signature)) return 2;
    manifest.front() ^= 1;
    signature.front() = signature.front() == 'A' ? 'B' : 'A';
    if (VerifySignedUpdateManifest(manifest, signature)) return 3;
    return 0;
}
