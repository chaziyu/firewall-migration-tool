#include "winhttp_client.h"

#include "../utilities/encoding.h"
#include "../utilities/json.h"

namespace fwmigrate::launcher {

bool HttpReadBounded(HINTERNET request, size_t maximum, std::string& body) {
    body.clear();
    for (;;) {
        DWORD available = 0;
        if (!WinHttpQueryDataAvailable(request, &available)) return false;
        if (!available) return true;
        if (available > maximum - body.size()) return false;
        const size_t oldSize = body.size();
        body.resize(oldSize + available);
        DWORD read = 0;
        if (!WinHttpReadData(request, body.data() + oldSize, available, &read) || !read) return false;
        body.resize(oldSize + read);
    }
}

bool RegisterLargeDesktopOpenFile(
    uint16_t port,
    const std::string& desktopToken,
    const fs::path& filePath,
    std::string& outToken,
    std::string& outError,
    DesktopFilePurpose purpose) {
    if (port == 0 || desktopToken.empty()) {
        outError = "Desktop backend is not ready";
        return false;
    }

    JsonValue req = JsonValue::MakeObject();
    req.obj_val["path"] = JsonValue::MakeString(WideToUtf8(filePath.wstring()));
    std::string body = JsonSerialize(req);

    HINTERNET hSession = WinHttpOpen(
        L"FirewallMigrationToolLauncher/1.0",
        WINHTTP_ACCESS_TYPE_NO_PROXY,
        WINHTTP_NO_PROXY_NAME,
        WINHTTP_NO_PROXY_BYPASS,
        0);
    if (!hSession) {
        outError = "Failed to initialize HTTP client";
        return false;
    }

    HINTERNET hConnect = WinHttpConnect(hSession, L"127.0.0.1", port, 0);
    if (!hConnect) {
        WinHttpCloseHandle(hSession);
        outError = "Failed to connect to local backend";
        return false;
    }

    HINTERNET hRequest = WinHttpOpenRequest(
        hConnect,
        L"POST",
        purpose == DesktopFilePurpose::Fmc ? L"/_desktop_open/register-fmc" :
        purpose == DesktopFilePurpose::Tsf ? L"/_desktop_open/register-tsf" :
        purpose == DesktopFilePurpose::Local ? L"/_desktop_open/register-local" : L"/_desktop_open/register",
        nullptr,
        WINHTTP_NO_REFERER,
        WINHTTP_DEFAULT_ACCEPT_TYPES,
        0);
    if (!hRequest) {
        WinHttpCloseHandle(hConnect);
        WinHttpCloseHandle(hSession);
        outError = "Failed to open registration request";
        return false;
    }

    std::wstring headers = L"Content-Type: application/json\r\nX-Desktop-Token: " + Utf8ToWide(desktopToken) + L"\r\n";
    if (purpose != DesktopFilePurpose::Download) headers += L"X-Desktop-Native-Token: " + Utf8ToWide(desktopToken) + L"\r\n";
    BOOL sent = WinHttpSendRequest(
        hRequest,
        headers.c_str(),
        static_cast<DWORD>(headers.size()),
        body.data(),
        static_cast<DWORD>(body.size()),
        static_cast<DWORD>(body.size()),
        0);

    bool ok = false;
    if (sent && WinHttpReceiveResponse(hRequest, nullptr)) {
        DWORD statusCode = 0;
        DWORD statusSize = sizeof(statusCode);
        WinHttpQueryHeaders(
            hRequest,
            WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
            WINHTTP_HEADER_NAME_BY_INDEX,
            &statusCode,
            &statusSize,
            WINHTTP_NO_HEADER_INDEX);

        std::string respBody;
        DWORD avail = 0;
        while (WinHttpQueryDataAvailable(hRequest, &avail) && avail > 0) {
            std::string chunk(avail, '\0');
            DWORD read = 0;
            if (WinHttpReadData(hRequest, chunk.data(), avail, &read) && read > 0) {
                chunk.resize(read);
                respBody += chunk;
            } else {
                break;
            }
        }

        if (statusCode == 200) {
            JsonValue parsed;
            if (JsonParser(respBody).Parse(parsed)) {
                outToken = parsed.GetString("token");
                if (!outToken.empty()) {
                    ok = true;
                }
            }
            if (!ok) outError = "Invalid token response from backend";
        } else {
            outError = "Backend rejected large file registration";
        }
    } else {
        outError = "Could not contact local backend";
    }

    WinHttpCloseHandle(hRequest);
    WinHttpCloseHandle(hConnect);
    WinHttpCloseHandle(hSession);
    return ok;
}

bool ProbeAuthenticatedBackend(uint16_t port, const std::string& desktopToken) {
    HINTERNET session = WinHttpOpen(
        L"FirewallMigrationToolBackendWatchdog/1.0",
        WINHTTP_ACCESS_TYPE_NO_PROXY,
        WINHTTP_NO_PROXY_NAME,
        WINHTTP_NO_PROXY_BYPASS,
        0);
    if (!session) return false;
    if (!WinHttpSetTimeouts(session, 750, 750, 750, 750)) {
        WinHttpCloseHandle(session);
        return false;
    }
    HINTERNET connection = WinHttpConnect(session, L"127.0.0.1", port, 0);
    HINTERNET request = connection
        ? WinHttpOpenRequest(
            connection,
            L"GET",
            L"/api/capabilities",
            nullptr,
            WINHTTP_NO_REFERER,
            WINHTTP_DEFAULT_ACCEPT_TYPES,
            0)
        : nullptr;
    bool healthy = false;
    if (request) {
        DWORD features = WINHTTP_DISABLE_REDIRECTS | WINHTTP_DISABLE_COOKIES | WINHTTP_DISABLE_AUTHENTICATION;
        if (!WinHttpSetOption(request, WINHTTP_OPTION_DISABLE_FEATURE, &features, sizeof(features))) {
            WinHttpCloseHandle(request);
            WinHttpCloseHandle(connection);
            WinHttpCloseHandle(session);
            return false;
        }
        const std::wstring headers = L"X-Desktop-Token: " + Utf8ToWide(desktopToken) + L"\r\n";
        if (WinHttpSendRequest(
                request,
                headers.c_str(),
                static_cast<DWORD>(headers.size()),
                WINHTTP_NO_REQUEST_DATA,
                0,
                0,
                0) &&
            WinHttpReceiveResponse(request, nullptr)) {
            DWORD status = 0;
            DWORD statusSize = sizeof(status);
            healthy = WinHttpQueryHeaders(
                request,
                WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                WINHTTP_HEADER_NAME_BY_INDEX,
                &status,
                &statusSize,
                WINHTTP_NO_HEADER_INDEX) && status == 200;
        }
    }
    if (request) WinHttpCloseHandle(request);
    if (connection) WinHttpCloseHandle(connection);
    WinHttpCloseHandle(session);
    return healthy;
}

}  // namespace fwmigrate::launcher
