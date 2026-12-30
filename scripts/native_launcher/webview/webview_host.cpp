#include "webview_host.h"

#include "desktop_version.h"
#include "../bridge/js_bridge.h"
#include "../diagnostics/trace.h"
#include "../utilities/com_callback.h"
#include "../utilities/encoding.h"
#include "../utilities/paths.h"
#include "../utilities/preferences.h"

#include <objbase.h>
#include <shellapi.h>

#include <algorithm>
#include <memory>
#include <string_view>

namespace fwmigrate::launcher {

static fs::path SelectedWebViewFile(ICoreWebView2WebMessageReceivedEventArgs* args) {
    using Microsoft::WRL::ComPtr;
    ComPtr<ICoreWebView2WebMessageReceivedEventArgs2> extended;
    ComPtr<ICoreWebView2ObjectCollectionView> objects;
    ComPtr<IUnknown> object;
    ComPtr<ICoreWebView2File> file;
    UINT32 count = 0;
    if (FAILED(args->QueryInterface(IID_PPV_ARGS(&extended))) ||
        FAILED(extended->get_AdditionalObjects(&objects)) || !objects ||
        FAILED(objects->get_Count(&count)) || count != 1 ||
        FAILED(objects->GetValueAtIndex(0, &object)) || !object || FAILED(object.As(&file))) return {};
    PWSTR path = nullptr;
    if (FAILED(file->get_Path(&path)) || !path) return {};
    fs::path selected(path);
    CoTaskMemFree(path);
    return selected;
}

static bool IsWebViewOwnerAlive(DWORD pid) {
    if (pid == 0 || pid == GetCurrentProcessId()) return true;
    HANDLE proc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!proc) {
        // Access denied or ambiguous ownership -> treat as alive (fail closed).
        return GetLastError() != ERROR_INVALID_PARAMETER;
    }
    DWORD exitCode = 0;
    const bool alive = !GetExitCodeProcess(proc, &exitCode) || exitCode == STILL_ACTIVE;
    CloseHandle(proc);
    return alive;
}

static void RecoverAbandonedWebViewProfiles(const fs::path& base) {
    static constexpr std::wstring_view kPrefix = L"fwmigrate-wv2-";
    std::error_code ec;
    for (const auto& entry : fs::directory_iterator(base, fs::directory_options::skip_permission_denied, ec)) {
        if (ec) break;
        const std::wstring name = entry.path().filename().wstring();
        if (name.compare(0, kPrefix.size(), kPrefix) != 0) continue;
        const DWORD attrs = GetFileAttributesW(entry.path().c_str());
        if (attrs == INVALID_FILE_ATTRIBUTES || (attrs & FILE_ATTRIBUTE_REPARSE_POINT) || !(attrs & FILE_ATTRIBUTE_DIRECTORY)) {
            continue;
        }
        const size_t pidEnd = name.find(L'-', kPrefix.size());
        if (pidEnd == std::wstring::npos) continue;
        wchar_t* endPtr = nullptr;
        const unsigned long parsedPid = std::wcstoul(name.c_str() + kPrefix.size(), &endPtr, 10);
        if (endPtr != name.c_str() + pidEnd || parsedPid == 0) continue;
        if (IsWebViewOwnerAlive(static_cast<DWORD>(parsedPid))) continue;
        std::error_code rmEc;
        fs::remove_all(entry.path(), rmEc);
        const bool remains = fs::exists(entry.path(), rmEc);
        RecordStartupEvent((!rmEc && !remains) ? "webview_orphan_profile_recovered" : "webview_orphan_profile_cleanup_failed");
    }
}

std::string MakeTempUserDataDirPath() {
    wchar_t tempPath[MAX_PATH] = {};
    DWORD len = GetTempPathW(MAX_PATH, tempPath);
    fs::path base = (len > 0) ? fs::path(tempPath) : GetAppDataDir();
    RecoverAbandonedWebViewProfiles(base);
    std::wstring name = L"fwmigrate-wv2-" + std::to_wstring(GetCurrentProcessId()) + L"-" + std::to_wstring(GetTickCount64());
    return WideToUtf8((base / name).wstring());
}

bool IsBackendUrl(const AppState& app, const wchar_t* uri) {
    if (!uri || !app.backend_ready) return false;
    const std::wstring prefix = L"http://127.0.0.1:" + std::to_wstring(app.backend_port) + L"/";
    return std::wstring_view(uri).compare(0, prefix.size(), prefix) == 0;
}

HRESULT ConfigureDesktopRequests(AppState& app) {
    const std::wstring filter = L"http://127.0.0.1:" + std::to_wstring(app.backend_port) + L"/*";
    Microsoft::WRL::ComPtr<ICoreWebView2_22> webview22;
    HRESULT hr = app.webview->QueryInterface(IID_PPV_ARGS(&webview22));
    if (SUCCEEDED(hr)) {
        hr = webview22->AddWebResourceRequestedFilterWithRequestSourceKinds(
            filter.c_str(), COREWEBVIEW2_WEB_RESOURCE_CONTEXT_ALL, COREWEBVIEW2_WEB_RESOURCE_REQUEST_SOURCE_KINDS_ALL);
    } else {
        hr = app.webview->AddWebResourceRequestedFilter(filter.c_str(), COREWEBVIEW2_WEB_RESOURCE_CONTEXT_ALL);
    }
    if (FAILED(hr)) return hr;

    const uint64_t requestGeneration = app.backend_generation;
    const std::wstring allowedPrefix = L"http://127.0.0.1:" + std::to_wstring(app.backend_port) + L"/";
    auto* handler = ComCallback<ICoreWebView2WebResourceRequestedEventHandler, ICoreWebView2*, ICoreWebView2WebResourceRequestedEventArgs*>::Create(
        [&app, token = Utf8ToWide(app.desktop_token), requestGeneration, allowedPrefix](ICoreWebView2*, ICoreWebView2WebResourceRequestedEventArgs* args) {
            Microsoft::WRL::ComPtr<ICoreWebView2WebResourceRequest> request;
            PWSTR uri = nullptr;
            if (FAILED(args->get_Request(&request)) || !request || FAILED(request->get_Uri(&uri))) return;
            const bool isBackend = app.backend_ready && requestGeneration == app.backend_generation && uri &&
                std::wstring_view(uri).compare(0, allowedPrefix.size(), allowedPrefix) == 0;
            CoTaskMemFree(uri);
            if (!isBackend) return;
            Microsoft::WRL::ComPtr<ICoreWebView2HttpRequestHeaders> headers;
            if (SUCCEEDED(request->get_Headers(&headers)) && headers) {
                headers->SetHeader(L"X-Desktop-Token", token.c_str());
            }
        });
    EventRegistrationToken token{};
    hr = app.webview->add_WebResourceRequested(handler, &token);
    handler->Release();
    return hr;
}

void TryNavigateWhenReady(AppState& app) {
    if (app.navigated || !app.backend_ready || !app.webview_ready || !app.webview) return;
    if (FAILED(ConfigureDesktopRequests(app))) {
        MessageBoxW(app.hwnd, L"Could not secure the WebView2 connection to the local backend.", kWindowTitle, MB_OK | MB_ICONERROR);
        PostMessageW(app.hwnd, WM_CLOSE, 0, 0);
        return;
    }
    app.navigated = true;
    RecordStartupEvent("navigation_started");
    SetTimer(app.hwnd, kBackendReadinessTimerId, 30'000, nullptr);
    std::wstring wurl = Utf8ToWide(app.backend_url);
    app.webview->Navigate(wurl.c_str());
}

void RefreshBridgeBackendGeneration(AppState& app) {
    if (!app.webview || app.shutdown_started) return;
    const uint64_t generation = app.backend_generation;
    const std::wstring script = L"window.pywebview.api.backend_generation = " + std::to_wstring(generation) + L";";
    app.webview_ready = false;
    auto* handler = ComCallback<ICoreWebView2AddScriptToExecuteOnDocumentCreatedCompletedHandler, HRESULT, LPCWSTR>::Create(
        [&app, generation](HRESULT hr, LPCWSTR scriptId) {
            if (generation != app.backend_generation || app.shutdown_started) return;
            if (FAILED(hr)) {
                app.force_quit = true;
                PostMessageW(app.hwnd, WM_CLOSE, 0, 0);
                return;
            }
            if (!app.backend_generation_script_id.empty()) {
                app.webview->RemoveScriptToExecuteOnDocumentCreated(app.backend_generation_script_id.c_str());
            }
            app.backend_generation_script_id = scriptId ? scriptId : L"";
            app.webview_ready = true;
            TryNavigateWhenReady(app);
        });
    const HRESULT hr = app.webview->AddScriptToExecuteOnDocumentCreated(script.c_str(), handler);
    handler->Release();
    if (FAILED(hr)) {
        app.force_quit = true;
        PostMessageW(app.hwnd, WM_CLOSE, 0, 0);
    }
}

void ResizeWebViewToClient(AppState& app) {
    if (!app.webview_ctrl || !app.hwnd) return;
    RECT bounds{};
    GetClientRect(app.hwnd, &bounds);
    app.webview_ctrl->put_Bounds(bounds);
}

void SetWebViewDefaultBackgroundColor(AppState& app) {
    if (!app.webview_ctrl) return;
    Microsoft::WRL::ComPtr<ICoreWebView2Controller2> controller2;
    if (FAILED(app.webview_ctrl->QueryInterface(IID_PPV_ARGS(&controller2))) || !controller2) return;
    COREWEBVIEW2_COLOR color{};
    color.A = 255;
    color.R = app.dark_theme ? 15 : 248;
    color.G = app.dark_theme ? 23 : 250;
    color.B = app.dark_theme ? 42 : 252;
    controller2->put_DefaultBackgroundColor(color);
}

void SetWebViewZoomPercent(AppState& app, int zoomPercent) {
    if (!app.webview_ctrl) return;
    const int clamped = std::clamp(((zoomPercent + 5) / 10) * 10, 70, 150);
    app.webview_ctrl->put_ZoomFactor(static_cast<double>(clamped) / 100.0);
}

void SetWebViewMemoryTargetLevel(AppState& app, COREWEBVIEW2_MEMORY_USAGE_TARGET_LEVEL level) {
    if (!app.hwnd || !app.webview || app.shutdown_started) return;
    Microsoft::WRL::ComPtr<ICoreWebView2_19> webview19;
    if (FAILED(app.webview->QueryInterface(IID_PPV_ARGS(&webview19))) || !webview19) return;
    COREWEBVIEW2_MEMORY_USAGE_TARGET_LEVEL current{};
    if (SUCCEEDED(webview19->get_MemoryUsageTargetLevel(&current)) && current == level) return;
    webview19->put_MemoryUsageTargetLevel(level);
}

void ScheduleWebViewBackgroundMemoryTarget(AppState& app) {
    if (!app.hwnd || app.shutdown_started) return;
    KillTimer(app.hwnd, kWebViewMemoryPolicyTimerId);
    SetTimer(app.hwnd, kWebViewMemoryPolicyTimerId, 5'000, nullptr);
}

void CancelWebViewBackgroundMemoryTarget(AppState& app) {
    if (app.hwnd) KillTimer(app.hwnd, kWebViewMemoryPolicyTimerId);
    SetWebViewMemoryTargetLevel(app, COREWEBVIEW2_MEMORY_USAGE_TARGET_LEVEL_NORMAL);
}

void ApplyWebViewSettings(ICoreWebView2* webview) {
    if (!webview) return;
    ICoreWebView2Settings* settings = nullptr;
    if (FAILED(webview->get_Settings(&settings)) || !settings) return;
    // Fail-closed: default context menus are enabled only after the restricted
    // ContextMenuRequested filter is successfully registered below.
    settings->put_AreDefaultContextMenusEnabled(FALSE);
    settings->put_AreDevToolsEnabled(FALSE);
    settings->put_IsZoomControlEnabled(TRUE);
    settings->put_IsStatusBarEnabled(FALSE);

    ICoreWebView2Settings3* settings3 = nullptr;
    if (SUCCEEDED(settings->QueryInterface(IID_PPV_ARGS(&settings3))) && settings3) {
        settings3->put_AreBrowserAcceleratorKeysEnabled(FALSE);
        settings3->Release();
    }
    ICoreWebView2Settings4* settings4 = nullptr;
    if (SUCCEEDED(settings->QueryInterface(IID_PPV_ARGS(&settings4))) && settings4) {
        settings4->put_IsPasswordAutosaveEnabled(FALSE);
        settings4->put_IsGeneralAutofillEnabled(FALSE);
        settings4->Release();
    }
    ICoreWebView2Settings5* settings5 = nullptr;
    if (SUCCEEDED(settings->QueryInterface(IID_PPV_ARGS(&settings5))) && settings5) {
        settings5->put_IsPinchZoomEnabled(FALSE);
        settings5->Release();
    }
    ICoreWebView2Settings6* settings6 = nullptr;
    if (SUCCEEDED(settings->QueryInterface(IID_PPV_ARGS(&settings6))) && settings6) {
        settings6->put_IsSwipeNavigationEnabled(FALSE);
        settings6->Release();
    }
    settings->Release();
}

#ifdef FWMIGRATE_ACCEPTANCE_BUILD
bool VerifyWebViewSettings(ICoreWebView2* webview) {
    ICoreWebView2Settings* settings = nullptr;
    ICoreWebView2Settings3* settings3 = nullptr;
    ICoreWebView2Settings4* settings4 = nullptr;
    ICoreWebView2Settings5* settings5 = nullptr;
    ICoreWebView2Settings6* settings6 = nullptr;
    if (!webview || FAILED(webview->get_Settings(&settings)) || !settings) return false;
    bool ok = SUCCEEDED(settings->QueryInterface(IID_PPV_ARGS(&settings3))) && settings3
        && SUCCEEDED(settings->QueryInterface(IID_PPV_ARGS(&settings4))) && settings4
        && SUCCEEDED(settings->QueryInterface(IID_PPV_ARGS(&settings5))) && settings5
        && SUCCEEDED(settings->QueryInterface(IID_PPV_ARGS(&settings6))) && settings6;
    BOOL value = TRUE;
    auto enabled = [&](HRESULT result) { return SUCCEEDED(result) && value; };
    auto disabled = [&](HRESULT result) { return SUCCEEDED(result) && !value; };
    if (ok) {
        value = TRUE; ok = ok && disabled(settings->get_AreDevToolsEnabled(&value));
        value = FALSE; ok = ok && enabled(settings->get_IsZoomControlEnabled(&value));
        value = TRUE; ok = ok && disabled(settings->get_IsStatusBarEnabled(&value));
        value = TRUE; ok = ok && disabled(settings3->get_AreBrowserAcceleratorKeysEnabled(&value));
        value = TRUE; ok = ok && disabled(settings4->get_IsPasswordAutosaveEnabled(&value));
        value = TRUE; ok = ok && disabled(settings4->get_IsGeneralAutofillEnabled(&value));
        value = TRUE; ok = ok && disabled(settings5->get_IsPinchZoomEnabled(&value));
        value = TRUE; ok = ok && disabled(settings6->get_IsSwipeNavigationEnabled(&value));
    }
    if (settings6) settings6->Release();
    if (settings5) settings5->Release();
    if (settings4) settings4->Release();
    if (settings3) settings3->Release();
    settings->Release();
    return ok;
}
#endif

void InitializeWebView2(AppState& app) {
    app.webview_user_data_dir = fs::path(Utf8ToWide(MakeTempUserDataDirPath()));
    app.browser_process_exited_event = CreateEventW(nullptr, TRUE, FALSE, nullptr);

    auto* envHandler = ComCallback<ICoreWebView2CreateCoreWebView2EnvironmentCompletedHandler, HRESULT, ICoreWebView2Environment*>::Create(
        [&app](HRESULT hr, ICoreWebView2Environment* env) {
            if (FAILED(hr) || !env || !app.hwnd) {
                MessageBoxW(
                    app.hwnd,
                    L"Microsoft Edge WebView2 Runtime could not be initialized.\nPlease install the WebView2 Runtime or run with --browser.",
                    kWindowTitle,
                    MB_OK | MB_ICONERROR);
                if (app.hwnd) PostMessageW(app.hwnd, WM_CLOSE, 0, 0);
                return;
            }
            app.webview_env = env;
            app.webview_env->AddRef();
            RecordStartupEvent("webview_environment_ready");

            if (app.browser_process_exited_event) {
                if (SUCCEEDED(app.webview_env->QueryInterface(IID_PPV_ARGS(&app.webview_env5)))) {
                    HANDLE callbackEvent = nullptr;
                    if (DuplicateHandle(GetCurrentProcess(), app.browser_process_exited_event,
                        GetCurrentProcess(), &callbackEvent, 0, FALSE, DUPLICATE_SAME_ACCESS)) {
                        std::shared_ptr<BrowserExitEventHandle> eventRef;
                        try {
                            eventRef = std::make_shared<BrowserExitEventHandle>(callbackEvent);
                        } catch (...) {
                            CloseHandle(callbackEvent);
                        }
                        if (eventRef) {
                            auto* browserExitHandler = ComCallback<ICoreWebView2BrowserProcessExitedEventHandler,
                                ICoreWebView2Environment*, ICoreWebView2BrowserProcessExitedEventArgs*>::Create(
                                [eventRef](ICoreWebView2Environment*, ICoreWebView2BrowserProcessExitedEventArgs*) {
                                    if (eventRef->handle) SetEvent(eventRef->handle);
                                });
                            if (SUCCEEDED(app.webview_env5->add_BrowserProcessExited(browserExitHandler, &app.browser_process_exit_token))) {
                                app.browser_process_exit_registered = true;
                            }
                            browserExitHandler->Release();
                        }
                    }
                }
            }

            auto* ctrlHandler = ComCallback<ICoreWebView2CreateCoreWebView2ControllerCompletedHandler, HRESULT, ICoreWebView2Controller*>::Create(
                [&app](HRESULT ctrlHr, ICoreWebView2Controller* ctrl) {
                    if (FAILED(ctrlHr) || !ctrl || !app.hwnd) return;
                    app.webview_ctrl = ctrl;
                    app.webview_ctrl->AddRef();
                    ctrl->get_CoreWebView2(&app.webview);
                    RecordStartupEvent("webview_controller_ready");
                    ResizeWebViewToClient(app);
                    SetWebViewDefaultBackgroundColor(app);

                    if (app.webview) {
                        ApplyWebViewSettings(app.webview);
                        Microsoft::WRL::ComPtr<ICoreWebView2_11> webview11;
                        if (SUCCEEDED(app.webview->QueryInterface(IID_PPV_ARGS(&webview11))) && webview11) {
                            auto* contextMenuHandler = ComCallback<ICoreWebView2ContextMenuRequestedEventHandler,
                                ICoreWebView2*, ICoreWebView2ContextMenuRequestedEventArgs*>::Create(
                                [](ICoreWebView2*, ICoreWebView2ContextMenuRequestedEventArgs* args) {
                                    Microsoft::WRL::ComPtr<ICoreWebView2ContextMenuItemCollection> items;
                                    UINT32 count = 0;
                                    if (FAILED(args->get_MenuItems(&items)) || !items || FAILED(items->get_Count(&count))) return;
                                    for (UINT32 i = count; i > 0; --i) {
                                        Microsoft::WRL::ComPtr<ICoreWebView2ContextMenuItem> item;
                                        if (FAILED(items->GetValueAtIndex(i - 1, &item)) || !item) continue;
                                        PWSTR rawName = nullptr;
                                        if (FAILED(item->get_Name(&rawName)) || !rawName) {
                                            items->RemoveValueAtIndex(i - 1);
                                            continue;
                                        }
                                        const std::wstring_view name(rawName);
                                        const bool allowed = name == L"cut" || name == L"copy" || name == L"paste" || name == L"selectAll";
                                        CoTaskMemFree(rawName);
                                        if (!allowed) items->RemoveValueAtIndex(i - 1);
                                    }
                                });
                            EventRegistrationToken contextMenuToken{};
                            if (SUCCEEDED(webview11->add_ContextMenuRequested(contextMenuHandler, &contextMenuToken))) {
                                Microsoft::WRL::ComPtr<ICoreWebView2Settings> menuSettings;
                                if (SUCCEEDED(app.webview->get_Settings(&menuSettings)) && menuSettings) {
                                    menuSettings->put_AreDefaultContextMenusEnabled(TRUE);
                                }
                            }
                            contextMenuHandler->Release();
                        }
                        const JsonValue initialPrefs = LoadDesktopPreferences();
                        if (const JsonValue* zoom = initialPrefs.Get("zoom"); zoom && zoom->type == JsonValue::Type::Int) {
                            SetWebViewZoomPercent(app, static_cast<int>(zoom->int_val));
                        }
#ifdef FWMIGRATE_ACCEPTANCE_BUILD
                        RecordStartupEvent(VerifyWebViewSettings(app.webview)
                            ? "webview_security_settings_verified" : "webview_security_settings_failed");
#endif

                        auto* navigationHandler = ComCallback<ICoreWebView2NavigationStartingEventHandler, ICoreWebView2*, ICoreWebView2NavigationStartingEventArgs*>::Create(
                            [&app](ICoreWebView2*, ICoreWebView2NavigationStartingEventArgs* args) {
                                PWSTR uri = nullptr;
                                args->get_Uri(&uri);
                                if (!IsBackendUrl(app, uri)) args->put_Cancel(TRUE);
                                CoTaskMemFree(uri);
                            });
                        EventRegistrationToken navigationToken{};
                        const HRESULT navigationHr = app.webview->add_NavigationStarting(navigationHandler, &navigationToken);
                        navigationHandler->Release();

                        auto* newWindowHandler = ComCallback<ICoreWebView2NewWindowRequestedEventHandler, ICoreWebView2*, ICoreWebView2NewWindowRequestedEventArgs*>::Create(
                            [&app](ICoreWebView2*, ICoreWebView2NewWindowRequestedEventArgs* args) {
                                args->put_Handled(TRUE);
                                PWSTR uri = nullptr;
                                BOOL userInitiated = FALSE;
                                args->get_IsUserInitiated(&userInitiated);
                                if (userInitiated && SUCCEEDED(args->get_Uri(&uri)) && uri &&
                                    std::wstring_view(uri).compare(0, 8, L"https://") == 0) {
                                    ShellExecuteW(app.hwnd, L"open", uri, nullptr, nullptr, SW_SHOWNORMAL);
                                }
                                CoTaskMemFree(uri);
                            });
                        EventRegistrationToken newWindowToken{};
                        const HRESULT newWindowHr = app.webview->add_NewWindowRequested(newWindowHandler, &newWindowToken);
                        newWindowHandler->Release();
                        if (FAILED(navigationHr) || FAILED(newWindowHr)) {
                            PostMessageW(app.hwnd, WM_CLOSE, 0, 0);
                            return;
                        }

                        static constexpr wchar_t kBridgeScript[] =
                            LR"JS((function() {
  if (window.pywebview && window.pywebview.api) return;
  const pending = new Map();
  const maxMessageChars = Math.floor((100 * 1024 * 1024 * 4) / 3) + 16 * 1024;
  let nextId = 1;
  window.__fwNativeResolve = function(id, ok, payload) {
    const entry = pending.get(id);
    if (!entry) return;
    pending.delete(id);
    if (ok) entry.resolve(payload);
    else entry.reject(new Error(typeof payload === 'string' ? payload : 'Desktop bridge error'));
  };
  function invoke(method, params, file) {
    return new Promise(function(resolve, reject) {
      const id = nextId++;
      pending.set(id, { resolve: resolve, reject: reject });
      const message = JSON.stringify({ id: id, method: method, params: params });
      if (message.length > maxMessageChars) {
        pending.delete(id);
        reject(new Error('Desktop bridge message exceeds the size limit'));
        return;
      }
      try {
        if (file) window.chrome.webview.postMessageWithAdditionalObjects(message, [file]);
        else window.chrome.webview.postMessage(message);
      } catch (error) {
        pending.delete(id);
        reject(error);
      }
    });
  }
  window.pywebview = {
    api: {
      app_version: ')JS" FWMIGRATE_VERSION_STRING LR"JS(',
      startup_trace_enabled: __FWMIGRATE_STARTUP_TRACE_ENABLED__,
      backend_generation: __FWMIGRATE_BACKEND_GENERATION__,
      get_preferences: function() { return invoke('get_preferences', {}); },
      update_preferences: function(patch) { return invoke('update_preferences', { patch: patch || {} }); },
      reset_preference: function(key) { return invoke('reset_preference', { key: typeof key === 'string' ? key : '' }); },
      set_zoom: function(percent) { return invoke('set_zoom', { percent: typeof percent === 'number' ? percent : 100 }); },
      open_file: function(accept) {
        return invoke('open_file', { accept: typeof accept === 'string' ? accept : '' });
      },
      register_archive: typeof window.chrome.webview.postMessageWithAdditionalObjects === 'function'
        ? function(file, purpose) {
            return invoke('register_archive', { purpose: purpose, name: file.name, size: file.size,
              modified: file.lastModified }, file);
          } : undefined,
      open_fmc_backup: function() {
        return invoke('open_file', { purpose: 'fmc' });
      },
      save_file: function(filename, content_base64) {
        return invoke('save_file', {
          filename: typeof filename === 'string' ? filename : 'export.xlsx',
          content_base64: typeof content_base64 === 'string' ? content_base64 : ''
        });
      },
      save_transfer: function(token, filename) {
        return invoke('save_transfer', {
          token: typeof token === 'string' ? token : '',
          filename: typeof filename === 'string' ? filename : 'export.xlsx'
        });
      },
      download_file: function(filename, content_base64) {
        return invoke('download_file', {
          filename: typeof filename === 'string' ? filename : 'export.xlsx',
          content_base64: typeof content_base64 === 'string' ? content_base64 : ''
        });
      },
      install_update: function(attempt_id) {
        return invoke('install_update', { attempt_id: typeof attempt_id === 'string' ? attempt_id : '' });
      },
      update_check: function() { return invoke('update_check', {}); },
      update_download: function() { return invoke('update_download', {}); },
      update_cancel: function() { return invoke('update_cancel', {}); },
      cancel_task: function(task_id) {
        return invoke('cancel_task', { task_id: typeof task_id === 'string' ? task_id : '' });
      },
      notify_complete: function() {
        return invoke('notify_complete', {});
      },
      app_rendered: function() {
        return invoke('app_rendered', { generation: window.pywebview.api.backend_generation });
      },
      backend_api_ready: function() {
        return invoke('backend_api_ready', { generation: window.pywebview.api.backend_generation });
      },
      startup_mark: function(name) {
        return invoke('startup_mark', { name: typeof name === 'string' ? name : '', generation: window.pywebview.api.backend_generation });
      }
    }
  };
  window.__fwNativeEvent = function(name, payload) {
    window.dispatchEvent(new CustomEvent('fw-native-event', { detail: { name: name, payload: payload } }));
  };
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', function() {
      window.dispatchEvent(new Event('pywebviewready'));
    }, { once: true });
  } else {
    window.dispatchEvent(new Event('pywebviewready'));
  }
})();)JS";

                        auto* msgHandler = ComCallback<ICoreWebView2WebMessageReceivedEventHandler, ICoreWebView2*, ICoreWebView2WebMessageReceivedEventArgs*>::Create(
                            [&app](ICoreWebView2*, ICoreWebView2WebMessageReceivedEventArgs* args) {
                                if (!args || !app.hwnd) return;
                                PWSTR source = nullptr;
                                args->get_Source(&source);
                                const bool trusted = IsBackendUrl(app, source);
                                CoTaskMemFree(source);
                                if (!trusted) return;
                                PWSTR rawMsg = nullptr;
                                if (SUCCEEDED(args->TryGetWebMessageAsString(&rawMsg)) && rawMsg) {
                                    size_t messageChars = 0;
                                    while (messageChars <= kMaxNativeBridgeMessageChars && rawMsg[messageChars] != L'\0') {
                                        ++messageChars;
                                    }
                                    if (messageChars > kMaxNativeBridgeMessageChars) {
                                        CoTaskMemFree(rawMsg);
                                        return;
                                    }
                                    auto* payload = new BridgeMessage{WideToUtf8(rawMsg), SelectedWebViewFile(args)};
                                    CoTaskMemFree(rawMsg);
                                    if (!PostMessageW(app.hwnd, WM_APP_BRIDGE_CALL, 0, reinterpret_cast<LPARAM>(payload))) {
                                        delete payload;
                                    }
                                }
                            });
                        EventRegistrationToken msgToken{};
                        app.webview->add_WebMessageReceived(msgHandler, &msgToken);
                        msgHandler->Release();

                        auto* processFailedHandler = ComCallback<ICoreWebView2ProcessFailedEventHandler, ICoreWebView2*, ICoreWebView2ProcessFailedEventArgs*>::Create(
                            [&app](ICoreWebView2*, ICoreWebView2ProcessFailedEventArgs*) {
                                if (!app.hwnd || !app.webview) return;
                                int choice = MessageBoxW(
                                    app.hwnd,
                                    L"The embedded web view encountered an unexpected error. Reload the page?",
                                    kWindowTitle,
                                    MB_YESNO | MB_ICONWARNING);
                                if (choice == IDYES) {
                                    app.webview->Reload();
                                }
                            });
                        EventRegistrationToken pfToken{};
                        app.webview->add_ProcessFailed(processFailedHandler, &pfToken);
                        processFailedHandler->Release();

                        auto* scriptDoneHandler = ComCallback<ICoreWebView2AddScriptToExecuteOnDocumentCreatedCompletedHandler, HRESULT, LPCWSTR>::Create(
                            [&app](HRESULT scriptHr, LPCWSTR) {
                                if (FAILED(scriptHr)) {
                                    RecordStartupEvent("webview_bridge_failed");
                                    if (app.hwnd) PostMessageW(app.hwnd, WM_CLOSE, 0, 0);
                                    return;
                                }
                                app.webview_ready = true;
                                RecordStartupEvent("webview_bridge_ready");
                                TryNavigateWhenReady(app);
                            });
                        std::wstring bridgeScript(kBridgeScript);
                        const std::wstring traceFlagToken = L"__FWMIGRATE_STARTUP_TRACE_ENABLED__";
                        const std::wstring traceEnabled = IsStartupTraceEnabled() ? L"true" : L"false";
                        const std::wstring generationToken = L"__FWMIGRATE_BACKEND_GENERATION__";
                        const size_t traceFlagPosition = bridgeScript.find(traceFlagToken);
                        if (traceFlagPosition == std::wstring::npos) {
                            scriptDoneHandler->Release();
                            PostMessageW(app.hwnd, WM_CLOSE, 0, 0);
                            return;
                        }
                        bridgeScript.replace(traceFlagPosition, traceFlagToken.size(), traceEnabled);
                        const size_t generationPosition = bridgeScript.find(generationToken);
                        if (generationPosition == std::wstring::npos) {
                            scriptDoneHandler->Release();
                            PostMessageW(app.hwnd, WM_CLOSE, 0, 0);
                            return;
                        }
                        bridgeScript.replace(generationPosition, generationToken.size(), std::to_wstring(app.backend_generation));
                        app.webview->AddScriptToExecuteOnDocumentCreated(bridgeScript.c_str(), scriptDoneHandler);
                        scriptDoneHandler->Release();
                    }
                });

            app.webview_env->CreateCoreWebView2Controller(app.hwnd, ctrlHandler);
            ctrlHandler->Release();
        });

    HRESULT hr = CreateCoreWebView2EnvironmentWithOptions(
        nullptr,
        app.webview_user_data_dir.c_str(),
        nullptr,
        envHandler);
    envHandler->Release();
    if (FAILED(hr)) {
        MessageBoxW(
            app.hwnd,
            L"Microsoft Edge WebView2 Runtime is required to run the desktop app.\nRun with --browser to open in your web browser.",
            kWindowTitle,
            MB_OK | MB_ICONERROR);
        PostMessageW(app.hwnd, WM_CLOSE, 0, 0);
    }
}

void CompleteWebViewProfileCleanup(AppState& app, DWORD browserExitResult) {
    if (browserExitResult == WAIT_TIMEOUT) RecordStartupEvent("webview_profile_cleanup_timed_out");
    else if (browserExitResult != WAIT_OBJECT_0) RecordStartupEvent("webview_browser_exit_wait_failed");

    if (app.webview_env5 && app.browser_process_exit_registered) {
        const HRESULT hr = app.webview_env5->remove_BrowserProcessExited(app.browser_process_exit_token);
        RecordStartupEvent(SUCCEEDED(hr) ? "webview_exit_handler_removed" : "webview_exit_handler_remove_failed");
        app.browser_process_exit_registered = false;
    }
    app.webview_env5.Reset();
    if (app.webview_env) {
        app.webview_env->Release();
        app.webview_env = nullptr;
    }

    if (!app.webview_user_data_dir.empty()) {
        std::error_code ec;
        fs::remove_all(app.webview_user_data_dir, ec);
        const bool remains = fs::exists(app.webview_user_data_dir, ec);
        if (!ec && !remains) RecordStartupEvent("webview_profile_cleanup_complete");
        else RecordStartupEvent("webview_profile_cleanup_failed");
    }
    app.webview_cleanup_completed = true;
}

}  // namespace fwmigrate::launcher
