#include "control.h"
#include "port_mappings.h"
#include "transport.h"
#include "tunnel.h"
#include "system_tunnel.h"

#include <shellapi.h>
#include <objbase.h>
#include <bcrypt.h>
#include <wincrypt.h>
#include <commctrl.h>
#include <algorithm>
#include <atomic>
#include <chrono>
#include <fstream>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <thread>
#include <vector>

#pragma comment(linker, "\"/manifestdependency:type='win32' name='Microsoft.Windows.Common-Controls' \
version='6.0.0.0' processorArchitecture='*' publicKeyToken='6595b64144ccf1df' language='*'\"")

namespace {
constexpr wchar_t appTitle[] = L"TailPouch · Tailscale 轻量口袋版";
constexpr wchar_t settingsTitle[] = L"TailPouch 连接设置";
constexpr wchar_t settingsVersion[] = L"v" TAILPOUCH_VERSION;
constexpr wchar_t clientWindowClass[] = L"TailPouch.Client";
constexpr int appIconResource = 100;
constexpr int licenseResource = 101;
constexpr UINT trayEvent = WM_APP + 1;
constexpr UINT updateEvent = WM_APP + 2;
constexpr UINT browserEvent = WM_APP + 3;
constexpr UINT workerFinishedEvent = WM_APP + 4;
constexpr UINT closeCommand = 100;
constexpr UINT configurationCommand = 101;
constexpr UINT statusCommand = 102;
constexpr UINT reconnectCommand = 103;
constexpr UINT licensesCommand = 104;
constexpr UINT browserCommand = 105;
constexpr UINT disconnectCommand = 106;
constexpr UINT firstDesktopCommand = 1000;
constexpr UINT serverInput = 201;
constexpr UINT keyInput = 202;
constexpr UINT connectButton = 203;
constexpr UINT tailscaleOption = 204;
constexpr UINT headscaleOption = 205;
constexpr UINT serverLabel = 206;
constexpr UINT keyLabel = 207;
constexpr UINT officialHeading = 208;
constexpr UINT officialHint = 209;
constexpr UINT startupOption = 210;
constexpr UINT startupHint = 211;
constexpr UINT statusText = 212;
constexpr UINT browserButton = 213;
constexpr UINT brandTitle = 214;
constexpr UINT brandSubtitle = 215;
constexpr UINT statusHeading = 216;
constexpr UINT brandVersion = 217;
constexpr UINT systemModeOption = 218;
constexpr UINT autoConnectOption = 219;
constexpr UINT closeActionOption = 220;
constexpr UINT portMappingsButton = 221;
constexpr int minimizeDialogButton = 301;
constexpr int exitDialogButton = 302;
constexpr int settingsWidth = 484;
constexpr int settingsHeight = 580;
constexpr int headerHeight = 84;
constexpr int footerTop = 462;

namespace settingsColor {
constexpr COLORREF header = RGB(17, 31, 54);
constexpr COLORREF headerText = RGB(250, 252, 255);
constexpr COLORREF headerSubtitle = RGB(181, 208, 223);
constexpr COLORREF body = RGB(244, 248, 250);
constexpr COLORREF card = RGB(255, 255, 255);
constexpr COLORREF footer = RGB(232, 242, 245);
constexpr COLORREF divider = RGB(206, 222, 229);
constexpr COLORREF text = RGB(22, 40, 58);
constexpr COLORREF mutedText = RGB(61, 83, 102);
constexpr COLORREF action = RGB(11, 103, 95);
constexpr COLORREF actionHot = RGB(9, 89, 83);
constexpr COLORREF actionPressed = RGB(8, 72, 67);
constexpr COLORREF selectedOption = RGB(226, 244, 242);
constexpr COLORREF optionOutline = RGB(108, 130, 142);
}

// The window thread owns the connection phase. The worker only reads the cancellation flag and posts events.
enum class ConnectionPhase { Idle, Active, Disconnecting, Reconnecting };

struct Application {
    HWND window{};
    std::wstring server;
    LoginMode mode = LoginMode::Headscale;
    bool systemMode{};
    bool autoConnect = true;
    CloseAction closeAction = CloseAction::Ask;
    bool closeDialogOpen{};
    bool portMappingsOpen{};
    std::wstring status = L"等待配置";
    ConnectionPhase phase = ConnectionPhase::Idle;
    std::thread worker;
    std::atomic<bool> stopping = false;
    std::atomic<HWND> destination = nullptr;
    HWND settings{};
    HICON appIcon{};
    HICON trayIcon{};
    HICON headerIcon{};
    HFONT bodyFont{};
    HFONT headingFont{};
    HFONT brandFont{};
    int dpi = 96;
    UINT taskbarCreated{};
    bool launchBrowser = true;
    std::mutex statusLock;
    std::wstring pendingStatus;
    std::wstring pendingBrowserUrl;

    ~Application()
    {
        DeleteObject(brandFont);
        DeleteObject(headingFont);
        DeleteObject(bodyFont);
    }

    int scale(int value) const
    {
        return MulDiv(value, dpi, 96);
    }

    bool configured() const { return mode == LoginMode::Tailscale || !server.empty(); }
    bool shouldConnectOnLaunch() const { return autoConnect && configured(); }

    void update(std::wstring text)
    {
        {
            std::lock_guard guard(statusLock);
            pendingStatus = std::move(text);
        }
        if (const auto target = destination.load()) {
            PostMessageW(target, updateEvent, 0, 0);
        }
    }
};

class ShellApartment {
public:
    ShellApartment() : initialized_(SUCCEEDED(CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED
        | COINIT_DISABLE_OLE1DDE))) {}
    ~ShellApartment()
    {
        if (initialized_) {
            CoUninitialize();
        }
    }

private:
    bool initialized_;
};

std::filesystem::path servicesPath(LoginMode mode)
{
    const wchar_t* filename = mode == LoginMode::Tailscale ? L"services-tailscale.conf" : L"services.conf";
    return applicationDirectory() / filename;
}

std::wstring defaultServer()
{
#ifdef PORTABLE_HEADSCALE_DEFAULT_SERVER
    return PORTABLE_HEADSCALE_DEFAULT_SERVER;
#else
    return {};
#endif
}

NOTIFYICONDATAW trayData(HWND window)
{
    NOTIFYICONDATAW tray{};
    tray.cbSize = sizeof(tray);
    tray.hWnd = window;
    tray.uID = 1;
    return tray;
}

void updateTray(Application& app, DWORD operation)
{
    auto tray = trayData(app.window);
    tray.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
    tray.uCallbackMessage = trayEvent;
    tray.hIcon = app.trayIcon;
    std::wstring prefix = L"TailPouch · ";
    if (app.configured()) {
        prefix += app.mode == LoginMode::Tailscale ? L"Tailscale · " : L"Headscale · ";
    }
    wcsncpy_s(tray.szTip, (prefix + app.status).c_str(), _TRUNCATE);
    Shell_NotifyIconW(operation, &tray);
}

bool hasPendingLogin(Application& app)
{
    std::lock_guard guard(app.statusLock);
    return !app.pendingBrowserUrl.empty();
}

void updateConnectionControls(HWND window, ConnectionPhase phase)
{
    const bool editable = phase == ConnectionPhase::Idle;
    const bool actionEnabled = editable || phase == ConnectionPhase::Active;
    const auto action = GetDlgItem(window, connectButton);
    const auto focused = GetFocus();
    bool focusWasLocked = false;
    for (const auto id : {tailscaleOption, headscaleOption, serverInput, keyInput, systemModeOption}) {
        const auto control = GetDlgItem(window, id);
        focusWasLocked = focusWasLocked || (!editable && control == focused);
        EnableWindow(control, editable);
    }
    const auto mappings = GetDlgItem(window, portMappingsButton);
    const bool mappingsEnabled = editable && IsDlgButtonChecked(window, systemModeOption) != BST_CHECKED;
    focusWasLocked = focusWasLocked || (!mappingsEnabled && mappings == focused);
    EnableWindow(mappings, mappingsEnabled);

    const wchar_t* label = L"断开";
    if (editable) {
        const bool selfHosted = IsDlgButtonChecked(window, headscaleOption) == BST_CHECKED;
        label = selfHosted ? L"连接 Headscale" : L"使用浏览器登录";
    } else if (phase == ConnectionPhase::Disconnecting) {
        label = L"正在断开…";
    } else if (phase == ConnectionPhase::Reconnecting) {
        label = L"正在重新连接…";
    }

    wchar_t previous[64]{};
    GetWindowTextW(action, previous, int(std::size(previous)));
    if (std::wstring_view(previous) != label) {
        SetWindowTextW(action, label);
    }
    EnableWindow(action, actionEnabled);
    if (actionEnabled && focusWasLocked) {
        SetFocus(action);
    }
}

void refreshSettings(Application& app)
{
    if (!app.settings) {
        return;
    }
    SetDlgItemTextW(app.settings, statusText, app.status.c_str());
    updateConnectionControls(app.settings, app.phase);
    const bool showBrowser =
        app.phase == ConnectionPhase::Active && app.mode == LoginMode::Tailscale && hasPendingLogin(app);
    ShowWindow(GetDlgItem(app.settings, browserButton), showBrowser ? SW_SHOW : SW_HIDE);
}

void setConnectionStatus(Application& app, std::wstring status)
{
    app.status = std::move(status);
    updateTray(app, NIM_MODIFY);
    refreshSettings(app);
}

std::filesystem::path identityPath(const std::wstring& server)
{
    // Bind persisted identities to their configured control origin.
    const auto bytes = utf8(server);
    Key digest{};
    DWORD size = DWORD(digest.size());
    if (!CryptHashCertificate2(BCRYPT_SHA256_ALGORITHM, 0, nullptr,
        reinterpret_cast<const BYTE*>(bytes.data()), DWORD(bytes.size()), digest.data(), &size)) {
        windowsError("Hash control origin");
    }
    return applicationDirectory() / (hexKey(digest) + ".dpapi");
}

void validateNetworkMode(bool systemMode)
{
    if (systemMode && !hasSystemTunnelDriver()) {
        throw std::runtime_error("此构建未包含系统组网驱动。");
    }
    if (systemMode && !hasSystemTunnelPrivileges()) {
        throw std::runtime_error("系统组网需要管理员权限。请先从托盘退出 TailPouch，再以管理员身份打开。");
    }
}

void startWorker(Application& app, std::string once = {})
{
    validateNetworkMode(app.systemMode);
    // The previous thread must have finished and been joined before a new tunnel can own its forwards.
    {
        std::lock_guard guard(app.statusLock);
        app.pendingStatus.clear();
        app.pendingBrowserUrl.clear();
    }
    app.stopping = false;
    app.destination = app.window;
    const auto server = app.mode == LoginMode::Tailscale ? std::wstring(tailscaleControlServer) : app.server;
    app.worker = std::thread([&app, server, mode = app.mode, systemMode = app.systemMode,
        once = std::move(once)]() mutable {
        try {
            Identity identity;
            loadIdentity(identityPath(server), identity);
            if (mode == LoginMode::Headscale && once.empty()) {
                once = enrollmentCredential(server);
            }
            BrowserLogin login{[&app](std::wstring url) {
                {
                    std::lock_guard guard(app.statusLock);
                    app.pendingBrowserUrl = std::move(url);
                }
                if (!app.stopping.load()) {
                    if (const auto target = app.destination.load()) {
                        PostMessageW(target, browserEvent, 0, 0);
                    }
                }
            }, {}};
            const auto services = systemMode ? Services{} : readServices(servicesPath(mode));
            runTunnel(server, identity, once, services, app.stopping,
                [&app](std::wstring status) {
                    if (!app.stopping.load()) {
                        app.update(std::move(status));
                    }
                }, false, false, mode == LoginMode::Tailscale ? &login : nullptr, systemMode);
        } catch (const std::exception& failure) {
            if (!app.stopping.load()) {
                app.update(wide(failure.what()));
            }
        }
        SecureZeroMemory(once.data(), once.size());
        if (const auto target = app.destination.load()) {
            PostMessageW(target, workerFinishedEvent, 0, 0);
        }
    });
    app.phase = ConnectionPhase::Active;
    setConnectionStatus(app, L"正在连接…");
}

void stopWorker(Application& app, ConnectionPhase next)
{
    if (app.phase != ConnectionPhase::Active) {
        return;
    }
    app.phase = next;
    app.stopping = true;
    setConnectionStatus(app, next == ConnectionPhase::Disconnecting ? L"正在断开…" : L"正在重新连接…");
}

void updateModeOptions(HWND window)
{
    const bool selfHosted = IsDlgButtonChecked(window, headscaleOption) == BST_CHECKED;
    for (const auto id : {serverLabel, serverInput, keyLabel, keyInput}) {
        ShowWindow(GetDlgItem(window, id), selfHosted ? SW_SHOW : SW_HIDE);
    }
    for (const auto id : {officialHeading, officialHint}) {
        ShowWindow(GetDlgItem(window, id), selfHosted ? SW_HIDE : SW_SHOW);
    }
}

void startSavedConnection(Application& app)
{
    try {
        if (app.settings) {
            const auto selected = app.mode == LoginMode::Headscale ? headscaleOption : tailscaleOption;
            CheckRadioButton(app.settings, tailscaleOption, headscaleOption, selected);
            CheckDlgButton(app.settings, systemModeOption, app.systemMode ? BST_CHECKED : BST_UNCHECKED);
            SetDlgItemTextW(app.settings, serverInput, app.server.c_str());
            SetDlgItemTextW(app.settings, keyInput, L"");
            updateModeOptions(app.settings);
        }
        startWorker(app);
    } catch (const std::exception& failure) {
        setConnectionStatus(app, wide(failure.what()));
    }
}

void finishWorker(Application& app)
{
    if (!app.worker.joinable()) {
        return;
    }
    app.worker.join();
    const auto previousPhase = app.phase;
    app.phase = ConnectionPhase::Idle;
    app.stopping = false;
    std::wstring lastStatus;
    {
        std::lock_guard guard(app.statusLock);
        lastStatus.swap(app.pendingStatus);
        app.pendingBrowserUrl.clear();
    }
    if (previousPhase == ConnectionPhase::Reconnecting) {
        startSavedConnection(app);
    } else if (previousPhase == ConnectionPhase::Disconnecting || lastStatus.empty()) {
        setConnectionStatus(app, L"已断开");
    } else {
        setConnectionStatus(app, std::move(lastStatus));
    }
}

void openLoginPage(Application& app)
{
    std::wstring url;
    {
        std::lock_guard guard(app.statusLock);
        if (app.phase == ConnectionPhase::Active && app.mode == LoginMode::Tailscale) {
            url = app.pendingBrowserUrl;
        }
    }
    if (!url.empty() && reinterpret_cast<INT_PTR>(
            ShellExecuteW(app.window, L"open", url.c_str(), nullptr, nullptr, SW_SHOWNORMAL)) <= 32) {
        app.update(L"无法打开系统浏览器，可从托盘重试");
    }
}

std::wstring readInput(HWND window, int id)
{
    wchar_t value[2048]{};
    GetDlgItemTextW(window, id, value, int(std::size(value)));
    std::wstring text(value);
    SecureZeroMemory(value, sizeof(value));
    return text;
}

HWND addSettingControl(HWND window, const Application& app, const wchar_t* kind,
    const wchar_t* label, DWORD style, int left, int top, int width, int height, UINT id = 0,
    HFONT font = nullptr, DWORD extendedStyle = 0)
{
    const auto control = CreateWindowExW(extendedStyle, kind, label, WS_CHILD | WS_VISIBLE | style,
        app.scale(left), app.scale(top), app.scale(width), app.scale(height),
        window, reinterpret_cast<HMENU>(UINT_PTR(id)), GetModuleHandleW(nullptr), nullptr);
    SendMessageW(control, WM_SETFONT, reinterpret_cast<WPARAM>(font ? font : app.bodyFont), FALSE);
    return control;
}

void updateStartupOption(HWND window)
{
    const auto registration = startupRegistration();
    CheckDlgButton(window, startupOption,
        registration == StartupRegistration::Disabled ? BST_UNCHECKED : BST_CHECKED);
    SetDlgItemTextW(window, startupHint, registration == StartupRegistration::OtherLocation
        ? L"系统登记的是旧路径。取消后重新勾选可更新路径。"
        : L"登录启动适用于当前 Windows 用户。");
}

void updateAutoConnectOption(HWND window, const Application& app)
{
    CheckDlgButton(window, autoConnectOption, app.autoConnect ? BST_CHECKED : BST_UNCHECKED);
}

void updateCloseActionOption(HWND window, const Application& app)
{
    SendDlgItemMessageW(window, closeActionOption, CB_SETCURSEL, static_cast<WPARAM>(app.closeAction), 0);
}

void saveCloseAction(HWND window, Application& app, CloseAction action)
{
    try {
        storeCloseAction(action);
        app.closeAction = action;
    } catch (const std::exception& failure) {
        updateCloseActionOption(window, app);
        MessageBoxW(window, wide(failure.what()).c_str(), L"无法保存关闭行为", MB_ICONERROR);
    }
}

void closeSettings(HWND window, Application& app)
{
    if (app.closeDialogOpen) {
        return;
    }

    auto action = app.closeAction;
    if (action == CloseAction::Ask) {
        constexpr TASKDIALOG_BUTTON buttons[]{
            {minimizeDialogButton, L"最小化到托盘\n保留当前连接。"},
            {exitDialogButton, L"退出 TailPouch\n断开连接并关闭程序。"},
        };
        TASKDIALOGCONFIG dialog{};
        dialog.cbSize = sizeof(dialog);
        dialog.hwndParent = window;
        dialog.dwFlags = TDF_ALLOW_DIALOG_CANCELLATION | TDF_POSITION_RELATIVE_TO_WINDOW
            | TDF_USE_COMMAND_LINKS | TDF_USE_HICON_MAIN;
        dialog.dwCommonButtons = TDCBF_CANCEL_BUTTON;
        dialog.pszWindowTitle = L"关闭 TailPouch 窗口";
        dialog.pszMainInstruction = L"退出程序还是最小化到托盘？";
        dialog.hMainIcon = app.appIcon;
        dialog.cButtons = static_cast<UINT>(std::size(buttons));
        dialog.pButtons = buttons;
        dialog.nDefaultButton = minimizeDialogButton;
        dialog.pszVerificationText = L"记住这次选择";

        BOOL remember{};
        int selection{};
        app.closeDialogOpen = true;
        const auto shown = TaskDialogIndirect(&dialog, &selection, nullptr, &remember);
        app.closeDialogOpen = false;
        if (app.settings != window) {
            return;
        }
        if (FAILED(shown)) {
            MessageBoxW(window, L"无法显示关闭确认。可以从托盘菜单退出。",
                L"关闭 TailPouch 窗口", MB_ICONERROR);
            return;
        }
        if (selection != exitDialogButton && selection != minimizeDialogButton) {
            return;
        }
        action = selection == exitDialogButton ? CloseAction::Exit : CloseAction::MinimizeToTray;
        if (remember) {
            saveCloseAction(window, app, action);
        }
    }

    if (action == CloseAction::Exit) {
        DestroyWindow(app.window);
    } else {
        DestroyWindow(window);
    }
}

void createSettingsControls(HWND window, Application& app)
{
    addSettingControl(window, app, L"STATIC", L"TailPouch", 0,
        88, 12, 216, 40, brandTitle, app.brandFont);
    addSettingControl(window, app, L"STATIC", L"Tailscale 轻量口袋版", 0,
        90, 52, 214, 23, brandSubtitle);
    addSettingControl(window, app, L"STATIC", settingsVersion, SS_RIGHT,
        308, 22, 152, 24, brandVersion);

    addSettingControl(window, app, L"STATIC", L"连接方式", 0,
        24, 101, 436, 23, 0, app.headingFont);
    addSettingControl(window, app, L"BUTTON", L"Tailscale 官方登录",
        WS_TABSTOP | WS_GROUP | BS_AUTORADIOBUTTON, 39, 133, 192, 32, tailscaleOption);
    addSettingControl(window, app, L"BUTTON", L"自建 Headscale",
        BS_AUTORADIOBUTTON, 249, 133, 192, 32, headscaleOption);

    addSettingControl(window, app, L"STATIC", L"Tailscale 云账户", WS_GROUP,
        39, 184, 406, 23, officialHeading, app.headingFont);
    addSettingControl(window, app, L"STATIC",
        L"在系统浏览器中完成授权。\n后续连接可复用本机节点身份。",
        0, 39, 215, 406, 50, officialHint);

    addSettingControl(window, app, L"STATIC", L"Headscale 服务器地址", WS_GROUP,
        39, 174, 406, 21, serverLabel);
    auto server = addSettingControl(window, app, L"EDIT", app.server.c_str(),
        WS_TABSTOP | ES_AUTOHSCROLL, 39, 196, 406, 27, serverInput, nullptr, WS_EX_CLIENTEDGE);
    SendMessageW(server, EM_SETLIMITTEXT, 2047, 0);
    addSettingControl(window, app, L"STATIC", L"一次性密钥（已授权设备可留空）", 0,
        39, 230, 406, 21, keyLabel);
    auto key = addSettingControl(window, app, L"EDIT", L"",
        WS_TABSTOP | ES_AUTOHSCROLL | ES_PASSWORD, 39, 252, 406, 27, keyInput, nullptr, WS_EX_CLIENTEDGE);
    SendMessageW(key, EM_SETLIMITTEXT, 512, 0);

    addSettingControl(window, app, L"BUTTON", L"系统组网（需管理员权限）",
        WS_GROUP | WS_TABSTOP | BS_AUTOCHECKBOX, 24, 308, 290, 33, systemModeOption);
    CheckDlgButton(window, systemModeOption, app.systemMode ? BST_CHECKED : BST_UNCHECKED);
    addSettingControl(window, app, L"BUTTON", L"端口映射…",
        WS_TABSTOP | BS_PUSHBUTTON, 318, 308, 142, 33, portMappingsButton);
    addSettingControl(window, app, L"STATIC", L"系统设置", WS_GROUP,
        24, 352, 436, 22, 0, app.headingFont);
    addSettingControl(window, app, L"BUTTON", L"随 Windows 登录启动",
        WS_TABSTOP | BS_AUTOCHECKBOX, 24, 375, 208, 27, startupOption);
    addSettingControl(window, app, L"BUTTON", L"启动后自动连接",
        WS_TABSTOP | BS_AUTOCHECKBOX, 249, 375, 211, 27, autoConnectOption);
    updateAutoConnectOption(window, app);
    addSettingControl(window, app, L"STATIC", L"", 0, 24, 405, 436, 24, startupHint);
    addSettingControl(window, app, L"STATIC", L"关闭窗口时", 0, 24, 435, 112, 22);
    const auto closeOptions = addSettingControl(window, app, L"COMBOBOX", L"",
        WS_TABSTOP | CBS_DROPDOWNLIST | WS_VSCROLL, 143, 430, 317, 125, closeActionOption);
    for (const auto label : {L"每次询问", L"最小化到托盘", L"退出 TailPouch"}) {
        SendMessageW(closeOptions, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(label));
    }
    updateCloseActionOption(window, app);
    addSettingControl(window, app, L"STATIC", L"当前连接状态", 0,
        24, 474, 436, 22, statusHeading, app.headingFont);
    addSettingControl(window, app, L"STATIC", app.status.c_str(), SS_ENDELLIPSIS,
        24, 498, 436, 23, statusText);
    addSettingControl(window, app, L"BUTTON", L"重新打开授权页",
        WS_TABSTOP | BS_PUSHBUTTON, 24, 525, 152, 37, browserButton);
    addSettingControl(window, app, L"BUTTON", L"使用浏览器登录",
        WS_TABSTOP | BS_DEFPUSHBUTTON, 288, 525, 172, 37, connectButton);
    ShowWindow(GetDlgItem(window, browserButton), SW_HIDE);

    const bool headscaleSelected = app.mode == LoginMode::Headscale && app.configured();
    CheckRadioButton(window, tailscaleOption, headscaleOption, headscaleSelected ? headscaleOption : tailscaleOption);
    updateModeOptions(window);
    updateConnectionControls(window, app.phase);
    try {
        updateStartupOption(window);
    } catch (const std::exception&) {
        EnableWindow(GetDlgItem(window, startupOption), FALSE);
        SetDlgItemTextW(window, startupHint, L"无法读取 Windows 启动设置。");
    }
}

void connectFromSettings(HWND window, Application& app)
{
    const bool systemMode = IsDlgButtonChecked(window, systemModeOption) == BST_CHECKED;
    validateNetworkMode(systemMode);
    const auto mode = IsDlgButtonChecked(window, headscaleOption) == BST_CHECKED
        ? LoginMode::Headscale : LoginMode::Tailscale;
    auto server = app.server;
    if (mode == LoginMode::Headscale) {
        auto address = readInput(window, serverInput);
        if (address.empty()) {
            SetFocus(GetDlgItem(window, serverInput));
            throw std::runtime_error("请输入 Headscale 服务器的 HTTPS 地址。");
        }
        HttpTransport validate(std::move(address));
        server = validate.origin();
        if (server == tailscaleControlServer) {
            throw std::runtime_error("使用此服务器时，请选择 Tailscale 官方登录。");
        }
        storeServer(server);
    }
    storeLoginMode(mode);
    storeSystemTunnelMode(systemMode);

    std::string encodedKey;
    if (mode == LoginMode::Headscale) {
        auto key = readInput(window, keyInput);
        encodedKey = utf8(key);
        SecureZeroMemory(key.data(), key.size() * sizeof(wchar_t));
    }
    SetDlgItemTextW(window, keyInput, L"");
    app.mode = mode;
    app.systemMode = systemMode;
    app.server = std::move(server);
    app.launchBrowser = true;
    startWorker(app, std::move(encodedKey));
}

bool highContrastEnabled()
{
    HIGHCONTRASTW settings{};
    settings.cbSize = sizeof(settings);
    return SystemParametersInfoW(SPI_GETHIGHCONTRAST, sizeof(settings), &settings, 0)
        && (settings.dwFlags & HCF_HIGHCONTRASTON) != 0;
}

HBRUSH solidColor(HDC dc, COLORREF color)
{
    SetDCBrushColor(dc, color);
    return static_cast<HBRUSH>(GetStockObject(DC_BRUSH));
}

void paintSettingsBackground(HWND window, HDC dc, const Application& app)
{
    RECT client{};
    GetClientRect(window, &client);
    if (highContrastEnabled()) {
        FillRect(dc, &client, GetSysColorBrush(COLOR_WINDOW));
    } else {
        const RECT header{0, 0, client.right, app.scale(headerHeight)};
        const RECT body{0, header.bottom, client.right, app.scale(footerTop)};
        const RECT footer{0, body.bottom, client.right, client.bottom};
        FillRect(dc, &header, solidColor(dc, settingsColor::header));
        FillRect(dc, &body, solidColor(dc, settingsColor::body));
        FillRect(dc, &footer, solidColor(dc, settingsColor::footer));

        const RECT modeCard{app.scale(24), app.scale(126), app.scale(460), app.scale(293)};
        FillRect(dc, &modeCard, solidColor(dc, settingsColor::card));
        const auto dividerBrush = solidColor(dc, settingsColor::divider);
        FrameRect(dc, &modeCard, dividerBrush);
        const RECT modeDivider{app.scale(39), app.scale(168), app.scale(445), app.scale(168) + 1};
        const RECT footerDivider{0, footer.top, client.right, footer.top + 1};
        FillRect(dc, &modeDivider, dividerBrush);
        FillRect(dc, &footerDivider, dividerBrush);
    }
    // Paint the alpha-blended icon directly over the header to avoid the static control's theme background.
    const auto iconSize = app.scale(48);
    DrawIconEx(dc, app.scale(24), app.scale(18), app.headerIcon, iconSize, iconSize, 0, nullptr, DI_NORMAL);
}

HBRUSH settingsControlBrush(HDC dc, HWND control)
{
    const auto id = GetDlgCtrlID(control);
    COLORREF foreground = settingsColor::text;
    COLORREF background = settingsColor::body;
    const bool highContrast = highContrastEnabled();
    if (highContrast) {
        foreground = GetSysColor(COLOR_WINDOWTEXT);
        background = GetSysColor(COLOR_WINDOW);
    } else {
        switch (id) {
        case brandTitle:
        case brandSubtitle:
        case brandVersion:
            background = settingsColor::header;
            foreground = id == brandTitle ? settingsColor::headerText : settingsColor::headerSubtitle;
            break;
        case tailscaleOption:
        case headscaleOption:
        case officialHeading:
        case officialHint:
        case serverLabel:
        case serverInput:
        case keyLabel:
        case keyInput:
            background = settingsColor::card;
            foreground = id == officialHint ? settingsColor::mutedText : settingsColor::text;
            break;
        case statusHeading:
        case statusText:
        case browserButton:
        case connectButton:
            background = settingsColor::footer;
            foreground = id == statusText ? settingsColor::mutedText : settingsColor::text;
            break;
        case startupHint:
            foreground = settingsColor::mutedText;
            break;
        }
    }
    if (!IsWindowEnabled(control)) {
        foreground = highContrast ? GetSysColor(COLOR_GRAYTEXT) : settingsColor::mutedText;
    }
    SetTextColor(dc, foreground);
    SetBkColor(dc, background);
    return solidColor(dc, background);
}

void drawSettingsFocus(const NMCUSTOMDRAW& draw, const Application& app)
{
    if ((draw.uItemState & CDIS_FOCUS) != 0) {
        auto focus = draw.rc;
        InflateRect(&focus, -app.scale(3), -app.scale(3));
        DrawFocusRect(draw.hdc, &focus);
    }
}

void paintSettingsMode(const NMCUSTOMDRAW& draw, const Application& app)
{
    const auto dc = draw.hdc;
    const auto saved = SaveDC(dc);
    const auto& bounds = draw.rc;
    const bool checked = SendMessageW(draw.hdr.hwndFrom, BM_GETCHECK, 0, 0) == BST_CHECKED;
    const bool hovered = (draw.uItemState & CDIS_HOT) != 0;
    COLORREF fill = settingsColor::card;
    if (checked) {
        fill = settingsColor::selectedOption;
    } else if (hovered) {
        fill = settingsColor::body;
    }
    FillRect(dc, &bounds, solidColor(dc, settingsColor::card));
    SelectObject(dc, solidColor(dc, fill));
    SelectObject(dc, GetStockObject(DC_PEN));
    SetDCPenColor(dc, checked ? settingsColor::action : fill);
    const auto corner = app.scale(8);
    RoundRect(dc, bounds.left, bounds.top, bounds.right, bounds.bottom, corner, corner);

    const auto diameter = app.scale(14);
    const auto left = bounds.left + app.scale(10);
    const auto top = bounds.top + (bounds.bottom - bounds.top - diameter) / 2;
    SetDCBrushColor(dc, checked ? settingsColor::action : settingsColor::card);
    SetDCPenColor(dc, checked ? settingsColor::action : settingsColor::optionOutline);
    Ellipse(dc, left, top, left + diameter, top + diameter);
    if (checked) {
        const auto inset = app.scale(4);
        SetDCPenColor(dc, settingsColor::card);
        SetDCBrushColor(dc, settingsColor::card);
        Ellipse(dc, left + inset, top + inset, left + diameter - inset, top + diameter - inset);
    }

    wchar_t title[64]{};
    GetWindowTextW(draw.hdr.hwndFrom, title, int(std::size(title)));
    SelectObject(dc, app.bodyFont);
    SetTextColor(dc, settingsColor::text);
    SetBkMode(dc, TRANSPARENT);
    auto textBounds = bounds;
    textBounds.left += app.scale(32);
    DrawTextW(dc, title, -1, &textBounds, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);
    drawSettingsFocus(draw, app);
    RestoreDC(dc, saved);
}

void paintSettingsAction(const NMCUSTOMDRAW& draw, const Application& app)
{
    const bool primary = draw.hdr.idFrom == connectButton;
    const bool pressed = (draw.uItemState & CDIS_SELECTED) != 0;
    const bool hovered = (draw.uItemState & CDIS_HOT) != 0;
    COLORREF fill = settingsColor::card;
    COLORREF outline = settingsColor::divider;
    if (primary) {
        fill = pressed ? settingsColor::actionPressed : hovered ? settingsColor::actionHot : settingsColor::action;
        outline = fill;
    } else if (pressed || hovered) {
        fill = settingsColor::body;
        outline = settingsColor::action;
    }

    const auto dc = draw.hdc;
    const auto saved = SaveDC(dc);
    const auto& bounds = draw.rc;
    FillRect(dc, &bounds, solidColor(dc, settingsColor::footer));
    SelectObject(dc, solidColor(dc, fill));
    SelectObject(dc, GetStockObject(DC_PEN));
    SetDCPenColor(dc, outline);
    const auto corner = app.scale(9);
    RoundRect(dc, bounds.left, bounds.top, bounds.right, bounds.bottom, corner, corner);

    wchar_t title[64]{};
    GetWindowTextW(draw.hdr.hwndFrom, title, int(std::size(title)));
    SelectObject(dc, primary ? app.headingFont : app.bodyFont);
    SetTextColor(dc, primary ? settingsColor::headerText : settingsColor::text);
    SetBkMode(dc, TRANSPARENT);
    auto textBounds = bounds;
    DrawTextW(dc, title, -1, &textBounds, DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);
    drawSettingsFocus(draw, app);
    RestoreDC(dc, saved);
}

LRESULT CALLBACK settingsProcedure(HWND window, UINT message, WPARAM wparam, LPARAM lparam)
{
    if (message == WM_NCCREATE) {
        const auto* create = reinterpret_cast<const CREATESTRUCTW*>(lparam);
        SetWindowLongPtrW(window, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(create->lpCreateParams));
    }
    auto* app = reinterpret_cast<Application*>(GetWindowLongPtrW(window, GWLP_USERDATA));
    switch (message) {
    case WM_CREATE:
        createSettingsControls(window, *app);
        return 0;
    case WM_ERASEBKGND:
        paintSettingsBackground(window, reinterpret_cast<HDC>(wparam), *app);
        return TRUE;
    case WM_CTLCOLORSTATIC:
    case WM_CTLCOLOREDIT:
    case WM_CTLCOLORBTN:
        return reinterpret_cast<LRESULT>(settingsControlBrush(
            reinterpret_cast<HDC>(wparam), reinterpret_cast<HWND>(lparam)));
    case WM_NOTIFY: {
        const auto& notification = *reinterpret_cast<const NMHDR*>(lparam);
        if (notification.code != NM_CUSTOMDRAW) {
            break;
        }
        const auto& draw = *reinterpret_cast<const NMCUSTOMDRAW*>(lparam);
        if (draw.dwDrawStage != CDDS_PREPAINT || highContrastEnabled() || (draw.uItemState & CDIS_DISABLED)) {
            return CDRF_DODEFAULT;
        }
        switch (notification.idFrom) {
        case tailscaleOption:
        case headscaleOption:
            paintSettingsMode(draw, *app);
            return CDRF_SKIPDEFAULT;
        case connectButton:
        case browserButton:
            paintSettingsAction(draw, *app);
            return CDRF_SKIPDEFAULT;
        }
        break;
    }
    case WM_THEMECHANGED:
    case WM_SYSCOLORCHANGE:
    case WM_SETTINGCHANGE:
        RedrawWindow(window, nullptr, nullptr, RDW_INVALIDATE | RDW_ERASE | RDW_ALLCHILDREN);
        break;
    case DM_GETDEFID:
        return MAKELRESULT(connectButton, DC_HASDEFID);
    case WM_COMMAND:
        switch (LOWORD(wparam)) {
        case tailscaleOption:
        case headscaleOption:
            if (app->phase == ConnectionPhase::Idle) {
                CheckRadioButton(window, tailscaleOption, headscaleOption, LOWORD(wparam));
                updateModeOptions(window);
                updateConnectionControls(window, app->phase);
            }
            return 0;
        case systemModeOption:
            if (HIWORD(wparam) == BN_CLICKED) {
                updateConnectionControls(window, app->phase);
            }
            return 0;
        case portMappingsButton:
            if (HIWORD(wparam) == BN_CLICKED && !app->portMappingsOpen && app->phase == ConnectionPhase::Idle
                && IsDlgButtonChecked(window, systemModeOption) != BST_CHECKED) {
                const auto mode = IsDlgButtonChecked(window, headscaleOption) == BST_CHECKED
                    ? LoginMode::Headscale : LoginMode::Tailscale;
                app->portMappingsOpen = true;
                try {
                    editPortMappings(window, servicesPath(mode), mode);
                } catch (const std::exception& failure) {
                    MessageBoxW(window, wide(failure.what()).c_str(), L"无法打开端口映射", MB_OK | MB_ICONERROR);
                }
                app->portMappingsOpen = false;
            }
            return 0;
        case startupOption:
            try {
                setStartupRegistration(IsDlgButtonChecked(window, startupOption) == BST_CHECKED);
                updateStartupOption(window);
            } catch (const std::exception& failure) {
                try {
                    updateStartupOption(window);
                } catch (const std::exception&) {
                    EnableWindow(GetDlgItem(window, startupOption), FALSE);
                }
                MessageBoxW(window, wide(failure.what()).c_str(), L"无法修改开机启动", MB_ICONERROR);
            }
            return 0;
        case autoConnectOption:
            if (HIWORD(wparam) == BN_CLICKED) {
                try {
                    const bool enabled = IsDlgButtonChecked(window, autoConnectOption) == BST_CHECKED;
                    storeAutoConnect(enabled);
                    app->autoConnect = enabled;
                } catch (const std::exception& failure) {
                    updateAutoConnectOption(window, *app);
                    MessageBoxW(window, wide(failure.what()).c_str(), L"无法保存自动连接设置", MB_ICONERROR);
                }
            }
            return 0;
        case closeActionOption:
            if (HIWORD(wparam) == CBN_SELCHANGE) {
                const auto selected = SendDlgItemMessageW(window, closeActionOption, CB_GETCURSEL, 0, 0);
                if (selected >= 0 && selected <= static_cast<LRESULT>(CloseAction::Exit)) {
                    saveCloseAction(window, *app, static_cast<CloseAction>(selected));
                }
            }
            return 0;
        case connectButton:
            if (app->phase == ConnectionPhase::Active) {
                stopWorker(*app, ConnectionPhase::Disconnecting);
                return 0;
            }
            if (app->phase != ConnectionPhase::Idle) {
                return 0;
            }
            try {
                connectFromSettings(window, *app);
            } catch (const std::exception& failure) {
                MessageBoxW(window, wide(failure.what()).c_str(), L"无法连接", MB_ICONERROR);
            }
            return 0;
        case browserButton:
            openLoginPage(*app);
            return 0;
        case IDCANCEL:
            closeSettings(window, *app);
            return 0;
        }
        break;
    case WM_CLOSE:
        closeSettings(window, *app);
        return 0;
    case WM_DESTROY:
        app->settings = nullptr;
        return 0;
    }
    return DefWindowProcW(window, message, wparam, lparam);
}

HWND createSettingsWindow(Application& app)
{
    constexpr DWORD style = WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU;
    constexpr DWORD extendedStyle = WS_EX_APPWINDOW | WS_EX_CONTROLPARENT;
    RECT bounds{0, 0, app.scale(settingsWidth), app.scale(settingsHeight)};
    AdjustWindowRectEx(&bounds, style, FALSE, extendedStyle);
    const int width = bounds.right - bounds.left;
    const int height = bounds.bottom - bounds.top;
    POINT cursor{};
    GetCursorPos(&cursor);
    MONITORINFO monitor{};
    monitor.cbSize = sizeof(monitor);
    GetMonitorInfoW(MonitorFromPoint(cursor, MONITOR_DEFAULTTONEAREST), &monitor);
    const auto& work = monitor.rcWork;
    const auto left = work.left + (std::max)(0L, (work.right - work.left - width) / 2);
    const auto top = work.top + (std::max)(0L, (work.bottom - work.top - height) / 2);
    return CreateWindowExW(extendedStyle, L"TailPouch.Settings", settingsTitle,
        style, left, top, width, height, nullptr, nullptr, GetModuleHandleW(nullptr), &app);
}

void openSettings(Application& app)
{
    if (app.portMappingsOpen) {
        SetForegroundWindow(GetLastActivePopup(app.settings));
        return;
    }
    if (!app.settings) {
        app.settings = createSettingsWindow(app);
    }
    if (app.settings) {
        refreshSettings(app);
        const auto modeOption = IsDlgButtonChecked(app.settings, headscaleOption) == BST_CHECKED
            ? headscaleOption : tailscaleOption;
        ShowWindow(app.settings, SW_RESTORE);
        SetForegroundWindow(app.settings);
        const auto focus = app.phase == ConnectionPhase::Idle ? modeOption : connectButton;
        if (IsWindowEnabled(GetDlgItem(app.settings, focus))) {
            SetFocus(GetDlgItem(app.settings, focus));
        }
    }
}

void initializeWindowAssets(Application& app, HINSTANCE instance)
{
    INITCOMMONCONTROLSEX commonControls{sizeof(commonControls), ICC_STANDARD_CLASSES};
    InitCommonControlsEx(&commonControls);
    if (const auto screen = GetDC(nullptr)) {
        app.dpi = GetDeviceCaps(screen, LOGPIXELSY);
        ReleaseDC(nullptr, screen);
    }
    const auto loadAppIcon = [instance](int width, int height) {
        return static_cast<HICON>(LoadImageW(instance, MAKEINTRESOURCEW(appIconResource),
            IMAGE_ICON, width, height, LR_SHARED));
    };
    app.appIcon = loadAppIcon(GetSystemMetrics(SM_CXICON), GetSystemMetrics(SM_CYICON));
    app.trayIcon = loadAppIcon(GetSystemMetrics(SM_CXSMICON), GetSystemMetrics(SM_CYSMICON));
    app.headerIcon = loadAppIcon(app.scale(48), app.scale(48));
    if (!app.trayIcon) {
        app.trayIcon = LoadIconW(nullptr, IDI_APPLICATION);
    }
    const auto makeFont = [&app](int height, int weight) {
        return CreateFontW(-app.scale(height), 0, 0, 0, weight, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
            OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, DEFAULT_PITCH, L"Segoe UI");
    };
    app.bodyFont = makeFont(15, FW_NORMAL);
    app.headingFont = makeFont(16, FW_SEMIBOLD);
    app.brandFont = makeFont(31, FW_SEMIBOLD);
    app.taskbarCreated = RegisterWindowMessageW(L"TaskbarCreated");
}

void registerSettingsClass(const Application& app, HINSTANCE instance)
{
    WNDCLASSW windowClass{};
    windowClass.hInstance = instance;
    windowClass.hIcon = app.appIcon;
    windowClass.lpszClassName = L"TailPouch.Settings";
    windowClass.lpfnWndProc = settingsProcedure;
    windowClass.hbrBackground = GetSysColorBrush(COLOR_WINDOW);
    windowClass.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    if (!RegisterClassW(&windowClass)) {
        windowsError("Register settings window");
    }
}

void showLicenses(HWND window)
{
    const auto module = GetModuleHandleW(nullptr);
    const auto resource = FindResourceW(module, MAKEINTRESOURCEW(licenseResource), RT_RCDATA);
    if (!resource) {
        return;
    }
    const auto bytes = static_cast<const char*>(LockResource(LoadResource(module, resource)));
    const auto size = SizeofResource(module, resource);
    if (bytes && size) {
        MessageBoxW(window, wide(std::string(bytes, size)).c_str(), L"开源许可", MB_OK);
    }
}

LRESULT CALLBACK windowProcedure(HWND window, UINT message, WPARAM wparam, LPARAM lparam)
{
    if (message == WM_NCCREATE) {
        const auto* create = reinterpret_cast<const CREATESTRUCTW*>(lparam);
        SetWindowLongPtrW(window, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(create->lpCreateParams));
    }
    auto* app = reinterpret_cast<Application*>(GetWindowLongPtrW(window, GWLP_USERDATA));
    if (app && app->taskbarCreated && message == app->taskbarCreated) {
        updateTray(*app, NIM_ADD);
        return 0;
    }
    if (message == updateEvent && app) {
        if (app->phase != ConnectionPhase::Active) {
            return 0;
        }
        std::wstring status;
        {
            std::lock_guard guard(app->statusLock);
            status = app->pendingStatus;
        }
        setConnectionStatus(*app, std::move(status));
        return 0;
    }
    if (message == browserEvent && app) {
        refreshSettings(*app);
        if (app->launchBrowser) {
            openLoginPage(*app);
        }
        return 0;
    }
    if (message == workerFinishedEvent && app) {
        finishWorker(*app);
        return 0;
    }
    if (message == WM_COPYDATA && app) {
        openSettings(*app);
        return TRUE;
    }
    if (message == trayEvent && app) {
        // A modal dialog keeps pumping tray messages. Leave the connection stopped while edits are pending.
        if (app->portMappingsOpen) {
            openSettings(*app);
            return 0;
        }
        if (lparam == WM_LBUTTONUP) {
            openSettings(*app);
        }
        if (lparam == WM_RBUTTONUP) {
            POINT cursor{};
            GetCursorPos(&cursor);
            HMENU menu = CreatePopupMenu();
            AppendMenuW(menu, MF_STRING, configurationCommand, L"打开 TailPouch");
            AppendMenuW(menu, MF_STRING, statusCommand, L"查看状态");
            if (app->phase == ConnectionPhase::Active) {
                AppendMenuW(menu, MF_STRING, disconnectCommand, L"断开连接");
            }
            if (app->configured()) {
                if (app->phase == ConnectionPhase::Idle) {
                    AppendMenuW(menu, MF_STRING, reconnectCommand, L"连接");
                } else if (app->phase == ConnectionPhase::Active) {
                    AppendMenuW(menu, MF_STRING, reconnectCommand, L"重新连接");
                }
            }
            {
                std::lock_guard guard(app->statusLock);
                if (app->phase == ConnectionPhase::Active && app->mode == LoginMode::Tailscale
                    && !app->pendingBrowserUrl.empty()) {
                    AppendMenuW(menu, MF_STRING, browserCommand, L"打开 Tailscale 登录页");
                }
            }
            AppendMenuW(menu, MF_STRING, licensesCommand, L"开源许可");
            std::vector<uint16_t> desktops;
            try {
                const auto services = app->systemMode ? Services{} : readServices(servicesPath(app->mode));
                for (const auto& rule : services.forwards) {
                    if (rule.remoteDesktop && desktops.size() < 32) {
                        const auto title = L"远程桌面 · " + wide(rule.peer);
                        AppendMenuW(menu, MF_STRING, firstDesktopCommand + desktops.size(), title.c_str());
                        desktops.push_back(rule.loopbackPort);
                    }
                }
            } catch (const std::exception&) {
                // The worker reports configuration errors through the tray status.
            }
            AppendMenuW(menu, MF_STRING, closeCommand, L"退出");
            SetForegroundWindow(window);
            const auto command = TrackPopupMenu(menu, TPM_RETURNCMD | TPM_NONOTIFY,
                cursor.x, cursor.y, 0, window, nullptr);
            DestroyMenu(menu);
            PostMessageW(window, WM_NULL, 0, 0);
            if (command == closeCommand) {
                DestroyWindow(window);
            } else if (command == configurationCommand) {
                openSettings(*app);
            } else if (command == reconnectCommand) {
                app->launchBrowser = true;
                if (app->phase == ConnectionPhase::Active) {
                    stopWorker(*app, ConnectionPhase::Reconnecting);
                } else if (app->phase == ConnectionPhase::Idle && app->configured()) {
                    startSavedConnection(*app);
                }
            } else if (command == disconnectCommand) {
                stopWorker(*app, ConnectionPhase::Disconnecting);
            } else if (command == browserCommand) {
                openLoginPage(*app);
            } else if (command == statusCommand) {
                MessageBoxW(window, app->status.c_str(), appTitle, MB_OK | MB_ICONINFORMATION);
            } else if (command == licensesCommand) {
                showLicenses(window);
            } else if (command >= firstDesktopCommand && command - firstDesktopCommand < desktops.size()) {
                wchar_t systemDirectory[MAX_PATH]{};
                if (GetSystemDirectoryW(systemDirectory, DWORD(std::size(systemDirectory)))) {
                    const auto program = std::wstring(systemDirectory) + L"\\mstsc.exe";
                    const auto arguments = L"/v:127.0.0.1:"
                        + std::to_wstring(desktops[command - firstDesktopCommand]);
                    ShellExecuteW(window, L"open", program.c_str(), arguments.c_str(), nullptr, SW_SHOWNORMAL);
                }
            }
        }
        return 0;
    }
    if (message == WM_DESTROY) {
        if (app) {
            app->stopping = true;
            app->destination = nullptr;
            if (app->settings) {
                DestroyWindow(app->settings);
            }
            auto tray = trayData(window);
            Shell_NotifyIconW(NIM_DELETE, &tray);
        }
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(window, message, wparam, lparam);
}

#ifdef PORTABLE_HEADSCALE_TEST_BUILD
bool settingsControlsTest(Application& app)
{
    const HWND window = app.settings;
    const auto checked = [window](int control) {
        return IsDlgButtonChecked(window, control) == BST_CHECKED;
    };
    const auto visible = [window](int control) {
        return (GetWindowLongPtrW(GetDlgItem(window, control), GWL_STYLE) & WS_VISIBLE) != 0;
    };
    const auto select = [window](int control) {
        SendMessageW(window, WM_COMMAND, MAKEWPARAM(control, BN_CLICKED), 0);
    };
    if (!app.appIcon || !app.headerIcon || !visible(brandVersion) || readInput(window, brandVersion) != settingsVersion
        || !checked(tailscaleOption) || checked(headscaleOption)
        || !visible(headscaleOption) || visible(serverInput)
        || !visible(systemModeOption) || checked(systemModeOption) || storedSystemTunnelMode()) {
        return false;
    }
    select(headscaleOption);
    if (!checked(headscaleOption) || checked(tailscaleOption)
        || !visible(serverInput) || !visible(keyInput) || visible(officialHint)) {
        return false;
    }
    select(tailscaleOption);
    if (!checked(tailscaleOption) || checked(headscaleOption)
        || !visible(officialHint) || visible(serverInput) || visible(keyInput) || visible(browserButton)) {
        return false;
    }
    app.mode = LoginMode::Tailscale;
    app.phase = ConnectionPhase::Active;
    app.pendingBrowserUrl = L"https://login.tailscale.com/a/test";
    refreshSettings(app);
    if (!visible(browserButton)) {
        return false;
    }
    app.pendingBrowserUrl.clear();
    app.phase = ConnectionPhase::Idle;
    refreshSettings(app);
    return !visible(browserButton);
}

bool connectionControlsTest(Application& app)
{
    const HWND window = app.settings;
    const auto inputsEnabled = [window](bool expected) {
        for (const auto id : {tailscaleOption, headscaleOption, serverInput, keyInput, systemModeOption}) {
            if ((IsWindowEnabled(GetDlgItem(window, id)) != FALSE) != expected) {
                return false;
            }
        }
        return true;
    };
    SendMessageW(window, WM_COMMAND, MAKEWPARAM(headscaleOption, BN_CLICKED), 0);
    const auto mappings = GetDlgItem(window, portMappingsButton);
    if (!inputsEnabled(true) || !IsWindowEnabled(mappings) || readInput(window, connectButton) != L"连接 Headscale") {
        return false;
    }
    const auto systemOption = GetDlgItem(window, systemModeOption);
    SendMessageW(systemOption, BM_CLICK, 0, 0);
    if (IsWindowEnabled(mappings)) {
        return false;
    }
    SendMessageW(systemOption, BM_CLICK, 0, 0);
    if (!IsWindowEnabled(mappings)) {
        return false;
    }

    // Exercise the UI lifecycle with a cancellable worker and no external connection.
    app.worker = std::thread([&app] {
        while (!app.stopping.load()) {
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
    });
    app.phase = ConnectionPhase::Active;
    refreshSettings(app);
    const auto action = GetDlgItem(window, connectButton);
    const bool active = inputsEnabled(false) && !IsWindowEnabled(mappings) && IsWindowEnabled(action)
        && readInput(window, connectButton) == L"断开" && IsWindowEnabled(GetDlgItem(window, startupOption));
    SendMessageW(window, WM_COMMAND, MAKEWPARAM(tailscaleOption, BN_CLICKED), 0);
    const bool selectionLocked = IsDlgButtonChecked(window, headscaleOption) == BST_CHECKED;
    SendMessageW(window, WM_COMMAND, MAKEWPARAM(connectButton, BN_CLICKED), 0);
    const bool stopping = app.phase == ConnectionPhase::Disconnecting && inputsEnabled(false)
        && !IsWindowEnabled(action) && readInput(window, connectButton) == L"正在断开…" && app.stopping.load();

    app.stopping = true;
    finishWorker(app);
    return active && selectionLocked && stopping && app.phase == ConnectionPhase::Idle
        && inputsEnabled(true) && IsWindowEnabled(mappings) && IsWindowEnabled(action)
        && readInput(window, connectButton) == L"连接 Headscale"
        && readInput(window, statusText) == L"已断开";
}

bool startupRegistrationTest(HWND window)
{
    // HKCU is redirected by settingsTest, so exercising the checkbox cannot change the user's startup list.
    const auto toggle = [window](UINT state) {
        CheckDlgButton(window, startupOption, state);
        SendMessageW(window, WM_COMMAND, MAKEWPARAM(startupOption, BN_CLICKED), 0);
    };
    if (startupRegistration() != StartupRegistration::Disabled) {
        return false;
    }
    toggle(BST_CHECKED);
    if (startupRegistration() != StartupRegistration::CurrentLocation) {
        return false;
    }
    constexpr wchar_t oldCommand[] = L"\"C:\\Previous location\\TailPouch.exe\" --startup";
    const auto written = RegSetKeyValueW(HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Run",
        L"TailPouch", REG_SZ, oldCommand, sizeof(oldCommand));
    if (written != ERROR_SUCCESS || startupRegistration() != StartupRegistration::OtherLocation) {
        return false;
    }
    updateStartupOption(window);
    if (IsDlgButtonChecked(window, startupOption) != BST_CHECKED) {
        return false;
    }
    toggle(BST_UNCHECKED);
    return startupRegistration() == StartupRegistration::Disabled;
}

bool systemModePreferenceTest()
{
    storeSystemTunnelMode(true);
    const bool saved = storedSystemTunnelMode();
    storeSystemTunnelMode(false);
    return saved && !storedSystemTunnelMode();
}

bool systemSettingsTest(Application& app)
{
    auto window = app.settings;
    const auto selectCloseAction = [window](CloseAction action) {
        SendDlgItemMessageW(window, closeActionOption, CB_SETCURSEL, static_cast<WPARAM>(action), 0);
        SendMessageW(window, WM_COMMAND, MAKEWPARAM(closeActionOption, CBN_SELCHANGE), 0);
    };
    if (!storedAutoConnect() || storedCloseAction() != CloseAction::Ask
        || IsDlgButtonChecked(window, autoConnectOption) != BST_CHECKED
        || SendDlgItemMessageW(window, closeActionOption, CB_GETCURSEL, 0, 0) != 0) {
        return false;
    }
    app.mode = LoginMode::Headscale;
    app.server = L"https://headscale.example.test";
    if (!app.shouldConnectOnLaunch()) {
        return false;
    }
    CheckDlgButton(window, autoConnectOption, BST_UNCHECKED);
    SendMessageW(window, WM_COMMAND, MAKEWPARAM(autoConnectOption, BN_CLICKED), 0);
    if (storedAutoConnect() || app.shouldConnectOnLaunch()
        || startupRegistration() != StartupRegistration::Disabled) {
        return false;
    }

    selectCloseAction(CloseAction::Exit);
    if (storedCloseAction() != CloseAction::Exit || app.closeAction != CloseAction::Exit) {
        return false;
    }
    selectCloseAction(CloseAction::Ask);
    if (storedCloseAction() != CloseAction::Ask || app.closeAction != CloseAction::Ask) {
        return false;
    }
    selectCloseAction(CloseAction::MinimizeToTray);
    if (storedCloseAction() != CloseAction::MinimizeToTray || app.closeAction != CloseAction::MinimizeToTray) {
        return false;
    }

    // Use a dummy process window to confirm that minimizing keeps the client alive.
    app.window = CreateWindowExW(0, L"STATIC", L"", WS_POPUP, 0, 0, 0, 0, nullptr, nullptr, nullptr, nullptr);
    if (!app.window) {
        return false;
    }
    const auto client = app.window;
    SendMessageW(window, WM_CLOSE, 0, 0);
    const bool minimized = !IsWindow(window) && !app.settings && IsWindow(client);
    DestroyWindow(client);
    app.window = nullptr;
    return minimized;
}

int settingsTest(HINSTANCE instance)
{
    const auto registryPath = L"Software\\TailPouch.SettingsTest." + std::to_wstring(GetCurrentProcessId());
    HKEY testRegistry = nullptr;
    if (RegCreateKeyExW(HKEY_CURRENT_USER, registryPath.c_str(), 0, nullptr, REG_OPTION_NON_VOLATILE,
            KEY_ALL_ACCESS, nullptr, &testRegistry, nullptr) != ERROR_SUCCESS) {
        return 1;
    }
    bool passed = false;
    if (RegOverridePredefKey(HKEY_CURRENT_USER, testRegistry) == ERROR_SUCCESS) {
        try {
            Application app;
            initializeWindowAssets(app, instance);
            registerSettingsClass(app, instance);
            app.settings = createSettingsWindow(app);
            if (app.settings) {
                passed = settingsControlsTest(app) && connectionControlsTest(app)
                    && startupRegistrationTest(app.settings) && systemModePreferenceTest()
                    && systemSettingsTest(app);
                if (app.settings) {
                    DestroyWindow(app.settings);
                }
            }
        } catch (const std::exception&) {
            passed = false;
        }
        RegOverridePredefKey(HKEY_CURRENT_USER, nullptr);
    }
    RegCloseKey(testRegistry);
    RegDeleteTreeW(HKEY_CURRENT_USER, registryPath.c_str());
    return passed ? 0 : 1;
}

int browserIntegration(const std::wstring& server, const wchar_t* stateFile, const wchar_t* reportFile,
    const wchar_t* localUrlFile)
{
    std::ofstream report{std::filesystem::path(reportFile)};
    if (!report) {
        return 2;
    }
    const bool local = localUrlFile && server.starts_with(L"http://127.0.0.1:");
    try {
        Identity identity;
        loadIdentity(stateFile, identity);
        BrowserLogin login{[&](const std::wstring& url) {
            if (url.empty()) {
                report << "BROWSER_AUTHORIZED" << std::endl;
                return;
            }
            report << "BROWSER_URL_VALIDATED" << std::endl;
            if (local) {
                std::ofstream authorization{std::filesystem::path(localUrlFile)};
                authorization << utf8(url) << std::endl;
            }
        }, {}, local};
        for (int attempt = 0; attempt < (local ? 6 : 1); ++attempt) {
            try {
                const auto node = connectNode(server, identity, {}, local, {}, 0, &login);
                report << "OK " << node.address << std::endl;
                return 0;
            } catch (const AuthorizationPending&) {
                if (!local) {
                    return 0;
                }
                std::this_thread::sleep_for(std::chrono::milliseconds(650));
            }
        }
        report << "ERROR: Browser authorization never completed" << std::endl;
    } catch (const std::exception& failure) {
        report << "ERROR: " << failure.what() << std::endl;
    }
    return 1;
}

int integration(const wchar_t* origin, const wchar_t* stateFile, const wchar_t* reportFile,
    const wchar_t* serviceFile = nullptr, bool relayOnly = false)
{
    std::ofstream report{std::filesystem::path(reportFile)};
    if (!report) {
        return 2;
    }
    wchar_t token[512]{};
    const DWORD count = GetEnvironmentVariableW(L"PORTABLE_HEADSCALE_TEST_KEY", token, DWORD(std::size(token)));
    SetEnvironmentVariableW(L"PORTABLE_HEADSCALE_TEST_KEY", nullptr);
    if (count >= std::size(token)) {
        report << "ERROR: Test credential too large\n";
        return 2;
    }
    auto credential = utf8(token);
    SecureZeroMemory(token, sizeof(token));
    try {
        Identity identity;
        loadIdentity(stateFile, identity);
        if (serviceFile) {
            std::atomic<bool> stopping = false;
            const auto services = readServices(serviceFile);
            std::jthread timeout([&](std::stop_token cancel) {
                for (int attempt = 0; attempt < 200 && !cancel.stop_requested(); ++attempt) {
                    std::this_thread::sleep_for(std::chrono::milliseconds(100));
                }
                stopping = true;
            });
            runTunnel(origin, identity, credential, services, stopping,
                [&](std::wstring status) { report << utf8(status) << std::endl; }, true, relayOnly);
            return 0;
        }
        const auto node = connectNode(origin, identity, credential, true);
        report << "OK " << node.address << " " << node.name << "\n";
        SecureZeroMemory(credential.data(), credential.size());
        return 0;
    } catch (const std::exception& failure) {
        SecureZeroMemory(credential.data(), credential.size());
        report << "ERROR: " << failure.what() << "\n";
        return 1;
    }
}

int selfTest()
{
    const auto alice = parseKey("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a", "");
    if (hexKey(publicKey(alice)) != "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a") {
        return 1;
    }
    try {
        if (validatedBrowserLoginUrl("https://login.tailscale.com/a/test")
            != L"https://login.tailscale.com/a/test") {
            return 1;
        }
    } catch (const std::exception&) {
        return 1;
    }
    for (const auto* invalid : {"http://login.tailscale.com/a/test",
        "https://login.tailscale.com.example.net/a/test", "https://login.tailscale.com@other.example/a/test",
        "https://login.tailscale.com:444/a/test", "https://other.example\\@login.tailscale.com/a/test",
        "file:///a/test", "https://user@login.tailscale.com/a/test", "http://127.0.0.1:8080/a/test"}) {
        try {
            validatedBrowserLoginUrl(invalid);
            return 1;
        } catch (const std::exception&) {
        }
    }
    try {
        HttpTransport unsafe(L"http://example.com");
        return 1;
    } catch (const std::exception&) {
        return 0;
    }
}
#endif
}

int WINAPI wWinMain(HINSTANCE instance, HINSTANCE, PWSTR, int)
{
    int count = 0;
    auto* arguments = CommandLineToArgvW(GetCommandLineW(), &count);
    if (!arguments) {
        return 2;
    }
    const std::unique_ptr<wchar_t*, decltype(&LocalFree)> argumentOwner(arguments, LocalFree);

    try {
#ifdef PORTABLE_HEADSCALE_TEST_BUILD
        if (count == 2 && std::wstring_view(arguments[1]) == L"--self-test") {
            return selfTest();
        }
        if (count == 2 && std::wstring_view(arguments[1]) == L"--settings-test") {
            SetProcessDPIAware();
            return settingsTest(instance);
        }
        if (count == 2 && std::wstring_view(arguments[1]) == L"--system-packet-test") {
            return systemPacketSelfTest() && packetFilterSelfTest() ? 0 : 1;
        }
        if (count == 2 && std::wstring_view(arguments[1]) == L"--port-mappings-test") {
            return portMappingsSelfTest() ? 0 : 1;
        }
        if ((count == 5 || count == 6) && std::wstring_view(arguments[1]) == L"--integration") {
            return integration(arguments[2], arguments[3], arguments[4], count == 6 ? arguments[5] : nullptr);
        }
        if (count == 6 && std::wstring_view(arguments[1]) == L"--integration-relay") {
            return integration(arguments[2], arguments[3], arguments[4], arguments[5], true);
        }
        if ((count == 5 || count == 6) && std::wstring_view(arguments[1]) == L"--integration-browser") {
            return browserIntegration(arguments[2], arguments[3], arguments[4], count == 6 ? arguments[5] : nullptr);
        }
#endif

        const bool startedAtLogon = count == 2 && std::wstring_view(arguments[1]) == L"--startup";
        SetProcessDPIAware();
        // Share the legacy mutex because both clients use the same persisted node identity.
        HANDLE mutex = CreateMutexW(nullptr, FALSE, L"Local\\PortableHeadscale.Client");
        const auto mutexError = GetLastError();
        const std::unique_ptr<void, decltype(&CloseHandle)> mutexOwner(mutex, CloseHandle);
        if (!mutex) {
            windowsError("Create single-instance mutex", mutexError);
        }
        if (mutexError == ERROR_ALREADY_EXISTS) {
            if (startedAtLogon) {
                return 0;
            }
            const auto active = FindWindowW(clientWindowClass, nullptr);
            if (active) {
                COPYDATASTRUCT signal{};
                SendMessageTimeoutW(active, WM_COPYDATA, 0, reinterpret_cast<LPARAM>(&signal),
                    SMTO_ABORTIFHUNG, 500, nullptr);
            } else if (FindWindowW(L"PortableHeadscale.Client", nullptr)) {
                MessageBoxW(nullptr, L"旧版客户端正在运行。请在其托盘菜单点「退出」，再打开 TailPouch。",
                    appTitle, MB_OK | MB_ICONINFORMATION);
            }
            return 0;
        }

        Application app;
        ShellApartment shell;
        app.launchBrowser = !startedAtLogon;
        initializeWindowAssets(app, instance);
        app.server = storedServer();
        app.mode = storedLoginMode();
        app.systemMode = storedSystemTunnelMode();
        app.autoConnect = storedAutoConnect();
        app.closeAction = storedCloseAction();
        if (count == 3 && std::wstring_view(arguments[1]) == L"--server") {
            app.server = arguments[2];
            HttpTransport validateServer(app.server);
            app.server = validateServer.origin();
            if (app.server == tailscaleControlServer) {
                throw std::runtime_error("Select Tailscale mode to use the official control server");
            }
            storeServer(app.server);
            app.mode = LoginMode::Headscale;
            storeLoginMode(app.mode);
        }
        if (app.server.empty()) {
            app.server = defaultServer();
            if (!app.server.empty()) {
                HttpTransport validateServer(app.server);
                app.server = validateServer.origin();
            }
        }
        if (app.configured() && !app.autoConnect) {
            app.status = L"已断开";
        }

        WNDCLASSW windowClass{};
        windowClass.hInstance = instance;
        windowClass.hIcon = app.appIcon;
        windowClass.lpszClassName = clientWindowClass;
        windowClass.lpfnWndProc = windowProcedure;
        if (!RegisterClassW(&windowClass)) {
            windowsError("Register client window");
        }
        registerSettingsClass(app, instance);
        app.window = CreateWindowExW(0, windowClass.lpszClassName, appTitle,
            WS_OVERLAPPED, 0, 0, 0, 0, nullptr, nullptr, instance, &app);
        if (!app.window) {
            windowsError("Create client window");
        }
        updateTray(app, NIM_ADD);
        if (app.shouldConnectOnLaunch()) {
            startSavedConnection(app);
        }
        if (!startedAtLogon) {
            openSettings(app);
        }
        MSG message{};
        while (GetMessageW(&message, nullptr, 0, 0) > 0) {
            if (!app.settings || !IsDialogMessageW(app.settings, &message)) {
                TranslateMessage(&message);
                DispatchMessageW(&message);
            }
        }
        if (app.worker.joinable()) {
            app.worker.join();
        }
        return 0;
    } catch (const std::exception& failure) {
        MessageBoxA(nullptr, failure.what(), "TailPouch", MB_ICONERROR);
        return 1;
    }
}
