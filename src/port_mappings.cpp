#include <winsock2.h>
#include <ws2tcpip.h>

#include "port_mappings.h"
#include "port_mapping_ids.h"
#include "transport.h"
#include "tunnel.h"

#include <commctrl.h>
#include <algorithm>
#include <array>
#include <exception>
#include <fstream>
#include <memory>
#include <span>
#include <stdexcept>
#include <utility>

namespace {
enum class RuleKind { Forward, RemoteDesktop, Publish };

constexpr std::array ruleNames{L"TCP 转发", L"远程桌面（RDP）", L"发布本机服务"};

struct Rule {
    RuleKind kind{RuleKind::Forward};
    uint16_t entryPort{};
    std::wstring peer;
    uint16_t targetPort{};
};

struct Editor {
    const std::filesystem::path& path;
    const wchar_t* title;
    ServicesFile previous;
    std::vector<Rule> rules;
};

struct RuleEditor {
    const std::vector<Rule>& rules;
    int index;
    Rule rule;
};

template<class DialogState>
DialogState& dialogState(HWND window)
{
    return *reinterpret_cast<DialogState*>(GetWindowLongPtrW(window, DWLP_USER));
}

void showError(HWND owner, const wchar_t* title, const std::exception& error)
{
    MessageBoxW(owner, wide(error.what()).c_str(), title, MB_OK | MB_ICONERROR);
}

std::vector<Rule> displayRules(const Services& services)
{
    std::vector<Rule> rules;
    for (const auto& forward : services.forwards) {
        const auto kind = forward.remoteDesktop ? RuleKind::RemoteDesktop : RuleKind::Forward;
        rules.push_back({kind, forward.loopbackPort, wide(forward.peer), forward.peerPort});
    }
    for (const auto& publish : services.publishes) {
        rules.push_back({RuleKind::Publish, publish.tailnetPort, {}, publish.loopbackPort});
    }
    return rules;
}

Services tunnelRules(const std::vector<Rule>& rules)
{
    Services services;
    for (const auto& rule : rules) {
        if (rule.kind == RuleKind::Publish) {
            services.publishes.push_back({rule.entryPort, rule.targetPort});
        } else {
            services.forwards.push_back({
                rule.entryPort, utf8(rule.peer), rule.targetPort, rule.kind == RuleKind::RemoteDesktop});
        }
    }
    return services;
}

bool sharesEntry(const Rule& first, const Rule& second)
{
    // Forward and RDP share the loopback listener. Publish listens on the tailnet interface.
    return first.entryPort == second.entryPort
        && (first.kind == RuleKind::Publish) == (second.kind == RuleKind::Publish);
}

const wchar_t* entryConflict(const std::vector<Rule>& rules, int ignoredIndex, const Rule& candidate)
{
    for (size_t index = 0; index < rules.size(); ++index) {
        if (int(index) != ignoredIndex && sharesEntry(rules[index], candidate)) {
            return candidate.kind == RuleKind::Publish
                ? L"此组网端口已用于发布本机服务。" : L"此本机入口端口已用于 TCP 转发或远程桌面。";
        }
    }
    return nullptr;
}

RuleKind selectedKind(HWND window)
{
    return static_cast<RuleKind>(SendDlgItemMessageW(window, IDC_PORT_KIND, CB_GETCURSEL, 0, 0));
}

void updateRuleFields(HWND window)
{
    const auto kind = selectedKind(window);
    const bool publish = kind == RuleKind::Publish;
    const bool remoteDesktop = kind == RuleKind::RemoteDesktop;
    SetDlgItemTextW(window, IDC_PORT_ENTRY_LABEL, publish ? L"组网入口端口(&L)" : L"本机入口端口(&L)");
    SetDlgItemTextW(window, IDC_PORT_TARGET_LABEL, publish ? L"本机服务端口(&T)" : L"对端服务端口(&T)");
    ShowWindow(GetDlgItem(window, IDC_PORT_PEER), publish ? SW_HIDE : SW_SHOW);
    ShowWindow(GetDlgItem(window, IDC_PORT_PEER_LABEL), publish ? SW_HIDE : SW_SHOW);
    if (remoteDesktop && GetWindowTextLengthW(GetDlgItem(window, IDC_PORT_TARGET)) == 0) {
        SetDlgItemInt(window, IDC_PORT_TARGET, 3389, FALSE);
    }
    const wchar_t* hint = L"连接本机 127.0.0.1 的入口端口，流量会转发到指定组网节点。";
    if (publish) {
        hint = L"其他获准的节点连接你的组网 IP 和入口端口，流量会转发到本机 127.0.0.1 的服务端口。";
    } else if (remoteDesktop) {
        hint = L"保存后可从托盘打开远程桌面。对端需启用 Windows 远程桌面。";
    }
    SetDlgItemTextW(window, IDC_PORT_HINT, hint);
}

bool invalidField(HWND window, int id, const wchar_t* message)
{
    MessageBoxW(window, message, L"检查端口映射", MB_OK | MB_ICONWARNING);
    SetFocus(GetDlgItem(window, id));
    SendDlgItemMessageW(window, id, EM_SETSEL, 0, -1);
    return false;
}

unsigned readPort(HWND window, int id)
{
    wchar_t value[16]{};
    const int length = GetDlgItemTextW(window, id, value, int(std::size(value)));
    if (length < 1 || length > 5) {
        return 0;
    }
    unsigned port = 0;
    for (int position = 0; position < length; ++position) {
        if (value[position] < L'0' || value[position] > L'9') {
            return 0;
        }
        port = port * 10 + static_cast<unsigned>(value[position] - L'0');
    }
    return port <= 65535 ? port : 0;
}

bool acceptRule(HWND window, RuleEditor& editor)
{
    const auto kind = selectedKind(window);
    const auto entryPort = readPort(window, IDC_PORT_ENTRY);
    if (!entryPort) {
        return invalidField(window, IDC_PORT_ENTRY, L"请输入 1 到 65535 之间的入口端口。");
    }
    wchar_t peer[32]{};
    if (kind != RuleKind::Publish) {
        GetDlgItemTextW(window, IDC_PORT_PEER, peer, int(std::size(peer)));
        in_addr address{};
        if (InetPtonW(AF_INET, peer, &address) != 1 || address.s_addr == 0) {
            return invalidField(window, IDC_PORT_PEER, L"请输入对端组网 IPv4 地址，例如 100.64.0.2。");
        }
    }
    const auto targetPort = readPort(window, IDC_PORT_TARGET);
    if (!targetPort) {
        return invalidField(window, IDC_PORT_TARGET, L"请输入 1 到 65535 之间的服务端口。");
    }
    Rule rule{kind, static_cast<uint16_t>(entryPort), peer, static_cast<uint16_t>(targetPort)};
    if (const auto* conflict = entryConflict(editor.rules, editor.index, rule)) {
        return invalidField(window, IDC_PORT_ENTRY, conflict);
    }
    editor.rule = std::move(rule);
    return true;
}

INT_PTR CALLBACK ruleProcedure(HWND window, UINT message, WPARAM wparam, LPARAM lparam)
{
    switch (message) {
    case WM_INITDIALOG: {
        SetWindowLongPtrW(window, DWLP_USER, lparam);
        const auto& editor = dialogState<RuleEditor>(window);
        SetWindowTextW(window, editor.index < 0 ? L"添加端口映射" : L"编辑端口映射");
        for (const auto* name : ruleNames) {
            SendDlgItemMessageW(window, IDC_PORT_KIND, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(name));
        }
        SendDlgItemMessageW(window, IDC_PORT_KIND, CB_SETCURSEL, static_cast<WPARAM>(editor.rule.kind), 0);
        SendDlgItemMessageW(window, IDC_PORT_PEER, EM_SETLIMITTEXT, 31, 0);
        if (editor.index >= 0) {
            SetDlgItemInt(window, IDC_PORT_ENTRY, editor.rule.entryPort, FALSE);
            SetDlgItemTextW(window, IDC_PORT_PEER, editor.rule.peer.c_str());
            SetDlgItemInt(window, IDC_PORT_TARGET, editor.rule.targetPort, FALSE);
        }
        updateRuleFields(window);
        return TRUE;
    }
    case WM_COMMAND:
        switch (LOWORD(wparam)) {
        case IDC_PORT_KIND:
            if (HIWORD(wparam) == CBN_SELCHANGE) {
                updateRuleFields(window);
            }
            return TRUE;
        case IDOK:
            try {
                if (acceptRule(window, dialogState<RuleEditor>(window))) {
                    EndDialog(window, IDOK);
                }
            } catch (const std::exception& error) {
                showError(window, L"无法编辑端口映射", error);
            }
            return TRUE;
        case IDCANCEL:
            EndDialog(window, IDCANCEL);
            return TRUE;
        }
        break;
    }
    return FALSE;
}

int selectedRule(HWND window)
{
    return ListView_GetNextItem(GetDlgItem(window, IDC_PORT_LIST), -1, LVNI_SELECTED);
}

void updateRuleActions(HWND window)
{
    const bool selected = selectedRule(window) >= 0;
    EnableWindow(GetDlgItem(window, IDC_PORT_EDIT), selected);
    EnableWindow(GetDlgItem(window, IDC_PORT_DELETE), selected);
}

void populateRules(HWND window, int selected)
{
    const auto list = GetDlgItem(window, IDC_PORT_LIST);
    const auto& rules = dialogState<Editor>(window).rules;
    ListView_DeleteAllItems(list);
    for (int row = 0; row < int(rules.size()); ++row) {
        const auto& rule = rules[row];
        LVITEMW item{};
        item.mask = LVIF_TEXT;
        item.iItem = row;
        item.pszText = const_cast<wchar_t*>(ruleNames[static_cast<size_t>(rule.kind)]);
        ListView_InsertItem(list, &item);
        auto entry = std::to_wstring(rule.entryPort);
        auto target = std::to_wstring(rule.targetPort);
        auto peer = rule.kind == RuleKind::Publish ? std::wstring(L"127.0.0.1（本机）") : rule.peer;
        ListView_SetItemText(list, row, 1, entry.data());
        ListView_SetItemText(list, row, 2, peer.data());
        ListView_SetItemText(list, row, 3, target.data());
    }
    if (selected >= 0 && !rules.empty()) {
        const int row = std::min(selected, int(rules.size()) - 1);
        ListView_SetItemState(list, row, LVIS_SELECTED | LVIS_FOCUSED, LVIS_SELECTED | LVIS_FOCUSED);
        ListView_EnsureVisible(list, row, FALSE);
    }
    updateRuleActions(window);
}

void editRule(HWND window, int index)
{
    auto& rules = dialogState<Editor>(window).rules;
    RuleEditor editor{rules, index, index < 0 ? Rule{} : rules[index]};
    const auto response = DialogBoxParamW(GetModuleHandleW(nullptr), MAKEINTRESOURCEW(IDD_PORT_RULE),
        window, ruleProcedure, reinterpret_cast<LPARAM>(&editor));
    if (response == -1) {
        throw std::runtime_error("Unable to open the port mapping form");
    }
    if (response == IDOK) {
        if (index < 0) {
            index = int(rules.size());
            rules.push_back(std::move(editor.rule));
        } else {
            rules[index] = std::move(editor.rule);
        }
        populateRules(window, index);
        SetFocus(GetDlgItem(window, IDC_PORT_LIST));
    }
}

void initializeList(HWND window)
{
    const auto list = GetDlgItem(window, IDC_PORT_LIST);
    ListView_SetExtendedListViewStyle(list, LVS_EX_FULLROWSELECT | LVS_EX_DOUBLEBUFFER);
    constexpr std::array headings{L"类型", L"入口端口", L"目标地址", L"目标端口"};
    constexpr std::array widths{87, 51, 95, 57};
    for (int index = 0; index < int(headings.size()); ++index) {
        RECT units{0, 0, widths[index], 0};
        MapDialogRect(window, &units);
        LVCOLUMNW column{};
        column.mask = LVCF_TEXT | LVCF_WIDTH;
        column.pszText = const_cast<wchar_t*>(headings[index]);
        column.cx = units.right;
        ListView_InsertColumn(list, index, &column);
    }
    populateRules(window, 0);
}

bool saveRules(HWND window, const Editor& editor)
{
    const auto updated = tunnelRules(editor.rules);
    if (updated != editor.previous.rules) {
        for (int index = 0; index < int(editor.rules.size()); ++index) {
            if (const auto* conflict = entryConflict(editor.rules, index, editor.rules[index])) {
                MessageBoxW(window, conflict, L"检查端口映射", MB_OK | MB_ICONWARNING);
                populateRules(window, index);
                SetFocus(GetDlgItem(window, IDC_PORT_LIST));
                return false;
            }
        }
    }
    saveServicesFile(editor.path, editor.previous, updated);
    return true;
}

INT_PTR CALLBACK mappingsProcedure(HWND window, UINT message, WPARAM wparam, LPARAM lparam)
{
    try {
        switch (message) {
        case WM_INITDIALOG:
            SetWindowLongPtrW(window, DWLP_USER, lparam);
            SetWindowTextW(window, dialogState<Editor>(window).title);
            initializeList(window);
            return TRUE;
        case WM_NOTIFY: {
            const auto& notification = *reinterpret_cast<const NMHDR*>(lparam);
            if (notification.idFrom == IDC_PORT_LIST && notification.code == LVN_ITEMCHANGED) {
                updateRuleActions(window);
            }
            if (notification.idFrom == IDC_PORT_LIST && notification.code == NM_DBLCLK && selectedRule(window) >= 0) {
                editRule(window, selectedRule(window));
            }
            break;
        }
        case WM_COMMAND: {
            auto& editor = dialogState<Editor>(window);
            const int selected = selectedRule(window);
            switch (LOWORD(wparam)) {
            case IDC_PORT_ADD:
                editRule(window, -1);
                return TRUE;
            case IDC_PORT_EDIT:
                if (selected >= 0) {
                    editRule(window, selected);
                }
                return TRUE;
            case IDC_PORT_DELETE:
                if (selected >= 0) {
                    editor.rules.erase(editor.rules.begin() + selected);
                    populateRules(window, selected);
                    SetFocus(GetDlgItem(window, IDC_PORT_LIST));
                }
                return TRUE;
            case IDOK:
                if (saveRules(window, editor)) {
                    EndDialog(window, IDOK);
                }
                return TRUE;
            case IDCANCEL:
                EndDialog(window, IDCANCEL);
                return TRUE;
            }
            break;
        }
        }
    } catch (const std::exception& error) {
        showError(window, L"无法完成端口映射操作", error);
        if (message == WM_INITDIALOG) {
            EndDialog(window, IDCANCEL);
        }
        return TRUE;
    }
    return FALSE;
}
}

void editPortMappings(HWND owner, const std::filesystem::path& path, LoginMode mode)
{
    INITCOMMONCONTROLSEX commonControls{sizeof(commonControls), ICC_LISTVIEW_CLASSES};
    if (!InitCommonControlsEx(&commonControls)) {
        throw std::runtime_error("Unable to initialize the port mapping list");
    }
    Editor editor{
        path, mode == LoginMode::Tailscale ? L"端口映射 · Tailscale" : L"端口映射 · Headscale",
        readServicesFile(path), {}};
    editor.rules = displayRules(editor.previous.rules);
    if (DialogBoxParamW(GetModuleHandleW(nullptr), MAKEINTRESOURCEW(IDD_PORT_MAPPINGS),
            owner, mappingsProcedure, reinterpret_cast<LPARAM>(&editor)) == -1) {
        throw std::runtime_error("Unable to open port mappings");
    }
}

#ifdef PORTABLE_HEADSCALE_TEST_BUILD
namespace {
struct DialogStep {
    bool ruleDialog;
    int command;
    int row{-1};
    RuleKind kind{RuleKind::Forward};
    unsigned entry{};
    const wchar_t* peer{L""};
    unsigned target{};
};

struct DialogScript {
    std::span<const DialogStep> steps;
    bool valid{true};
};

// The modal dialogs dispatch this timer on the GUI thread. Posted commands keep nested edits
// outside the timer callback and use the same handlers as button clicks.
thread_local DialogScript* activeScript{};

void CALLBACK runDialogStep(HWND, UINT, UINT_PTR, DWORD)
{
    const HWND window = GetActiveWindow();
    if (!window || !activeScript || activeScript->steps.empty()) {
        return;
    }
    const auto step = activeScript->steps.front();
    const int expectedControl = step.ruleDialog ? IDC_PORT_KIND : IDC_PORT_LIST;
    const auto control = GetDlgItem(window, expectedControl);
    if (!control) {
        return;
    }
    activeScript->steps = activeScript->steps.subspan(1);
    if (step.ruleDialog) {
        SetDlgItemTextW(window, IDC_PORT_ENTRY, L"65536");
        activeScript->valid = activeScript->valid && readPort(window, IDC_PORT_ENTRY) == 0;
        SendMessageW(control, CB_SETCURSEL, static_cast<WPARAM>(step.kind), 0);
        SendMessageW(window, WM_COMMAND, MAKEWPARAM(IDC_PORT_KIND, CBN_SELCHANGE), 0);
        SetDlgItemInt(window, IDC_PORT_ENTRY, step.entry, FALSE);
        SetDlgItemTextW(window, IDC_PORT_PEER, step.peer);
        if (step.target) {
            SetDlgItemInt(window, IDC_PORT_TARGET, step.target, FALSE);
        }
    } else if (step.row >= 0) {
        ListView_SetItemState(control, step.row, LVIS_SELECTED | LVIS_FOCUSED, LVIS_SELECTED | LVIS_FOCUSED);
        activeScript->valid = activeScript->valid && selectedRule(window) == step.row;
    }
    PostMessageW(window, WM_COMMAND, MAKEWPARAM(step.command, BN_CLICKED), 0);
}

bool runDialogScript(const std::filesystem::path& path, std::span<const DialogStep> steps)
{
    DialogScript script{steps};
    const auto timer = SetTimer(nullptr, 0, 25, runDialogStep);
    if (!timer) {
        return false;
    }
    activeScript = &script;
    try {
        editPortMappings(nullptr, path, LoginMode::Headscale);
    } catch (...) {
        KillTimer(nullptr, timer);
        activeScript = nullptr;
        throw;
    }
    KillTimer(nullptr, timer);
    activeScript = nullptr;
    return script.steps.empty() && script.valid;
}
}

bool portMappingsSelfTest()
{
    wchar_t directory[MAX_PATH]{};
    wchar_t temporary[MAX_PATH]{};
    const auto length = GetTempPathW(MAX_PATH, directory);
    if (!length || length >= MAX_PATH || !GetTempFileNameW(directory, L"tpm", 0, temporary)) {
        return false;
    }
    const auto deleteFile = [](const wchar_t* path) { DeleteFileW(path); };
    const std::unique_ptr<const wchar_t, decltype(deleteFile)> cleanup(temporary, deleteFile);
    const std::filesystem::path path(temporary);

    std::ofstream(path, std::ios::binary) << "\xEF\xBB\xBF# Existing rules\r\n"
        "forward 18080 100.64.0.10 8080\r\npublish 18888 8888\r\n";
    const auto previous = readServicesFile(path);
    if (previous.rules.forwards != std::vector<ForwardRule>{{18080, "100.64.0.10", 8080, false}}
        || previous.rules.publishes != std::vector<PublishRule>{{18888, 8888}}) {
        return false;
    }
    const std::array saveSteps{
        DialogStep{false, IDC_PORT_EDIT, 0},
        DialogStep{true, IDOK, -1, RuleKind::Forward, 18081, L"100.64.0.11", 8081},
        DialogStep{false, IDC_PORT_DELETE, 1},
        DialogStep{false, IDC_PORT_ADD},
        DialogStep{true, IDOK, -1, RuleKind::RemoteDesktop, 13389, L"100.64.0.12"},
        DialogStep{false, IDC_PORT_ADD},
        DialogStep{true, IDOK, -1, RuleKind::Publish, 18081, L"", 8889},
        DialogStep{false, IDOK}
    };
    if (!runDialogScript(path, saveSteps)) {
        return false;
    }
    const auto saved = readServicesFile(path);
    const Services expected{
        {{18081, "100.64.0.11", 8081, false}, {13389, "100.64.0.12", 3389, true}}, {{18081, 8889}}};
    if (saved.rules != expected || !saved.contents || !saved.contents->starts_with("\xEF\xBB\xBF# Existing rules")) {
        return false;
    }
    const std::array cancelSteps{DialogStep{false, IDC_PORT_DELETE, 0}, DialogStep{false, IDCANCEL}};
    if (!runDialogScript(path, cancelSteps) || readServicesFile(path).contents != saved.contents) {
        return false;
    }
    try {
        saveServicesFile(path, previous, {});
        return false;
    } catch (const std::runtime_error&) {
        return readServicesFile(path).contents == saved.contents;
    }
}
#endif
