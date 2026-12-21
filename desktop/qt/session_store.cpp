#include "session_store.h"

#include <QString>
#ifdef Q_OS_MACOS
#include <CoreFoundation/CoreFoundation.h>
#include <Security/Security.h>
#elif defined(Q_OS_WIN)
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <wincred.h>
#endif

namespace {
#ifdef Q_OS_MACOS
CFMutableDictionaryRef query(const QByteArray &origin)
{
    auto result = CFDictionaryCreateMutable(nullptr, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    const auto account = CFStringCreateWithBytes(nullptr, reinterpret_cast<const UInt8 *>(origin.constData()),
        origin.size(), kCFStringEncodingUTF8, false);
    CFDictionarySetValue(result, kSecClass, kSecClassGenericPassword);
    CFDictionarySetValue(result, kSecAttrService, CFSTR("local.linea.session"));
    CFDictionarySetValue(result, kSecAttrAccount, account);
    CFRelease(account);
    return result;
}
#elif defined(Q_OS_WIN)
std::wstring target(const QByteArray &origin)
{
    return QString("Linea/session/" + origin).toStdWString();
}
#endif
}

static QByteArray readSecret(const QByteArray &origin, bool *available = nullptr)
{
    QByteArray token;
    if (available)
        *available = false;
#ifdef Q_OS_MACOS
    const auto request = query(origin);
    CFDictionarySetValue(request, kSecReturnData, kCFBooleanTrue);
    CFTypeRef value = nullptr;
    const auto status = SecItemCopyMatching(request, &value);
    if (available)
        *available = status == errSecSuccess || status == errSecItemNotFound;
    if (status == errSecSuccess && value) {
        const auto data = static_cast<CFDataRef>(value);
        if (CFDataGetLength(data) > 0 && CFDataGetLength(data) <= 1024)
            token = QByteArray(reinterpret_cast<const char *>(CFDataGetBytePtr(data)), CFDataGetLength(data));
        CFRelease(value);
    }
    CFRelease(request);
#elif defined(Q_OS_WIN)
    const auto name = target(origin);
    PCREDENTIALW entry = nullptr;
    const bool found = CredReadW(name.c_str(), CRED_TYPE_GENERIC, 0, &entry);
    if (available)
        *available = found || GetLastError() == ERROR_NOT_FOUND;
    if (found) {
        if (entry->CredentialBlobSize > 0 && entry->CredentialBlobSize <= 1024)
            token = QByteArray(reinterpret_cast<const char *>(entry->CredentialBlob), entry->CredentialBlobSize);
        CredFree(entry);
    }
#endif
    return token;
}

static bool writeSecret(const QByteArray &origin, const QByteArray &token)
{
    if (token.isEmpty() || token.size() > 1024)
        return false;
#ifdef Q_OS_MACOS
    const auto request = query(origin);
    const auto data = CFDataCreate(nullptr, reinterpret_cast<const UInt8 *>(token.constData()), token.size());
    const void *keys[] = {kSecValueData};
    const void *values[] = {data};
    const auto update = CFDictionaryCreate(nullptr, keys, values, 1,
        &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    auto status = SecItemUpdate(request, update);
    if (status == errSecItemNotFound) {
        CFDictionarySetValue(request, kSecValueData, data);
        status = SecItemAdd(request, nullptr);
    }
    CFRelease(update);
    CFRelease(data);
    CFRelease(request);
    return status == errSecSuccess;
#elif defined(Q_OS_WIN)
    auto name = target(origin);
    auto blob = token;
    CREDENTIALW entry{};
    entry.Type = CRED_TYPE_GENERIC;
    entry.TargetName = name.data();
    entry.CredentialBlobSize = static_cast<DWORD>(blob.size());
    entry.CredentialBlob = reinterpret_cast<LPBYTE>(blob.data());
    entry.Persist = CRED_PERSIST_LOCAL_MACHINE;
    const auto success = CredWriteW(&entry, 0);
    SecureZeroMemory(blob.data(), blob.size());
    return success != 0;
#else
    return false;
#endif
}

void forgetSession(const QByteArray &origin)
{
#ifdef Q_OS_MACOS
    const auto request = query(origin);
    SecItemDelete(request);
    CFRelease(request);
#elif defined(Q_OS_WIN)
    CredDeleteW(target(origin).c_str(), CRED_TYPE_GENERIC, 0);
#endif
}

QByteArray loadSession(const QByteArray &origin)
{
    const auto token = readSecret(origin);
    return token.size() == 43 ? token : QByteArray();
}

bool saveSession(const QByteArray &origin, const QByteArray &token)
{
    return token.size() == 43 && writeSecret(origin, token);
}

QByteArray loadDevicePhrase(const QByteArray &profile)
{
    return readSecret("device/" + profile);
}

std::optional<QByteArray> loadDeviceKey(const QByteArray &profile)
{
    bool available = false;
    auto key = readSecret("e2ee-key/v1/" + profile, &available);
    if (!available)
        return std::nullopt;
    return key;
}

bool saveDeviceKey(const QByteArray &profile, QByteArray key)
{
    const bool saved = key.size() == 32 && writeSecret("e2ee-key/v1/" + profile, key);
#ifdef Q_OS_WIN
    SecureZeroMemory(key.data(), key.size());
#else
    volatile char *bytes = key.data();
    for (qsizetype i = 0; i < key.size(); ++i)
        bytes[i] = 0;
#endif
    return saved;
}
