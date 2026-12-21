#pragma once
#include <QByteArray>
#include <optional>

QByteArray loadSession(const QByteArray &origin);
bool saveSession(const QByteArray &origin, const QByteArray &token);
void forgetSession(const QByteArray &origin);
QByteArray loadDevicePhrase(const QByteArray &profile);
std::optional<QByteArray> loadDeviceKey(const QByteArray &profile);
bool saveDeviceKey(const QByteArray &profile, QByteArray key);
