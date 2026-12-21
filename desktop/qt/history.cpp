#include "history.h"

#include <QDataStream>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QSaveFile>

namespace {
constexpr quint32 Magic = 0x434d4831;
constexpr qsizetype MaxEntrySize = 8192;
}

ChatHistory::ChatHistory(QString path) : path(std::move(path)) {}

bool ChatHistory::load(const std::function<void(const QString &)> &show) const
{
    QFile file(path);
    if (!file.exists())
        return true;
    if (!file.open(QIODevice::ReadOnly))
        return false;
    QDataStream input(&file);
    quint32 magic = 0;
    input >> magic;
    if (magic != Magic)
        return false;
    while (!file.atEnd()) {
        quint32 size = 0;
        input >> size;
        if (input.status() != QDataStream::Ok || size == 0 || size > MaxEntrySize)
            return false;
        QByteArray entry(size, '\0');
        if (input.readRawData(entry.data(), size) != static_cast<int>(size))
            return false;
        show(QString::fromUtf8(entry));
    }
    return true;
}

bool ChatHistory::append(const QString &entry) const
{
    const auto bytes = entry.toUtf8();
    if (bytes.isEmpty() || bytes.size() > MaxEntrySize)
        return false;
    if (!QDir().mkpath(QFileInfo(path).absolutePath()))
        return false;

    QSaveFile output(path);
    if (!output.open(QIODevice::WriteOnly)
        || !output.setPermissions(QFileDevice::ReadOwner | QFileDevice::WriteOwner))
        return false;

    QDataStream stream(&output);
    stream << Magic;
    const bool copied = load([&](const QString &previous) {
        const auto data = previous.toUtf8();
        stream << static_cast<quint32>(data.size());
        stream.writeRawData(data.constData(), data.size());
    });
    if (!copied)
        return false;
    stream << static_cast<quint32>(bytes.size());
    stream.writeRawData(bytes.constData(), bytes.size());
    return stream.status() == QDataStream::Ok && output.commit();
}
