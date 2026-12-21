#include "legacy_storage.h"

#include <QDataStream>
#include <QFile>
#include <QHash>
#include <QSet>
#include <algorithm>
#include <stdexcept>
#include <type_traits>
#include <utility>

namespace {
constexpr quint64 FileSignature = 0x504552454B4C494B;
constexpr quint32 FileVersion = 3;

void readRecord(QDataStream &stream, Account &a)
{
    stream >> a.id >> a.name >> a.salt >> a.passwordHash >> a.publicKey;
}

void readRecord(QDataStream &stream, Session &s)
{
    stream >> s.tokenHash >> s.accountId >> s.expires;
}

void readRecord(QDataStream &stream, Message &m, quint32 version)
{
    stream >> m.id >> m.sender >> m.recipient >> m.body >> m.clientId >> m.created >> m.encrypted;
    if (version >= 3)
        stream >> m.edited;
}

void readRecord(QDataStream &stream, PendingMessage &m)
{
    stream >> m.sender >> m.recipient >> m.body >> m.clientId >> m.created;
}

void readRecord(QDataStream &stream, DialogState &dialog)
{
    stream >> dialog.accountId >> dialog.peer >> dialog.readThrough
           >> dialog.archived >> dialog.pinned >> dialog.contact;
}

void readRecord(QDataStream &stream, MessagePin &pin)
{
    stream >> pin.first >> pin.second >> pin.messageId;
}

template <typename Record>
QList<Record> readRecords(QDataStream &stream, quint32 version)
{
    quint32 count = 0;
    stream >> count;
    if (stream.status() != QDataStream::Ok || count > stream.device()->bytesAvailable() / 8)
        throw std::runtime_error("Invalid record count");
    QList<Record> records;
    for (quint32 i = 0; i < count; ++i) {
        Record record;
        if constexpr (std::is_same_v<Record, Message>)
            readRecord(stream, record, version);
        else
            readRecord(stream, record);
        if (stream.status() != QDataStream::Ok)
            throw std::runtime_error("Invalid data record");
        records.append(std::move(record));
    }
    return records;
}

bool validRecords(const ChatData &data)
{
    QSet<qint64> accountIds;
    QSet<QString> names;
    QSet<QString> publicKeys;
    qint64 lastId = 0;
    for (const auto &account : data.accounts) {
        if (account.id <= lastId || account.name.isEmpty() || names.contains(account.name) ||
            account.salt.size() != 16 || account.passwordHash.size() != 32 ||
            (!account.publicKey.isEmpty() &&
             (account.publicKey.size() != 43 || publicKeys.contains(account.publicKey))))
            return false;
        lastId = account.id;
        accountIds.insert(account.id);
        names.insert(account.name);
        if (!account.publicKey.isEmpty())
            publicKeys.insert(account.publicKey);
    }

    QSet<QByteArray> tokens;
    for (const auto &session : data.sessions) {
        if (session.tokenHash.size() != 32 || session.expires <= 0 ||
            !accountIds.contains(session.accountId) || tokens.contains(session.tokenHash))
            return false;
        tokens.insert(session.tokenHash);
    }

    QSet<QPair<qint64, QString>> identifiers;
    lastId = 0;
    for (const auto &message : data.messages) {
        const auto key = qMakePair(message.sender, message.clientId);
        if (message.id <= lastId || message.edited < 0 || !accountIds.contains(message.sender) ||
            !accountIds.contains(message.recipient) || identifiers.contains(key))
            return false;
        lastId = message.id;
        identifiers.insert(key);
    }
    for (const auto &message : data.outbox) {
        const auto key = qMakePair(message.sender, message.clientId);
        if (!accountIds.contains(message.sender) || !accountIds.contains(message.recipient) ||
            identifiers.contains(key))
            return false;
        identifiers.insert(key);
    }
    QSet<QPair<qint64, qint64>> dialogIds;
    for (const auto &dialog : data.dialogs) {
        const auto key = qMakePair(dialog.accountId, dialog.peer);
        if (dialog.accountId == dialog.peer || !accountIds.contains(dialog.accountId)
            || !accountIds.contains(dialog.peer) || dialog.readThrough < 0
            || dialog.readThrough > lastId || dialogIds.contains(key))
            return false;
        dialogIds.insert(key);
    }
    QSet<QPair<qint64, qint64>> pinnedDialogs;
    for (const auto &pin : data.pins) {
        const auto dialog = qMakePair(pin.first, pin.second);
        const auto message = std::lower_bound(data.messages.cbegin(), data.messages.cend(), pin.messageId,
            [](const Message &row, qint64 id) { return row.id < id; });
        if (pin.first >= pin.second || pinnedDialogs.contains(dialog) || message == data.messages.cend()
            || message->id != pin.messageId || message->body.isEmpty()
            || (qMakePair(message->sender, message->recipient) != dialog
                && qMakePair(message->recipient, message->sender) != dialog))
            return false;
        pinnedDialogs.insert(dialog);
    }
    return true;
}
}

ChatData readLegacyStorage(const QString &filePath)
{
    QFile file(filePath);
    if (!file.open(QIODevice::ReadOnly))
        throw std::runtime_error("Cannot open chat.dat");

    QDataStream stream(&file);
    stream.setVersion(QDataStream::Qt_6_0);
    quint64 signature = 0;
    quint32 version = 0;
    stream >> signature >> version;
    if (signature != FileSignature || version < 1 || version > FileVersion)
        throw std::runtime_error("Unsupported chat.dat format");

    ChatData loaded;
    loaded.accounts = readRecords<Account>(stream, version);
    loaded.sessions = readRecords<Session>(stream, version);
    loaded.messages = readRecords<Message>(stream, version);
    loaded.outbox = readRecords<PendingMessage>(stream, version);
    if (version >= 2)
        loaded.dialogs = readRecords<DialogState>(stream, version);
    if (version >= 3)
        loaded.pins = readRecords<MessagePin>(stream, version);
    if (stream.status() != QDataStream::Ok || !stream.atEnd() || !validRecords(loaded))
        throw std::runtime_error("Invalid chat.dat contents");
    if (version == 1) {
        QHash<QPair<qint64, qint64>, qint64> history;
        for (const auto &message : loaded.messages)
            if (message.sender != message.recipient && !message.body.isEmpty())
                history.insert(qMakePair(message.recipient, message.sender), message.id);
        for (auto dialog = history.cbegin(); dialog != history.cend(); ++dialog)
            loaded.dialogs.append({dialog.key().first, dialog.key().second, dialog.value()});
    }
    return loaded;
}
