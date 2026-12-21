#pragma once

#include "database.h"
#include "records.h"

#include <QJsonArray>
#include <QJsonObject>
#include <optional>

class ChatStore {
public:
    explicit ChatStore(const QByteArray &connectionInfo);
    void importLegacy(const QString &path, bool skipIfInitialized = false);

    std::optional<Account> findAccount(qint64 id) const;
    std::optional<Account> findAccount(const QString &name) const;
    std::optional<Account> findSession(const QByteArray &tokenHash, qint64 now) const;
    QString publicKey(qint64 id) const;
    Account startSession(Account account, const QByteArray &previous,
                         const QByteArray &tokenHash, qint64 now, qint64 expires);
    void endSession(const QByteArray &tokenHash);
    void publishKey(qint64 id, const QString &key);

    void queueMessage(const PendingMessage &message);
    void cancelMessage(qint64 sender, const QString &clientId);
    qint64 saveMessage(const PendingMessage &message, bool fromQueue);
    void deleteMessage(qint64 sender, qint64 id);
    void editMessage(qint64 id, const PendingMessage &replacement, qint64 expectedEdit);
    void setMessagePin(qint64 accountId, qint64 peer, qint64 id, bool pin);
    QJsonObject pinnedMessage(qint64 accountId, qint64 peer) const;
    bool canDelete(qint64 sender, qint64 recipient, qint64 id) const;
    QJsonArray outbox(qint64 sender) const;
    QJsonArray contacts(qint64 accountId) const;
    QJsonArray history(qint64 accountId, qint64 peer, qint64 before) const;
    void updateDialog(qint64 accountId, qint64 peer, const QString &action, qint64 value);

private:
    Database database;
    void insertAccount(const Account &row);
    void insertSession(const Session &row);
    void insertMessage(const Message &row);
    void insertPending(const PendingMessage &row);
};
