#pragma once

#include <QByteArray>
#include <QList>
#include <QString>

struct Account {
    qint64 id = 0;
    QString name;
    QByteArray salt;
    QByteArray passwordHash;
    QString publicKey;
};

struct Session {
    QByteArray tokenHash;
    qint64 accountId = 0;
    qint64 expires = 0;
};

struct Message {
    qint64 id = 0;
    qint64 sender = 0;
    qint64 recipient = 0;
    QString body;
    QString clientId;
    qint64 created = 0;
    bool encrypted = false;
    qint64 edited = 0;
};

struct PendingMessage {
    qint64 sender = 0;
    qint64 recipient = 0;
    QString body;
    QString clientId;
    qint64 created = 0;
};

struct DialogState {
    qint64 accountId = 0;
    qint64 peer = 0;
    qint64 readThrough = 0;
    bool archived = false;
    bool pinned = false;
    bool contact = false;
};

struct MessagePin {
    qint64 first = 0;
    qint64 second = 0;
    qint64 messageId = 0;
};

struct ChatData {
    QList<Account> accounts;
    QList<Session> sessions;
    QList<Message> messages;
    QList<PendingMessage> outbox;
    QList<DialogState> dialogs;
    QList<MessagePin> pins;
};

struct RequestError {
    int status;
    QString text;
};
