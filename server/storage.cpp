#include "storage.h"
#include "legacy_storage.h"

#include <QFileInfo>
#include <QDir>
#include <QLockFile>
#include <stdexcept>

ChatStore::ChatStore(const QByteArray &connectionInfo) : database(connectionInfo)
{
    Transaction transaction(database);
    database.query(R"(
        CREATE TABLE IF NOT EXISTS accounts (
            id bigint PRIMARY KEY CHECK (id > 0),
            name text UNIQUE NOT NULL,
            salt bytea NOT NULL CHECK (octet_length(salt) = 16),
            password_hash bytea NOT NULL CHECK (octet_length(password_hash) = 32),
            public_key text UNIQUE CHECK (length(public_key) = 43)
        )
    )");
    database.query(R"(
        CREATE TABLE IF NOT EXISTS sessions (
            token_hash bytea PRIMARY KEY CHECK (octet_length(token_hash) = 32),
            account_id bigint NOT NULL REFERENCES accounts(id),
            expires bigint NOT NULL CHECK (expires > 0)
        )
    )");
    database.query(R"(
        CREATE TABLE IF NOT EXISTS messages (
            id bigint PRIMARY KEY CHECK (id > 0),
            sender bigint NOT NULL REFERENCES accounts(id),
            recipient bigint NOT NULL REFERENCES accounts(id),
            body bytea NOT NULL,
            client_id text NOT NULL,
            created bigint NOT NULL,
            encrypted boolean NOT NULL,
            edited bigint NOT NULL DEFAULT 0 CHECK (edited >= 0),
            UNIQUE (sender, client_id)
        )
    )");
    database.query(R"(
        CREATE TABLE IF NOT EXISTS outbox (
            position bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
            sender bigint NOT NULL REFERENCES accounts(id),
            recipient bigint NOT NULL REFERENCES accounts(id),
            body bytea NOT NULL,
            client_id text NOT NULL,
            created bigint NOT NULL,
            UNIQUE (sender, client_id)
        )
    )");
    database.query(R"(
        CREATE TABLE IF NOT EXISTS dialogs (
            account_id bigint NOT NULL REFERENCES accounts(id),
            peer bigint NOT NULL REFERENCES accounts(id),
            read_through bigint NOT NULL DEFAULT 0 CHECK (read_through >= 0),
            archived boolean NOT NULL DEFAULT false,
            pinned boolean NOT NULL DEFAULT false,
            contact boolean NOT NULL DEFAULT false,
            PRIMARY KEY (account_id, peer),
            CHECK (account_id <> peer)
        )
    )");
    database.query(R"(
        CREATE TABLE IF NOT EXISTS message_pins (
            first_id bigint NOT NULL REFERENCES accounts(id),
            second_id bigint NOT NULL REFERENCES accounts(id),
            message_id bigint UNIQUE NOT NULL REFERENCES messages(id),
            PRIMARY KEY (first_id, second_id),
            CHECK (first_id < second_id)
        )
    )");
    // Частичные индексы содержат только сообщения, видимые в истории.
    database.query("CREATE INDEX IF NOT EXISTS messages_sender_history ON messages (sender, recipient, id DESC) WHERE octet_length(body) > 0");
    database.query("CREATE INDEX IF NOT EXISTS messages_incoming ON messages (recipient, sender, id DESC) WHERE octet_length(body) > 0");
    database.query("CREATE INDEX IF NOT EXISTS sessions_expiry ON sessions (expires)");
    database.query("CREATE TABLE IF NOT EXISTS legacy_import (completed boolean PRIMARY KEY CHECK (completed))");
    transaction.commit();
}

void ChatStore::importLegacy(const QString &path, bool skipIfInitialized)
{
    // Перенос записей и отметка об импорте сохраняются одной транзакцией.
    Transaction transaction(database);
    if (database.query("SELECT EXISTS (SELECT 1 FROM accounts) OR EXISTS (SELECT 1 FROM legacy_import)").flag(0, 0)) {
        if (skipIfInitialized) {
            transaction.commit();
            return;
        }
        throw std::runtime_error("Импорт возможен только в пустую базу «Переклика».");
    }
    const QFileInfo source(path);
    QLockFile lock(source.dir().filePath("chat.lock"));
    if (!lock.tryLock(0))
        throw std::runtime_error("Файл chat.dat используется. Останови прежний сервер.");
    const auto legacy = readLegacyStorage(source.absoluteFilePath());
    for (const auto &row : legacy.accounts)
        insertAccount(row);
    for (const auto &row : legacy.sessions)
        insertSession(row);
    for (const auto &row : legacy.messages)
        insertMessage(row);
    for (const auto &row : legacy.outbox)
        insertPending(row);
    for (const auto &row : legacy.dialogs)
        database.query(R"(INSERT INTO dialogs (account_id, peer, read_through, archived, pinned, contact)
            VALUES ($1, $2, $3, $4, $5, $6))",
            {QByteArray::number(row.accountId), QByteArray::number(row.peer), QByteArray::number(row.readThrough),
             row.archived ? "true" : "false", row.pinned ? "true" : "false", row.contact ? "true" : "false"});
    for (const auto &row : legacy.pins)
        database.query("INSERT INTO message_pins VALUES ($1, $2, $3)",
            {QByteArray::number(row.first), QByteArray::number(row.second), QByteArray::number(row.messageId)});
    database.query("INSERT INTO legacy_import VALUES (true)");
    transaction.commit();
    qInfo("Импортировано: аккаунты %lld, сессии %lld, сообщения %lld, очередь %lld, настройки диалогов %lld, закрепления %lld",
        static_cast<long long>(legacy.accounts.size()), static_cast<long long>(legacy.sessions.size()),
        static_cast<long long>(legacy.messages.size()),
        static_cast<long long>(legacy.outbox.size()), static_cast<long long>(legacy.dialogs.size()),
        static_cast<long long>(legacy.pins.size()));
}
