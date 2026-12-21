#include "storage.h"

#include <QDateTime>
#include <limits>

namespace {
QByteArray number(qint64 value) { return QByteArray::number(value); }
QByteArray encodedBody(const QString &body) { return body.toUtf8().toHex(); }

QString bodyAt(const Result &rows, int row, int field)
{
    return QString::fromUtf8(QByteArray::fromHex(rows.bytes(row, field)));
}

QJsonObject messageRow(const Result &rows, int row)
{
    return {{"id", rows.number(row, 0)}, {"sender", rows.number(row, 1)}, {"body", bodyAt(rows, row, 2)},
        {"created", rows.number(row, 3)}, {"client_id", rows.text(row, 4)}, {"encrypted", rows.flag(row, 5)},
        {"edited", rows.number(row, 6)}};
}

constexpr auto Delivered = "SELECT id, recipient, encode(body, 'hex') FROM messages WHERE sender = $1 AND client_id = $2";
constexpr auto Queued = "SELECT recipient, encode(body, 'hex') FROM outbox WHERE sender = $1 AND client_id = $2";
}

void ChatStore::insertPending(const PendingMessage &row)
{
    database.query(R"(INSERT INTO outbox (sender, recipient, body, client_id, created)
        VALUES ($1, $2, decode($3, 'hex'), $4, $5))",
        {number(row.sender), number(row.recipient), encodedBody(row.body), row.clientId.toUtf8(), number(row.created)});
}

void ChatStore::insertMessage(const Message &row)
{
    database.query(R"(INSERT INTO messages (id, sender, recipient, body, client_id, created, encrypted, edited)
        VALUES ($1, $2, $3, decode($4, 'hex'), $5, $6, $7, $8))",
        {number(row.id), number(row.sender), number(row.recipient), encodedBody(row.body), row.clientId.toUtf8(),
         number(row.created), row.encrypted ? "true" : "false", number(row.edited)});
}

void ChatStore::updateDialog(qint64 accountId, qint64 peer, const QString &action, qint64 value)
{
    Transaction transaction(database);
    if (accountId == peer || !findAccount(peer))
        throw RequestError{404, "Собеседник не найден."};
    const QList<QByteArray> parameters{number(accountId), number(peer), number(value)};
    if (action == "read") {
        const auto dialog = database.query("SELECT read_through FROM dialogs WHERE account_id = $1 AND peer = $2",
            {parameters[0], parameters[1]});
        if (value > (dialog.empty() ? 0 : dialog.number(0, 0))) {
            if (database.query("SELECT id FROM messages WHERE recipient = $1 AND sender = $2 AND id = $3", parameters).empty())
                throw RequestError{404, "Сообщение не найдено."};
            database.query(R"(INSERT INTO dialogs (account_id, peer, read_through) VALUES ($1, $2, $3)
                ON CONFLICT (account_id, peer) DO UPDATE SET read_through = excluded.read_through)", parameters);
        }
    } else {
        const char *sql = nullptr;
        if (action == "archive")
            sql = R"(INSERT INTO dialogs (account_id, peer, archived) VALUES ($1, $2, $3)
                ON CONFLICT (account_id, peer) DO UPDATE SET archived = excluded.archived)";
        if (action == "pin")
            sql = R"(INSERT INTO dialogs (account_id, peer, pinned) VALUES ($1, $2, $3)
                ON CONFLICT (account_id, peer) DO UPDATE SET pinned = excluded.pinned)";
        if (action == "contact")
            sql = R"(INSERT INTO dialogs (account_id, peer, contact) VALUES ($1, $2, $3)
                ON CONFLICT (account_id, peer) DO UPDATE SET contact = excluded.contact)";
        if (!sql || (value != 0 && value != 1))
            throw RequestError{400, "Недопустимое действие с диалогом."};
        database.query(sql, {parameters[0], parameters[1], value ? "true" : "false"});
    }
    transaction.commit();
}

void ChatStore::queueMessage(const PendingMessage &message)
{
    Transaction transaction(database);
    if (!findAccount(message.recipient) || publicKey(message.sender).isEmpty())
        throw RequestError{409, "Нет ключа отправителя или аккаунт собеседника недоступен."};

    const QList<QByteArray> key{number(message.sender), message.clientId.toUtf8()};
    const auto sent = database.query(Delivered, key);
    const auto pending = database.query(Queued, key);
    if (!sent.empty()) {
        if (sent.number(0, 1) != message.recipient)
            throw RequestError{409, "Идентификатор уже использован."};
    } else if (!pending.empty()) {
        if (pending.number(0, 0) != message.recipient || bodyAt(pending, 0, 1) != message.body)
            throw RequestError{409, "Идентификатор уже использован."};
    } else {
        // Считаем только сообщения, которые ещё можно отправить.
        const auto count = database.query("SELECT count(*) FROM outbox WHERE sender = $1 AND octet_length(body) > 0", {key[0]});
        if (count.number(0, 0) >= 100)
            throw RequestError{409, "В очереди уже 100 сообщений. Отмени одно из ожидающих сообщений."};
        insertPending(message);
    }
    transaction.commit();
}

void ChatStore::cancelMessage(qint64 sender, const QString &clientId)
{
    Transaction transaction(database);
    if (database.query(R"(UPDATE outbox SET body = ''::bytea
        WHERE sender = $1 AND client_id = $2 AND octet_length(body) > 0 RETURNING sender)",
        {number(sender), clientId.toUtf8()}).empty())
        throw RequestError{404, "Сообщение уже отправлено или отменено."};
    transaction.commit();
}

qint64 ChatStore::saveMessage(const PendingMessage &message, bool fromQueue)
{
    Transaction transaction(database);
    if (publicKey(message.sender).isEmpty() || publicKey(message.recipient).isEmpty())
        throw RequestError{409, "Оба собеседника должны настроить ключи шифрования."};

    const QList<QByteArray> key{number(message.sender), message.clientId.toUtf8()};
    const auto pending = database.query(Queued, key);
    if (fromQueue) {
        if (pending.empty() || pending.number(0, 0) != message.recipient || pending.bytes(0, 1).isEmpty())
            throw RequestError{409, "Сообщение уже отправлено или отменено."};
    } else if (!pending.empty()) {
        throw RequestError{409, "Сообщение уже ожидает в очереди."};
    }

    const auto sent = database.query(Delivered, key);
    if (!sent.empty()) {
        // Повтор той же отправки возвращает прежний id; пара sender и client_id уникальна.
        const auto body = bodyAt(sent, 0, 2);
        if (sent.number(0, 1) != message.recipient || (!body.isEmpty() && body != message.body))
            throw RequestError{409, "Идентификатор уже использован."};
        transaction.commit();
        return sent.number(0, 0);
    }

    const auto rows = database.query("SELECT coalesce(max(id), 0) FROM messages");
    const auto lastId = rows.number(0, 0);
    if (lastId == std::numeric_limits<qint64>::max())
        throw RequestError{503, "Достигнут предел числа сообщений."};
    const auto id = lastId + 1;
    if (fromQueue)
        database.query("DELETE FROM outbox WHERE sender = $1 AND client_id = $2", key);
    insertMessage({id, message.sender, message.recipient, message.body, message.clientId, message.created, true});
    transaction.commit();
    return id;
}

void ChatStore::deleteMessage(qint64 sender, qint64 id)
{
    Transaction transaction(database);
    if (database.query(R"(UPDATE messages SET body = ''::bytea
        WHERE sender = $1 AND id = $2 AND octet_length(body) > 0 RETURNING id)", {number(sender), number(id)}).empty())
        throw RequestError{404, "Сообщение недоступно для удаления."};
    database.query("DELETE FROM message_pins WHERE message_id = $1", {number(id)});
    transaction.commit();
}

void ChatStore::editMessage(qint64 id, const PendingMessage &replacement, qint64 expectedEdit)
{
    Transaction transaction(database);
    const auto rows = database.query(R"(SELECT encode(body, 'hex'), edited FROM messages
        WHERE id = $1 AND sender = $2 AND recipient = $3 AND client_id = $4
        AND encrypted AND octet_length(body) > 0)",
        {number(id), number(replacement.sender), number(replacement.recipient), replacement.clientId.toUtf8()});
    if (rows.empty())
        throw RequestError{404, "Сообщение недоступно для редактирования."};
    if (bodyAt(rows, 0, 0) != replacement.body) {
        const auto edited = rows.number(0, 1);
        // Номер правки защищает от перезаписи текста, который успели изменить.
        if (edited != expectedEdit)
            throw RequestError{409, "Сообщение уже изменилось. Открой его заново."};
        if (edited == std::numeric_limits<qint64>::max())
            throw RequestError{409, "Достигнут предел числа изменений."};
        database.query("UPDATE messages SET body = decode($2, 'hex'), edited = $3 WHERE id = $1",
            {number(id), encodedBody(replacement.body), number(qMax(QDateTime::currentMSecsSinceEpoch(), edited + 1))});
    }
    transaction.commit();
}

void ChatStore::setMessagePin(qint64 accountId, qint64 peer, qint64 id, bool pin)
{
    Transaction transaction(database);
    // У обоих участников один ключ диалога: меньший идентификатор идёт первым.
    const qint64 first = qMin(accountId, peer);
    const qint64 second = qMax(accountId, peer);
    const QList<QByteArray> values{number(first), number(second), number(id)};
    if (database.query(R"(SELECT id FROM messages WHERE id = $3 AND octet_length(body) > 0
        AND ((sender = $1 AND recipient = $2) OR (sender = $2 AND recipient = $1)))", values).empty())
        throw RequestError{404, "Сообщение недоступно для закрепления."};
    if (pin)
        database.query(R"(INSERT INTO message_pins VALUES ($1, $2, $3)
            ON CONFLICT (first_id, second_id) DO UPDATE SET message_id = excluded.message_id)", values);
    else
        database.query("DELETE FROM message_pins WHERE first_id = $1 AND second_id = $2 AND message_id = $3", values);
    transaction.commit();
}

QJsonObject ChatStore::pinnedMessage(qint64 accountId, qint64 peer) const
{
    const auto rows = database.query(R"(SELECT m.id, m.sender, encode(m.body, 'hex'), m.created, m.client_id, m.encrypted, m.edited
        FROM message_pins p JOIN messages m ON m.id = p.message_id WHERE p.first_id = $1 AND p.second_id = $2)",
        {number(qMin(accountId, peer)), number(qMax(accountId, peer))});
    return rows.empty() ? QJsonObject() : messageRow(rows, 0);
}

bool ChatStore::canDelete(qint64 sender, qint64 recipient, qint64 id) const
{
    return !database.query(R"(SELECT id FROM messages
        WHERE sender = $1 AND recipient = $2 AND id = $3 AND octet_length(body) > 0)",
        {number(sender), number(recipient), number(id)}).empty();
}

QJsonArray ChatStore::outbox(qint64 sender) const
{
    const auto pending = database.query(R"(
        SELECT o.recipient, o.client_id, encode(o.body, 'hex'), o.created, a.public_key
        FROM outbox o JOIN accounts a ON a.id = o.recipient
        WHERE o.sender = $1 AND octet_length(o.body) > 0 ORDER BY o.position
    )", {number(sender)});
    QJsonArray rows;
    for (int i = 0; i < pending.size(); ++i)
        rows.append(QJsonObject{{"peer", pending.number(i, 0)}, {"client_id", pending.text(i, 1)},
            {"body", bodyAt(pending, i, 2)}, {"created", pending.number(i, 3)}, {"public_key", pending.text(i, 4)}});
    return rows;
}

QJsonArray ChatStore::contacts(qint64 accountId) const
{
    // Один запрос читает историю, очередь и отметки из общего снимка БД.
    // Сортировка сначала учитывает закрепление, затем время, очередь и порядковые номера.
    const auto dialogs = database.query(R"(
        WITH active AS (
            SELECT id, sender, recipient, body, created, encrypted
            FROM messages WHERE sender = $1 AND octet_length(body) > 0
            UNION ALL
            SELECT id, sender, recipient, body, created, encrypted
            FROM messages WHERE recipient = $1 AND sender <> $1 AND octet_length(body) > 0
        ), waiting AS (
            SELECT recipient, sender, position, created
            FROM outbox WHERE sender = $1 AND octet_length(body) > 0
        ), candidates AS (
            SELECT CASE WHEN sender = $1 THEN recipient ELSE sender END AS peer,
                sender, created, false AS queued, id AS ordering, encrypted,
                CASE WHEN encrypted THEN ''::bytea ELSE body END AS preview
            FROM active
            UNION ALL
            SELECT recipient, sender, created, true, position, true, ''::bytea FROM waiting
            UNION ALL
            SELECT peer, 0, 0, false, 0, false, ''::bytea FROM dialogs WHERE account_id = $1 AND contact
        ), latest AS (
            SELECT DISTINCT ON (peer) * FROM candidates ORDER BY peer, created DESC, queued DESC, ordering DESC
        ), unread AS (
            SELECT m.sender AS peer, count(*) AS total
            FROM active m LEFT JOIN dialogs d ON d.account_id = $1 AND d.peer = m.sender
            WHERE m.recipient = $1 AND m.id > coalesce(d.read_through, 0) GROUP BY m.sender
        )
        SELECT l.peer, a.name, encode(l.preview, 'hex'), l.created, l.sender, l.encrypted, l.queued,
            EXISTS (SELECT 1 FROM waiting w WHERE w.recipient = l.peer), coalesce(u.total, 0),
            coalesce(d.read_through, 0), coalesce(d.archived, false), coalesce(d.pinned, false), coalesce(d.contact, false)
        FROM latest l JOIN accounts a ON a.id = l.peer
        LEFT JOIN dialogs d ON d.account_id = $1 AND d.peer = l.peer
        LEFT JOIN unread u ON u.peer = l.peer
        ORDER BY coalesce(d.pinned, false) DESC, l.created DESC, l.queued DESC, l.ordering DESC, l.peer DESC
    )", {number(accountId)});

    QJsonArray rows;
    for (int i = 0; i < dialogs.size(); ++i)
        rows.append(QJsonObject{{"id", dialogs.number(i, 0)}, {"name", dialogs.text(i, 1)}, {"body", bodyAt(dialogs, i, 2)},
            {"created", dialogs.number(i, 3)}, {"sender", dialogs.number(i, 4)}, {"encrypted", dialogs.flag(i, 5)},
            {"queued", dialogs.flag(i, 6)}, {"pending", dialogs.flag(i, 7)}, {"unread", dialogs.number(i, 8)},
            {"read_through", dialogs.number(i, 9)}, {"archived", dialogs.flag(i, 10)},
            {"pinned", dialogs.flag(i, 11)}, {"contact", dialogs.flag(i, 12)}});
    return rows;
}

QJsonArray ChatStore::history(qint64 accountId, qint64 peer, qint64 before) const
{
    const auto messages = database.query(R"(
        SELECT id, sender, encode(body, 'hex'), created, client_id, encrypted, edited,
               id <= coalesce(d.read_through, 0)
        FROM messages LEFT JOIN dialogs d ON d.account_id = $2 AND d.peer = $1
        WHERE ((sender = $1 AND recipient = $2) OR (sender = $2 AND recipient = $1))
        AND ($3::bigint = 0 OR id < $3) AND octet_length(body) > 0
        ORDER BY id DESC LIMIT 200
    )", {number(accountId), number(peer), number(before)});

    QJsonArray rows;
    for (int i = messages.size() - 1; i >= 0; --i) {
        auto row = messageRow(messages, i);
        if (messages.number(i, 1) == accountId)
            row.insert("read", messages.flag(i, 7));
        rows.append(row);
    }
    return rows;
}
