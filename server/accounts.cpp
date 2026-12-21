#include "storage.h"

#include <limits>

namespace {
std::optional<Account> readAccount(const Result &rows)
{
    if (rows.empty()) return std::nullopt;
    return Account{rows.number(0, 0), rows.text(0, 1), QByteArray::fromHex(rows.bytes(0, 2)),
        QByteArray::fromHex(rows.bytes(0, 3)), rows.text(0, 4)};
}
}

std::optional<Account> ChatStore::findAccount(qint64 id) const
{
    return readAccount(database.query(R"(
        SELECT id, name, encode(salt, 'hex'), encode(password_hash, 'hex'), public_key
        FROM accounts WHERE id = $1)", {QByteArray::number(id)}));
}

std::optional<Account> ChatStore::findAccount(const QString &name) const
{
    return readAccount(database.query(R"(
        SELECT id, name, encode(salt, 'hex'), encode(password_hash, 'hex'), public_key
        FROM accounts WHERE name = $1)", {name.toUtf8()}));
}

std::optional<Account> ChatStore::findSession(const QByteArray &tokenHash, qint64 now) const
{
    return readAccount(database.query(R"(
        SELECT a.id, a.name, encode(a.salt, 'hex'), encode(a.password_hash, 'hex'), a.public_key
        FROM sessions s JOIN accounts a ON a.id = s.account_id
        WHERE s.token_hash = decode($1, 'hex') AND s.expires > $2)",
        {tokenHash.toHex(), QByteArray::number(now)}));
}

QString ChatStore::publicKey(qint64 id) const
{
    const auto rows = database.query("SELECT public_key FROM accounts WHERE id = $1", {QByteArray::number(id)});
    return rows.empty() ? QString() : rows.text(0, 0);
}

void ChatStore::insertAccount(const Account &row)
{
    database.query(R"(INSERT INTO accounts (id, name, salt, password_hash, public_key)
        VALUES ($1, $2, decode($3, 'hex'), decode($4, 'hex'), nullif($5, '')))",
        {QByteArray::number(row.id), row.name.toUtf8(), row.salt.toHex(),
         row.passwordHash.toHex(), row.publicKey.toUtf8()});
}

void ChatStore::insertSession(const Session &row)
{
    database.query("INSERT INTO sessions VALUES (decode($1, 'hex'), $2, $3)",
        {row.tokenHash.toHex(), QByteArray::number(row.accountId), QByteArray::number(row.expires)});
}

Account ChatStore::startSession(Account account, const QByteArray &previous,
                                const QByteArray &tokenHash, qint64 now, qint64 expires)
{
    Transaction transaction(database);
    if (!account.id) {
        if (findAccount(account.name))
            throw RequestError{409, "Это имя уже занято."};
        const auto rows = database.query("SELECT coalesce(max(id), 0) FROM accounts");
        const auto lastId = rows.number(0, 0);
        if (lastId == std::numeric_limits<qint64>::max())
            throw RequestError{503, "Достигнут предел числа аккаунтов."};
        account.id = lastId + 1;
        insertAccount(account);
    }
    database.query("DELETE FROM sessions WHERE token_hash = decode($1, 'hex') OR expires <= $2",
        {previous.toHex(), QByteArray::number(now)});
    insertSession({tokenHash, account.id, expires});
    transaction.commit();
    return account;
}

void ChatStore::endSession(const QByteArray &tokenHash)
{
    database.query("DELETE FROM sessions WHERE token_hash = decode($1, 'hex')", {tokenHash.toHex()});
}

void ChatStore::publishKey(qint64 id, const QString &key)
{
    Transaction transaction(database);
    const auto account = findAccount(id);
    if (!account)
        throw RequestError{404, "Аккаунт не найден."};
    if (account->publicKey != key) {
        if (!account->publicKey.isEmpty())
            throw RequestError{409, "К аккаунту уже привязан другой ключ шифрования."};
        if (!database.query("SELECT id FROM accounts WHERE public_key = $1", {key.toUtf8()}).empty())
            throw RequestError{409, "Публичный ключ уже используется."};
        database.query("UPDATE accounts SET public_key = $1 WHERE id = $2", {key.toUtf8(), QByteArray::number(id)});
    }
    transaction.commit();
}
