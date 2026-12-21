#include "database.h"

#include <stdexcept>

QByteArray Result::bytes(int row, int field) const
{
    return QByteArray(PQgetvalue(rows.get(), row, field), PQgetlength(rows.get(), row, field));
}

QString Result::text(int row, int field) const { return QString::fromUtf8(bytes(row, field)); }
qint64 Result::number(int row, int field) const { return bytes(row, field).toLongLong(); }
bool Result::flag(int row, int field) const { return bytes(row, field) == "t"; }

Database::Database(const QByteArray &connectionInfo)
    : connection(nullptr, PQfinish)
{
    if (connectionInfo.isEmpty() && qEnvironmentVariableIsEmpty("PGDATABASE"))
        throw std::runtime_error("Укажи PostgreSQL через PEREKLIK_DATABASE_URL или PGDATABASE.");
    const char *names[] = {"connect_timeout", "dbname", nullptr};
    const char *values[] = {"5", connectionInfo.constData(), nullptr};
    connection.reset(PQconnectdbParams(names, values, 1));
    configure();
}

void Database::configure() const
{
    if (!connection || PQstatus(connection.get()) != CONNECTION_OK)
        throw std::runtime_error("Не удалось подключиться к PostgreSQL. Проверь параметры подключения.");
    if (PQsetClientEncoding(connection.get(), "UTF8") != 0)
        throw std::runtime_error("Не удалось установить кодировку PostgreSQL.");
    query("SET statement_timeout = '15s'");
    query("SET idle_in_transaction_session_timeout = '30s'");
    query("SET client_min_messages = warning");
    query("SET search_path = public");
}

Result Database::query(const char *sql, const QList<QByteArray> &values) const
{
    if (!inTransaction && PQstatus(connection.get()) != CONNECTION_OK) {
        PQreset(connection.get());
        configure();
    }
    QList<const char *> parameters;
    for (const auto &value : values)
        parameters.append(value.constData());
    auto *result = PQexecParams(connection.get(), sql, int(values.size()), nullptr,
        parameters.constData(), nullptr, nullptr, 0);
    if (!result || (PQresultStatus(result) != PGRES_TUPLES_OK && PQresultStatus(result) != PGRES_COMMAND_OK)) {
        const auto *state = result ? PQresultErrorField(result, PG_DIAG_SQLSTATE) : nullptr;
        const QByteArray code = state ? QByteArray(state) : QByteArray("connection");
        PQclear(result);
        throw std::runtime_error("Ошибка PostgreSQL (" + code.toStdString() + ").");
    }
    return Result(result);
}

void Database::rollback() const noexcept
{
    PQclear(PQexec(connection.get(), "ROLLBACK"));
    inTransaction = false;
}

void Database::startTransaction() const
{
    query("BEGIN");
    inTransaction = true;
    try {
        query("SELECT pg_advisory_xact_lock(1748351105, 1)");
    } catch (...) {
        rollback();
        throw;
    }
}

void Database::finishTransaction() const
{
    query("COMMIT");
    inTransaction = false;
}

Transaction::Transaction(const Database &database) : database(database)
{
    database.startTransaction();
}

Transaction::~Transaction()
{
    if (!committed) database.rollback();
}

void Transaction::commit()
{
    database.finishTransaction();
    committed = true;
}
