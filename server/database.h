#pragma once

#include <QByteArray>
#include <QList>
#include <QString>
#include <libpq-fe.h>
#include <memory>

class Result {
public:
    explicit Result(PGresult *value) : rows(value, PQclear) {}

    bool empty() const { return size() == 0; }
    int size() const { return PQntuples(rows.get()); }
    QByteArray bytes(int row, int field) const;
    QString text(int row, int field) const;
    qint64 number(int row, int field) const;
    bool flag(int row, int field) const;

private:
    std::unique_ptr<PGresult, decltype(&PQclear)> rows;
};

class Database {
public:
    explicit Database(const QByteArray &connectionInfo);

    Result query(const char *sql, const QList<QByteArray> &values = {}) const;
private:
    friend class Transaction;
    void startTransaction() const;
    void finishTransaction() const;
    void rollback() const noexcept;
    void configure() const;

    std::unique_ptr<PGconn, decltype(&PQfinish)> connection;
    mutable bool inTransaction = false;
};

class Transaction {
public:
    explicit Transaction(const Database &database);
    ~Transaction();

    Transaction(const Transaction &) = delete;
    Transaction &operator=(const Transaction &) = delete;
    void commit();

private:
    const Database &database;
    bool committed = false;
};
