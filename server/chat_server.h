#pragma once

#include "storage.h"

#include <QHash>
#include <QHttpServerRequest>
#include <QHttpServerResponse>
#include <QMap>

using Fields = QMap<QString, QString>;

class ChatServer {
public:
    static constexpr int MaxRequestBytes = 32768;

    explicit ChatServer(ChatStore &store);
    QHttpServerResponse handle(const QHttpServerRequest &request);

private:
    ChatStore &store;
    QHash<QString, QPair<qint64, int>> requestLimits;

    void rate(const QHttpServerRequest &request, const QString &action, int limit);
    QHttpServerResponse authenticate(const QHttpServerRequest &request, const Fields &input,
                                    const QByteArray &previous, bool api, bool registration);
};
