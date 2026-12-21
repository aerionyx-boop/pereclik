#pragma once

#include <QJsonArray>
#include <QString>

QString page(const QString &body, const QString &appearance, bool refresh);
QString authPage(bool registration, const QString &error = {});
QByteArray chatUrl(qint64 peer);
QString style(const QByteArray &value);
QString timeline(const QJsonArray &rows, qint64 self, qint64 peer, qint64 before);
QString workspace(qint64 self, const QString &name, qint64 peer, const QString &peerName,
                  const QJsonArray &contacts, const QString &panel, const QString &filter,
                  const QString &appearance);
