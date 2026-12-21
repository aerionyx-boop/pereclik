#pragma once

#include <QString>
#include <functional>

class ChatHistory {
public:
    explicit ChatHistory(QString path);
    bool load(const std::function<void(const QString &)> &show) const;
    bool append(const QString &entry) const;

private:
    QString path;
};
