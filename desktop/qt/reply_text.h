#pragma once

#include <QString>
#include <QStringList>

namespace ReplyText {
struct Parts {
    QString body, author, excerpt, prefix;
};

inline Parts split(const QString &text)
{
    const QString replyHeading = "Ответ для ";
    const QString quoteHeading = "Цитата от ";
    const auto heading = text.startsWith(replyHeading) ? replyHeading : quoteHeading;
    if (!text.startsWith(heading)) return {text, {}, {}, {}};
    const auto lineEnd = text.indexOf('\n');
    const auto divider = text.indexOf("\n\n");
    if (lineEnd <= heading.size() || divider <= lineEnd) return {text, {}, {}, {}};
    const auto author = text.mid(heading.size(), lineEnd - heading.size());
    if (!author.startsWith('@') || author.size() > 25 || author.contains(' ')) return {text, {}, {}, {}};
    QStringList lines;
    for (const auto &line : text.mid(lineEnd + 1, divider - lineEnd - 1).split('\n')) {
        if (!line.startsWith("> ")) return {text, {}, {}, {}};
        lines.append(line.mid(2));
    }
    const auto excerpt = lines.join('\n');
    if (excerpt.trimmed().isEmpty()) return {text, {}, {}, {}};
    return {text.mid(divider + 2), author, excerpt, text.left(divider + 2)};
}

inline QString prefix(const QString &author, QString excerpt, bool selected)
{
    excerpt = excerpt.trimmed();
    if (!selected && excerpt.size() > 160) {
        const qsizetype limit = excerpt.at(159).isHighSurrogate() ? 159 : 160;
        excerpt = excerpt.left(limit).trimmed() + "…";
    }
    excerpt.replace("\r\n", "\n");
    excerpt.replace('\r', '\n');
    excerpt.replace("\n", "\n> ");
    return (selected ? "Цитата от " : "Ответ для ") + author + "\n> " + excerpt + "\n\n";
}
}
