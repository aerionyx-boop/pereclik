#include "protocol.h"

#include <QStringDecoder>
#include <QUuid>

namespace ChatProtocol {
Frame decode(const QByteArray &line)
{
    if (line.size() < IdLength + 2 || line.size() > MaxFrameBytes || !line.endsWith('\n'))
        return {};
    const QByteArray id = line.mid(1, IdLength);
    const QUuid uuid = QUuid::fromString(QString::fromLatin1(id));
    if (uuid.isNull() || uuid.toByteArray(QUuid::WithoutBraces) != id)
        return {};
    if (line.front() == 'A' && line.size() == IdLength + 2)
        return {FrameType::Acknowledgement, id, {}};
    if (line.front() != 'M' || line.at(IdLength + 1) != ' ' || line.size() <= IdLength + 3)
        return {};
    QStringDecoder decoder(QStringDecoder::Utf8);
    const QString text = decoder(QByteArrayView(line).sliced(IdLength + 2, line.size() - IdLength - 3));
    if (decoder.hasError() || text.contains('\r') || text.trimmed().isEmpty())
        return {};
    return {FrameType::Message, id, text};
}

QByteArray encodeMessage(const QByteArray &id, const QByteArray &text)
{
    return 'M' + id + ' ' + text + '\n';
}

QByteArray encodeAcknowledgement(const QByteArray &id)
{
    return 'A' + id + '\n';
}
}
