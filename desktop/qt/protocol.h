#pragma once

#include <QByteArray>
#include <QString>

namespace ChatProtocol {
constexpr qsizetype MaxMessageBytes = 4096;
constexpr qsizetype IdLength = 36;
constexpr qsizetype MaxFrameBytes = 1 + IdLength + 1 + MaxMessageBytes + 1;

enum class FrameType { Invalid, Message, Acknowledgement };

struct Frame {
    FrameType type = FrameType::Invalid;
    QByteArray id;
    QString text;
};

Frame decode(const QByteArray &line);
QByteArray encodeMessage(const QByteArray &id, const QByteArray &text);
QByteArray encodeAcknowledgement(const QByteArray &id);
}
