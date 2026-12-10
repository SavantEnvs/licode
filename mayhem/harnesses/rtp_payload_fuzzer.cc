// Fuzzes erizo's RTP payload-descriptor parsers (RtpVP8Parser::parseVP8,
// RtpVP9Parser::parseVP9, RtpH264Parser::parseH264) as PacketCodecParser /
// LayerDetectorHandler call them on the payload of every incoming video packet.
//
// Input: byte 0 selects the parser (mod 3); the rest is the RTP payload. Every caller
// (LayerDetectorHandler::parseLayerInfoFrom*, Depacketizer, ExternalInput) hands the parser a
// pointer into a DataPacket's 1500-byte buffer, so the payload is staged there the same way.
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <memory>

#include "./MediaDefinitions.h"
#include "rtp/RtpH264Parser.h"
#include "rtp/RtpVP8Parser.h"
#include "rtp/RtpVP9Parser.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 1 || size > 1500) return -1;  // payloads come from 1500-byte DataPackets
  uint8_t selector = data[0] % 3;
  size_t len = size - 1;
  auto packet = std::make_shared<erizo::DataPacket>(0, reinterpret_cast<const char *>(data + 1),
                                                    static_cast<int>(len), erizo::VIDEO_PACKET, 0);
  unsigned char *payload = reinterpret_cast<unsigned char *>(packet->data);
  volatile int sink = 0;
  switch (selector) {
    case 0: {
      erizo::RtpVP8Parser parser;
      std::unique_ptr<erizo::RTPPayloadVP8> p(parser.parseVP8(payload, static_cast<int>(len)));
      if (p) sink += p->pictureID + p->tl0PicIdx + p->frameWidth + p->frameHeight + p->dataLength;
      break;
    }
    case 1: {
      erizo::RtpVP9Parser parser;
      std::unique_ptr<erizo::RTPPayloadVP9> p(parser.parseVP9(payload, static_cast<int>(len)));
      if (p) {
        sink += p->pictureID + p->spatialID + p->temporalID + p->dataLength;
        for (const auto &r : p->resolutions) sink += r.width + r.height;
      }
      break;
    }
    default: {
      erizo::RtpH264Parser parser;
      std::unique_ptr<erizo::RTPPayloadH264> p(parser.parseH264(payload, static_cast<int>(len)));
      if (p) {
        sink += p->dataLength + p->unpacked_data_len;
        for (unsigned i = 0; i < p->unpacked_data_len; i++) sink += p->unpacked_data[i];
      }
      break;
    }
  }
  return 0;
}
