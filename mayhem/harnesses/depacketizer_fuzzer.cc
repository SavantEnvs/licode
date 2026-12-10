// Fuzzes erizo's RTP depacketizers (Vp8Depacketizer / H264Depacketizer) the way
// ExternalOutput::writeVideoData + maybeWriteVideoPacket drive them when recording a
// stream (erizo/src/erizo/media/ExternalOutput.cpp): reset() on a sequence-number gap,
// fetchPacket()+processPacket() per packet, reset() after a frame is delivered.
//
// Input: byte 0 bit 0 selects the codec (0 = VP8, 1 = H264); then a sequence of
// [u16 big-endian length][RTP packet] records. ExternalOutput::run hands writeVideoData
// video_packet->data / video_packet->length of a queued DataPacket (1500-byte buffer), so each
// record is staged in a DataPacket the same way.
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <memory>

#include "./MediaDefinitions.h"
#include "media/Depacketizer.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 1) return -1;
  std::unique_ptr<erizo::Depacketizer> depacketizer;
  if (data[0] & 1) {
    depacketizer.reset(new erizo::H264Depacketizer());
  } else {
    depacketizer.reset(new erizo::Vp8Depacketizer());
  }
  data++;
  size--;

  bool first = true;
  uint16_t last_seq = 0;
  volatile unsigned sink = 0;
  while (size >= 2) {
    size_t len = (static_cast<size_t>(data[0]) << 8) | data[1];
    data += 2;
    size -= 2;
    if (len > size) len = size;
    // Precondition from the caller: ExternalOutput only receives RTP packets the transport
    // delivered as such (at least a fixed header, MIN_SIZE + the extension-length word it
    // reads), and getHeaderLength() of the packet fits in it.
    // DataPacket holds at most 1500 bytes (the transport MTU buffer every packet arrives in).
    if (len >= 16 && len <= 1500) {
      auto packet = std::make_shared<erizo::DataPacket>(0, reinterpret_cast<const char *>(data),
                                                        static_cast<int>(len), erizo::VIDEO_PACKET, 0);
      unsigned char *pkt = reinterpret_cast<unsigned char *>(packet->data);
      const erizo::RtpHeader *head = reinterpret_cast<const erizo::RtpHeader *>(pkt);
      if (static_cast<size_t>(head->getHeaderLength()) <= len) {
        uint16_t seq = head->getSeqNumber();
        if (!first && seq != static_cast<uint16_t>(last_seq + 1)) {
          depacketizer->reset();
        }
        first = false;
        last_seq = seq;
        depacketizer->fetchPacket(pkt, packet->length);
        bool deliver = depacketizer->processPacket();
        if (deliver) {
          const unsigned char *frame = depacketizer->frame();
          int frame_size = depacketizer->frameSize();
          for (int i = 0; i < frame_size; i++) sink += frame[i];
          sink += depacketizer->isKeyframe();
          depacketizer->reset();
        }
      }
    }
    data += len;
    size -= len;
  }
  return 0;
}
