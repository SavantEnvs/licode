// Fuzzes the ULPFEC/RED receiver erizo uses to turn RED/FEC video from a publisher back into
// plain RTP (erizo/src/erizo/rtp/FecReceiverHandler.cpp): webrtc::RtpPacketReceived::Parse,
// UlpfecReceiver::AddReceivedRedPacket and ProcessReceivedFec from the vendored webrtc under
// erizo/src/third_party/webrtc, with recovered packets copied out as the handler does.
//
// Input: a sequence of [u16 big-endian length][RTP packet] records (each <= 1500 bytes).
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <memory>

#include "./MediaDefinitions.h"
#include "rtp/RtpHeaders.h"
#include "webrtc/modules/rtp_rtcp/include/ulpfec_receiver.h"
#include "webrtc/modules/rtp_rtcp/source/rtp_packet_received.h"

namespace {
class Recovered : public webrtc::RecoveredPacketReceiver {
 public:
  void OnRecoveredPacket(const uint8_t *packet, size_t length) override {
    // FecReceiverHandler::OnRecoveredPacket copies the packet into a new DataPacket.
    if (length > sizeof(copy_)) length = sizeof(copy_);
    memcpy(copy_, packet, length);
    for (size_t i = 0; i < length; i++) sum_ += copy_[i];
  }
  volatile unsigned sum_ = 0;

 private:
  uint8_t copy_[1500];
};
}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  Recovered recovered;
  std::unique_ptr<webrtc::UlpfecReceiver> receiver;
  while (size >= 2) {
    size_t len = (static_cast<size_t>(data[0]) << 8) | data[1];
    data += 2;
    size -= 2;
    if (len > size) len = size;
    if (len >= erizo::RtpHeader::MIN_SIZE && len <= 1500) {
      auto packet = std::make_shared<erizo::DataPacket>(0, reinterpret_cast<const char *>(data),
                                                        static_cast<int>(len), erizo::VIDEO_PACKET, 0);
      erizo::RtpHeader *rtp_header = reinterpret_cast<erizo::RtpHeader *>(packet->data);
      if (rtp_header->getPayloadType() == RED_90000_PT) {
        if (!receiver) {
          rtc::ArrayView<const webrtc::RtpExtension> empty_extensions;
          receiver = webrtc::UlpfecReceiver::Create(rtp_header->getSSRC(), &recovered, empty_extensions);
        }
        webrtc::RtpPacketReceived rtp_packet;
        rtp_packet.Parse(reinterpret_cast<const uint8_t *>(packet->data), packet->length);
        receiver->AddReceivedRedPacket(rtp_packet, ULP_90000_PT);
        receiver->ProcessReceivedFec();
      }
    }
    data += len;
    size -= len;
  }
  return 0;
}
